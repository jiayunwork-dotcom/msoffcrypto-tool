"""Contract tests for resumable stream delivery and atomic CLI publishing.

These tests exercise the requirements of the authenticated Agile delivery
contract that are not covered by ``tests/test_authenticated.py``:

* output sinks that accept only part of each ``write()`` call;
* validation of ``write()`` return values and OSError passthrough;
* no close/seek/flush calls on the caller's stream;
* 64 KiB caps on every read and write, including adversarial short reads;
* a single sequential read of ``EncryptedPackage``;
* CLI stdout/file delivery parity, permission preservation and cleanup.

The repository's Agile DOCX/XLSX fixtures are used throughout.
"""

import io
import os
import random
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from os.path import abspath, dirname, join

import olefile

from msoffcrypto import exceptions
from msoffcrypto.format.ooxml import OOXMLFile
from msoffcrypto.method.ecma376_agile import ECMA376Agile
from msoffcrypto.streaming import MAX_CHUNK_SIZE, copy_chunked, write_all

TEST_BASE_DIR = dirname(abspath(__file__))
INPUT_DIR = join(TEST_BASE_DIR, "inputs")
OUTPUT_DIR = join(TEST_BASE_DIR, "outputs")
MODULE_BASE_DIR = dirname(TEST_BASE_DIR)
README_PATH = join(MODULE_BASE_DIR, "README.md")

PASSWORD = "Password1234_"
AGILE_DOCX = join(INPUT_DIR, "example_password.docx")
AGILE_XLSX = join(INPUT_DIR, "example_password.xlsx")
EXPECTED_DOCX = open(join(OUTPUT_DIR, "example.docx"), "rb").read()
EXPECTED_XLSX = open(join(OUTPUT_DIR, "example.xlsx"), "rb").read()


def _agile_file(path, password=PASSWORD):
    handle = open(path, "rb")
    file = OOXMLFile(handle)
    file.load_key(password=password)
    return handle, file


def _read_payload(path):
    ole = olefile.OleFileIO(path)
    try:
        return ole.openstream("EncryptedPackage").read()
    finally:
        ole.close()


# ---------------------------------------------------------------------------
# Test doubles
# ---------------------------------------------------------------------------


class PartialWriteSink:
    """A write-only sink that accepts at most ``limit`` bytes per call.

    Mirrors a real stream whose ``write`` returns the number of bytes it
    actually consumed; the accepted prefix is stored.
    """

    def __init__(self, limit=1):
        self.limit = limit
        self.buf = bytearray()
        self.write_sizes = []

    def write(self, data):
        self.write_sizes.append(len(data))
        n = min(len(data), self.limit)
        self.buf.extend(data[:n])
        return n

    def value(self):
        return bytes(self.buf)


class RandomPartialWriteSink:
    """A sink that accepts a random non-empty prefix of every write."""

    def __init__(self, seed=0):
        self.rnd = random.Random(seed)
        self.buf = bytearray()
        self.write_sizes = []

    def write(self, data):
        self.write_sizes.append(len(data))
        n = self.rnd.randint(1, len(data))
        self.buf.extend(data[:n])
        return n

    def value(self):
        return bytes(self.buf)


class FullWriteSink:
    """A sink that accepts everything and records chunk sizes."""

    def __init__(self):
        self.chunks = []
        self.buf = bytearray()

    def write(self, data):
        self.chunks.append(len(data))
        self.buf.extend(data)
        return len(data)

    def value(self):
        return bytes(self.buf)


class BadReturnSink:
    """A sink whose ``write`` returns a fixed (possibly invalid) value."""

    def __init__(self, result):
        self.result = result

    def write(self, data):
        return self.result


class OSErrorSink:
    def write(self, data):
        raise OSError(28, "No space left on device")


class TrackingSink:
    """A full-write sink that records lifecycle calls."""

    def __init__(self):
        self.buf = bytearray()
        self.closed = False
        self.flushed = 0
        self.seeks = []
        self.closes = 0

    def write(self, data):
        self.buf.extend(data)
        return len(data)

    def flush(self):
        self.flushed += 1

    def seek(self, offset, whence=0):
        self.seeks.append((offset, whence))
        return 0

    def close(self):
        self.closes += 1
        self.closed = True


class TrackingReadStream:
    """Wraps bytes and records every read request plus any seek call."""

    def __init__(self, data, max_read=None, seed=None):
        self._stream = io.BytesIO(data)
        self._max_read = max_read
        self._rnd = random.Random(seed) if seed is not None else None
        self.requested_sizes = []
        self.returned = 0
        self.seek_calls = 0
        self.read_calls = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self._stream.getvalue()) - self._stream.tell()
        self.requested_sizes.append(size)
        if self._max_read is not None:
            size = min(size, self._max_read)
        elif self._rnd is not None and size > 1:
            size = self._rnd.randint(1, size)
        chunk = self._stream.read(size)
        self.read_calls += 1
        self.returned += len(chunk)
        return chunk

    def seek(self, *args, **kwargs):
        self.seek_calls += 1
        return self._stream.seek(*args, **kwargs)


# ---------------------------------------------------------------------------
# Helper-level delivery contract
# ---------------------------------------------------------------------------


class WriteAllHelperTest(unittest.TestCase):
    def test_delivers_all_with_one_byte_writes(self):
        sink = PartialWriteSink(limit=1)
        payload = bytes(range(256)) * 40  # 10 KiB
        write_all(sink, payload)
        self.assertEqual(sink.value(), payload)
        self.assertTrue(all(n <= MAX_CHUNK_SIZE for n in sink.write_sizes))

    def test_delivers_all_with_fixed_small_accept(self):
        for limit in (1, 2, 3, 7, 16, 100):
            with self.subTest(limit=limit):
                sink = PartialWriteSink(limit=limit)
                payload = os.urandom(5000)
                write_all(sink, payload)
                self.assertEqual(sink.value(), payload)

    def test_delivers_all_with_random_partial_writes(self):
        sink = RandomPartialWriteSink(seed=1234)
        payload = os.urandom(20000)
        write_all(sink, payload)
        self.assertEqual(sink.value(), payload)
        self.assertGreater(len(sink.write_sizes), 1)

    def test_chunk_arguments_never_exceed_cap(self):
        sink = FullWriteSink()
        payload = os.urandom(200 * 1024 + 123)
        write_all(sink, payload)
        self.assertEqual(sink.value(), payload)
        self.assertLessEqual(max(sink.chunks), MAX_CHUNK_SIZE)
        self.assertEqual(sink.chunks[:-1], [MAX_CHUNK_SIZE] * (len(sink.chunks) - 1))

    def test_copy_chunked_caps_reads_and_writes(self):
        payload = os.urandom(150 * 1024)
        src = TrackingReadStream(payload)
        dst = FullWriteSink()
        copy_chunked(src, dst)
        self.assertEqual(dst.value(), payload)
        self.assertLessEqual(max(src.requested_sizes), MAX_CHUNK_SIZE)
        self.assertLessEqual(max(dst.chunks), MAX_CHUNK_SIZE)

    def test_invalid_return_values_raise_oserror(self):
        payload = b"abcdefgh"
        invalid = [0, None, -1, len(payload) + 1, True, False, 1.5, "8", object()]
        for result in invalid:
            with self.subTest(result=repr(result)):
                with self.assertRaises(OSError):
                    write_all(BadReturnSink(result), payload)

    def test_oserror_from_sink_propagates_unchanged(self):
        sink = OSErrorSink()
        with self.assertRaises(OSError) as cm:
            write_all(sink, b"abc")
        self.assertEqual(cm.exception.errno, 28)
        self.assertEqual(cm.exception.strerror, "No space left on device")

    def test_empty_payload_is_noop(self):
        sink = FullWriteSink()
        write_all(sink, b"")
        self.assertEqual(sink.chunks, [])
        copy_chunked(io.BytesIO(b""), sink)
        self.assertEqual(sink.chunks, [])


# ---------------------------------------------------------------------------
# Public OOXMLFile.decrypt(authenticated=True) delivery contract
# ---------------------------------------------------------------------------


class PublicDeliveryContractTest(unittest.TestCase):
    def _decrypt_to_sink(self, path, sink, password=PASSWORD):
        handle, file = _agile_file(path, password)
        try:
            file.decrypt(sink, authenticated=True)
        finally:
            handle.close()

    def test_partial_write_sinks_deliver_complete_docx(self):
        for factory in (
            lambda: PartialWriteSink(1),
            lambda: PartialWriteSink(3),
            lambda: PartialWriteSink(64),
            lambda: RandomPartialWriteSink(seed=7),
        ):
            with self.subTest(sink=type(factory()).__name__):
                sink = factory()
                self._decrypt_to_sink(AGILE_DOCX, sink)
                self.assertEqual(sink.value(), EXPECTED_DOCX)

    def test_partial_write_sinks_deliver_complete_xlsx(self):
        for factory in (
            lambda: PartialWriteSink(1),
            lambda: PartialWriteSink(17),
            lambda: RandomPartialWriteSink(seed=99),
        ):
            with self.subTest(sink=type(factory()).__name__):
                sink = factory()
                self._decrypt_to_sink(AGILE_XLSX, sink)
                self.assertEqual(sink.value(), EXPECTED_XLSX)

    def test_outward_write_sizes_capped_for_fixtures(self):
        sink = FullWriteSink()
        self._decrypt_to_sink(AGILE_DOCX, sink)
        self.assertEqual(sink.value(), EXPECTED_DOCX)
        self.assertTrue(sink.chunks)
        self.assertLessEqual(max(sink.chunks), MAX_CHUNK_SIZE)

    def test_invalid_write_returns_raise_oserror(self):
        for result in (0, None, -1, True, False, 1.5, "3", EXPECTED_DOCX.__len__() + 1):
            with self.subTest(result=repr(result)):
                sink = BadReturnSink(result)
                with self.assertRaises(OSError):
                    self._decrypt_to_sink(AGILE_DOCX, sink)

    def test_oserror_from_caller_stream_propagates(self):
        with self.assertRaises(OSError) as cm:
            self._decrypt_to_sink(AGILE_DOCX, OSErrorSink())
        self.assertEqual(cm.exception.errno, 28)

    def test_caller_stream_is_not_closed_flushed_or_seeked(self):
        sink = TrackingSink()
        self._decrypt_to_sink(AGILE_DOCX, sink)
        self.assertEqual(bytes(sink.buf), EXPECTED_DOCX)
        self.assertEqual(sink.closes, 0)
        self.assertFalse(sink.closed)
        self.assertEqual(sink.flushed, 0)
        self.assertEqual(sink.seeks, [])

    def test_failed_auth_writes_nothing_to_caller_stream(self):
        sink = FullWriteSink()
        with self.assertRaises(exceptions.InvalidKeyError):
            self._decrypt_to_sink(AGILE_DOCX, sink, password="wrong-password")
        self.assertEqual(sink.buf, bytearray())
        self.assertEqual(sink.chunks, [])

    def test_large_roundtrip_uses_bounded_writes(self):
        """A >64 KiB plaintext exercises multi-chunk delivery end to end."""
        with tempfile.TemporaryDirectory() as tmp:
            plain_path = join(tmp, "big.docx")
            with zipfile.ZipFile(plain_path, "w", zipfile.ZIP_STORED) as zf:
                zf.writestr(
                    "[Content_Types].xml",
                    '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>',
                )
                zf.writestr("word/big.bin", os.urandom(300 * 1024))
            with open(plain_path, "rb") as fh:
                plain_file = OOXMLFile(fh)
                encrypted = io.BytesIO()
                plain_file.encrypt(PASSWORD, encrypted)
            enc_path = join(tmp, "big_enc.docx")
            with open(enc_path, "wb") as out:
                out.write(encrypted.getvalue())

            handle, enc_file = _agile_file(enc_path)
            try:
                sink = FullWriteSink()
                enc_file.decrypt(sink, authenticated=True)
            finally:
                handle.close()
            with open(plain_path, "rb") as fh:
                self.assertEqual(sink.value(), fh.read())
            self.assertEqual(max(sink.chunks), MAX_CHUNK_SIZE)
            self.assertTrue(all(n <= MAX_CHUNK_SIZE for n in sink.chunks))


# ---------------------------------------------------------------------------
# Method-level read contract: one pass, bounded reads, short-read tolerant
# ---------------------------------------------------------------------------


class MethodReadContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.payload = _read_payload(AGILE_DOCX)
        handle, file = _agile_file(AGILE_DOCX)
        cls.handle = handle
        cls.kwargs = dict(
            secretKey=file.secret_key,
            keyDataSalt=file.info["keyDataSalt"],
            keyDataHashAlgorithm=file.info["keyDataHashAlgorithm"],
            keyDataBlockSize=file.info["keyDataBlockSize"],
            encryptedHmacKey=file.info["encryptedHmacKey"],
            encryptedHmacValue=file.info["encryptedHmacValue"],
        )

    @classmethod
    def tearDownClass(cls):
        cls.handle.close()

    def _run(self, stream):
        out = io.BytesIO()
        ECMA376Agile.decrypt_authenticated(**self.kwargs, stream=stream, outfile=out)
        return out.getvalue()

    def test_short_reads_of_every_size_match_fixture(self):
        for cap in (1, 2, 7, 31, 100, 4096, 65536):
            with self.subTest(cap=cap):
                stream = TrackingReadStream(self.payload, max_read=cap)
                self.assertEqual(self._run(stream), EXPECTED_DOCX)
                self.assertLessEqual(max(stream.requested_sizes), MAX_CHUNK_SIZE)

    def test_random_short_reads_match_fixture(self):
        stream = TrackingReadStream(self.payload, seed=2026)
        self.assertEqual(self._run(stream), EXPECTED_DOCX)
        self.assertLessEqual(max(stream.requested_sizes), MAX_CHUNK_SIZE)

    def test_payload_read_exactly_once_without_seek(self):
        stream = TrackingReadStream(self.payload)
        self.assertEqual(self._run(stream), EXPECTED_DOCX)
        # Every payload byte is consumed exactly once, sequentially.
        self.assertEqual(stream.returned, len(self.payload))
        self.assertEqual(stream.seek_calls, 0)


# ---------------------------------------------------------------------------
# CLI entry point: python -m msoffcrypto --authenticated INPUT [OUTPUT] -p P
# ---------------------------------------------------------------------------


class AuthenticatedCLIDeliveryTest(unittest.TestCase):
    def _run(self, *args):
        env = dict(os.environ)
        env["PYTHONPATH"] = MODULE_BASE_DIR + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, "-m", "msoffcrypto"] + list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

    def test_stdout_matches_docx_and_xlsx(self):
        for path, expected in ((AGILE_DOCX, EXPECTED_DOCX), (AGILE_XLSX, EXPECTED_XLSX)):
            with self.subTest(path=path):
                cp = self._run("--authenticated", "-p", PASSWORD, path)
                self.assertEqual(cp.returncode, 0, cp.stderr.decode("utf-8", "replace"))
                self.assertEqual(cp.stdout, expected)
                self.assertEqual(cp.stderr, b"")

    def test_output_success_publishes_single_file_and_preserves_mode(self):
        for mode in (0o600, 0o640, 0o644, 0o755):
            with tempfile.TemporaryDirectory() as tmp:
                out = join(tmp, "out.docx")
                with open(out, "wb") as f:
                    f.write(b"STALE-CONTENT")
                os.chmod(out, mode)

                cp = self._run("--authenticated", "-p", PASSWORD, AGILE_DOCX, out)
                self.assertEqual(cp.returncode, 0, cp.stderr.decode("utf-8", "replace"))
                with open(out, "rb") as f:
                    self.assertEqual(f.read(), EXPECTED_DOCX)
                self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), mode)
                # The target directory contains only the published target: the
                # single temp file was renamed into place.
                self.assertEqual(os.listdir(tmp), ["out.docx"])

    def test_output_failure_preserves_content_mode_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "out.docx")
            with open(out, "wb") as f:
                f.write(b"ORIGINAL")
            os.chmod(out, 0o640)
            sibling = join(tmp, "keep.txt")
            with open(sibling, "wb") as f:
                f.write(b"keep")

            cp = self._run("--authenticated", "-p", "wrong-password", AGILE_DOCX, out)
            self.assertNotEqual(cp.returncode, 0)
            self.assertTrue(cp.stderr)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), b"ORIGINAL")
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o640)
            self.assertEqual(sorted(os.listdir(tmp)), ["keep.txt", "out.docx"])

    def test_output_failure_without_existing_target_creates_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "missing.docx")
            with open(join(tmp, "other.bin"), "wb") as f:
                f.write(b"x")
            cp = self._run("--authenticated", "-p", "wrong-password", AGILE_DOCX, out)
            self.assertNotEqual(cp.returncode, 0)
            self.assertTrue(cp.stderr)
            self.assertFalse(os.path.exists(out))
            self.assertEqual(sorted(os.listdir(tmp)), ["other.bin"])

    def test_output_to_missing_directory_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "no-such-dir", "out.docx")
            cp = self._run("--authenticated", "-p", PASSWORD, AGILE_DOCX, out)
            self.assertNotEqual(cp.returncode, 0)
            self.assertTrue(cp.stderr)
            self.assertFalse(os.path.isdir(join(tmp, "no-such-dir")))

    def test_stdout_failure_is_silent_on_stdout(self):
        cp = self._run("--authenticated", "-p", "wrong-password", AGILE_XLSX)
        self.assertNotEqual(cp.returncode, 0)
        self.assertEqual(cp.stdout, b"")
        self.assertTrue(cp.stderr)


class DocumentationTest(unittest.TestCase):
    def test_readme_documents_stream_contract_and_file_publish(self):
        with open(README_PATH, "r", encoding="utf-8") as f:
            readme = f.read()
        for marker in (
            "Authenticated streaming and custom write sinks",
            "may return an integer",
            "never closes, flushes or seeks",
            "at most 65536 bytes",
            "exactly one temporary file",
            "atomically replaces `OUT`",
            "tests/test_delivery_contract.py",
        ):
            self.assertIn(marker, readme, "README missing usage note: {!r}".format(marker))


if __name__ == "__main__":
    unittest.main()
