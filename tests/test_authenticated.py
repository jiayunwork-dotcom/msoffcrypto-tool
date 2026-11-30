"""Tests for authenticated (HMAC-verified, atomic) Agile decryption."""

import io
import os
import subprocess
import sys
import tempfile
import unittest
from os.path import abspath, dirname, join

import olefile

from msoffcrypto import OfficeFile, exceptions
from msoffcrypto.format.ooxml import OOXMLFile
from msoffcrypto.method.ecma376_agile import ECMA376Agile

TEST_BASE_DIR = dirname(abspath(__file__))
INPUT_DIR = join(TEST_BASE_DIR, "inputs")
OUTPUT_DIR = join(TEST_BASE_DIR, "outputs")
MODULE_BASE_DIR = dirname(TEST_BASE_DIR)

PASSWORD = "Password1234_"
AGILE_DOCX = join(INPUT_DIR, "example_password.docx")
AGILE_XLSX = join(INPUT_DIR, "example_password.xlsx")


def _read_payload(path):
    ole = olefile.OleFileIO(path)
    try:
        return ole.openstream("EncryptedPackage").read()
    finally:
        ole.close()


def _agile_file(path, password=PASSWORD):
    handle = open(path, "rb")
    file = OOXMLFile(handle)
    file.load_key(password=password)
    return handle, file


def _tampered_copy(directory, mutate):
    """Copy the Agile fixture to ``directory``, mutating EncryptedPackage in place."""
    dst = join(directory, "tampered.docx")
    with open(AGILE_DOCX, "rb") as src, open(dst, "wb") as out:
        out.write(src.read())
    ole = olefile.OleFileIO(dst, write_mode=True)
    try:
        data = bytearray(ole.openstream("EncryptedPackage").read())
        mutate(data)
        ole.write_stream("EncryptedPackage", bytes(data))
    finally:
        ole.close()
    return dst


class ShortReadStream:
    """A stream that never returns more than ``max_read`` bytes per read()."""

    def __init__(self, data, max_read):
        self._stream = io.BytesIO(data)
        self._max_read = max_read

    def read(self, size=-1):
        if size is None or size < 0:
            size = self._max_read
        return self._stream.read(min(size, self._max_read))


class AuthenticatedDecryptionTest(unittest.TestCase):
    def _decrypt(self, path, authenticated=True):
        handle, file = _agile_file(path)
        try:
            out = io.BytesIO()
            file.decrypt(out, authenticated=authenticated)
            return out.getvalue()
        finally:
            handle.close()

    def test_matches_fixture_docx(self):
        with open(join(OUTPUT_DIR, "example.docx"), "rb") as f:
            self.assertEqual(self._decrypt(AGILE_DOCX), f.read())

    def test_matches_fixture_xlsx(self):
        with open(join(OUTPUT_DIR, "example.xlsx"), "rb") as f:
            self.assertEqual(self._decrypt(AGILE_XLSX), f.read())

    def test_derived_method_matches_fixture_with_short_reads(self):
        payload = _read_payload(AGILE_DOCX)
        handle, file = _agile_file(AGILE_DOCX)
        try:
            out = io.BytesIO()
            ECMA376Agile.decrypt_authenticated(
                file.secret_key,
                file.info["keyDataSalt"],
                file.info["keyDataHashAlgorithm"],
                file.info["keyDataBlockSize"],
                file.info["encryptedHmacKey"],
                file.info["encryptedHmacValue"],
                ShortReadStream(payload, 100),
                out,
            )
        finally:
            handle.close()
        with open(join(OUTPUT_DIR, "example.docx"), "rb") as f:
            self.assertEqual(out.getvalue(), f.read())

    def test_wrong_password_writes_nothing(self):
        handle, file = _agile_file(AGILE_DOCX, password="wrong")
        try:
            out = io.BytesIO()
            with self.assertRaises(exceptions.InvalidKeyError):
                file.decrypt(out, authenticated=True)
            self.assertEqual(out.getvalue(), b"")
        finally:
            handle.close()

    def test_outfile_only_needs_write(self):
        class WriteOnly:
            def __init__(self):
                self.chunks = []

            def write(self, data):
                self.chunks.append(data)
                return len(data)

        handle, file = _agile_file(AGILE_DOCX)
        try:
            sink = WriteOnly()
            file.decrypt(sink, authenticated=True)
        finally:
            handle.close()
        with open(join(OUTPUT_DIR, "example.docx"), "rb") as f:
            self.assertEqual(b"".join(sink.chunks), f.read())

    def _run_helper_tampered(self, payload):
        handle, file = _agile_file(AGILE_DOCX)
        try:
            out = io.BytesIO()
            with self.assertRaises(exceptions.InvalidKeyError):
                ECMA376Agile.decrypt_authenticated(
                    file.secret_key,
                    file.info["keyDataSalt"],
                    file.info["keyDataHashAlgorithm"],
                    file.info["keyDataBlockSize"],
                    file.info["encryptedHmacKey"],
                    file.info["encryptedHmacValue"],
                    io.BytesIO(payload),
                    out,
                )
            return out.getvalue()
        finally:
            handle.close()

    def test_helper_flipped_ciphertext(self):
        payload = bytearray(_read_payload(AGILE_DOCX))
        payload[100] ^= 0x01
        self._run_helper_tampered(bytes(payload))

    def test_helper_truncated_payload(self):
        payload = _read_payload(AGILE_DOCX)[:-5]
        self._run_helper_tampered(payload)

    def test_helper_appended_payload(self):
        payload = _read_payload(AGILE_DOCX) + b"\x00" * 16
        self._run_helper_tampered(payload)

    def test_helper_length_header_mismatch(self):
        payload = bytearray(_read_payload(AGILE_DOCX))
        payload[0] ^= 0x01
        self._run_helper_tampered(bytes(payload))

    def test_flipped_ciphertext_public_api_writes_nothing(self):
        def flip(data):
            data[100] ^= 0x01

        with tempfile.TemporaryDirectory() as tmp:
            path = _tampered_copy(tmp, flip)
            handle, file = _agile_file(path)
            try:
                out = io.BytesIO()
                with self.assertRaises(exceptions.InvalidKeyError):
                    file.decrypt(out, authenticated=True)
                self.assertEqual(out.getvalue(), b"")
            finally:
                handle.close()

    def test_standard_encryption_unsupported(self):
        handle = open(join(INPUT_DIR, "ecma376standard_password.docx"), "rb")
        try:
            file = OOXMLFile(handle)
            file.load_key(password=PASSWORD)
            out = io.BytesIO()
            with self.assertRaises(exceptions.DecryptionError):
                file.decrypt(out, authenticated=True)
            self.assertEqual(out.getvalue(), b"")
        finally:
            handle.close()

    def test_legacy_formats_unsupported(self):
        for name in ("rc4cryptoapi_password.doc", "rc4cryptoapi_password.xls", "rc4cryptoapi_password.ppt"):
            handle = open(join(INPUT_DIR, name), "rb")
            try:
                file = OfficeFile(handle)
                file.load_key(password=PASSWORD)
                with self.assertRaises(exceptions.DecryptionError):
                    file.decrypt(io.BytesIO(), authenticated=True)
            finally:
                handle.close()

    def test_unauthenticated_unchanged(self):
        with open(join(OUTPUT_DIR, "example.docx"), "rb") as f:
            self.assertEqual(self._decrypt(AGILE_DOCX, authenticated=False), f.read())


class AuthenticatedCLITest(unittest.TestCase):
    def _run(self, *args):
        env = dict(os.environ)
        env["PYTHONPATH"] = MODULE_BASE_DIR + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, "-m", "msoffcrypto"] + list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

    def test_success_stdout(self):
        cp = self._run("--authenticated", "-p", PASSWORD, AGILE_DOCX)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        with open(join(OUTPUT_DIR, "example.docx"), "rb") as f:
            self.assertEqual(cp.stdout, f.read())

    def test_failure_empty_stdout(self):
        cp = self._run("--authenticated", "-p", "wrong", AGILE_DOCX)
        self.assertNotEqual(cp.returncode, 0)
        self.assertEqual(cp.stdout, b"")
        self.assertTrue(cp.stderr)

    def test_failure_leaves_existing_out_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "out.docx")
            with open(out, "wb") as f:
                f.write(b"ORIGINAL")
            cp = self._run("--authenticated", "-p", "wrong", AGILE_DOCX, out)
            self.assertNotEqual(cp.returncode, 0)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), b"ORIGINAL")
            self.assertEqual(os.listdir(tmp), ["out.docx"])

    def test_failure_does_not_create_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "out.docx")
            cp = self._run("--authenticated", "-p", "wrong", AGILE_DOCX, out)
            self.assertNotEqual(cp.returncode, 0)
            self.assertFalse(os.path.exists(out))
            self.assertEqual(os.listdir(tmp), [])

    def test_atomic_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "out.docx")
            with open(out, "wb") as f:
                f.write(b"STALE")
            cp = self._run("--authenticated", "-p", PASSWORD, AGILE_DOCX, out)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            with open(out, "rb") as f, open(join(OUTPUT_DIR, "example.docx"), "rb") as expected:
                self.assertEqual(f.read(), expected.read())


if __name__ == "__main__":
    unittest.main()
