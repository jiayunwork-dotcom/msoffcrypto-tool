"""Tests for Agile password rekeying (``OOXMLFile.rekey`` and ``--rekey``)."""

import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from os.path import abspath, dirname, join

import olefile

from msoffcrypto import exceptions
from msoffcrypto.format.ooxml import OOXMLFile

TEST_BASE_DIR = dirname(abspath(__file__))
INPUT_DIR = join(TEST_BASE_DIR, "inputs")
OUTPUT_DIR = join(TEST_BASE_DIR, "outputs")
MODULE_BASE_DIR = dirname(TEST_BASE_DIR)

OLD_PASSWORD = "Password1234_"
NEW_PASSWORD = "N3w!Secret#2"
AGILE_DOCX = join(INPUT_DIR, "example_password.docx")
AGILE_XLSX = join(INPUT_DIR, "example_password.xlsx")
STANDARD_DOCX = join(INPUT_DIR, "ecma376standard_password.docx")

AGILE_OLE_PATHS = {
    ("EncryptedPackage",),
    ("EncryptionInfo",),
    ("\x06DataSpaces", "Version"),
    ("\x06DataSpaces", "DataSpaceMap"),
    ("\x06DataSpaces", "DataSpaceInfo", "StrongEncryptionDataSpace"),
    (
        "\x06DataSpaces",
        "TransformInfo",
        "StrongEncryptionTransform",
        "\x06Primary",
    ),
}


class WriteOnlySink:
    """Outfile double: supports write() but no seek/read."""

    def __init__(self):
        self.chunks = []

    def write(self, data):
        self.chunks.append(data)
        return len(data)

    def getvalue(self):
        return b"".join(self.chunks)


def _ole_streams(path_or_stream):
    ole = olefile.OleFileIO(path_or_stream)
    try:
        return {tuple(p): ole.openstream(p).read() for p in ole.listdir(streams=True, storages=False)}
    finally:
        ole.close()


def _rekey(path, old=OLD_PASSWORD, new=NEW_PASSWORD):
    handle = open(path, "rb")
    try:
        office_file = OOXMLFile(handle)
        sink = WriteOnlySink()
        office_file.rekey(sink, current_password=old, new_password=new)
        return sink.getvalue()
    finally:
        handle.close()


class RekeyLibraryTest(unittest.TestCase):
    def test_roundtrip_docx(self):
        output = _rekey(AGILE_DOCX)
        self.assertTrue(olefile.isOleFile(io.BytesIO(output)))

        with tempfile.NamedTemporaryFile(delete=False, suffix=".docx") as tmp:
            tmp.write(output)
            rekeyed_path = tmp.name
        try:
            # The new password verifies and authenticated decryption yields the
            # exact same plaintext as the original fixture.
            with open(rekeyed_path, "rb") as f:
                office_file = OOXMLFile(f)
                office_file.load_key(password=NEW_PASSWORD, verify_password=True)
                plaintext = io.BytesIO()
                office_file.decrypt(plaintext, authenticated=True)
            with open(join(OUTPUT_DIR, "example.docx"), "rb") as f:
                self.assertEqual(plaintext.getvalue(), f.read())

            # The old password must no longer verify.
            with open(rekeyed_path, "rb") as f:
                office_file = OOXMLFile(f)
                with self.assertRaises(exceptions.InvalidKeyError):
                    office_file.load_key(password=OLD_PASSWORD, verify_password=True)
        finally:
            os.unlink(rekeyed_path)

    def test_roundtrip_xlsx(self):
        output = _rekey(AGILE_XLSX)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".xlsx") as tmp:
            tmp.write(output)
            rekeyed_path = tmp.name
        try:
            with open(rekeyed_path, "rb") as f:
                office_file = OOXMLFile(f)
                office_file.load_key(password=NEW_PASSWORD, verify_password=True)
                plaintext = io.BytesIO()
                office_file.decrypt(plaintext, authenticated=True)
            with open(join(OUTPUT_DIR, "example.xlsx"), "rb") as f:
                self.assertEqual(plaintext.getvalue(), f.read())
        finally:
            os.unlink(rekeyed_path)

    def test_ciphertext_is_preserved_byte_for_byte(self):
        output = _rekey(AGILE_DOCX)
        original = _ole_streams(AGILE_DOCX)
        rekeyed = _ole_streams(io.BytesIO(output))
        # The whole EncryptedPackage (including the 8-byte length header) is
        # carried over verbatim and still passes the original HMAC.
        self.assertEqual(rekeyed[("EncryptedPackage",)], original[("EncryptedPackage",)])

    def test_passthrough_streams_keep_path_and_content(self):
        output = _rekey(AGILE_DOCX)
        original = _ole_streams(AGILE_DOCX)
        rekeyed = _ole_streams(io.BytesIO(output))
        self.assertEqual(set(rekeyed), AGILE_OLE_PATHS)
        for path, content in original.items():
            if path == ("EncryptionInfo",):
                continue
            self.assertEqual(rekeyed[path], content, path)

    def test_new_salt_but_keydata_and_integrity_retained(self):
        from xml.dom.minidom import parseString

        output = _rekey(AGILE_DOCX)
        original = _ole_streams(AGILE_DOCX)
        rekeyed = _ole_streams(io.BytesIO(output))

        old_doc = parseString(original[("EncryptionInfo",)][8:])
        new_doc = parseString(rekeyed[("EncryptionInfo",)][8:])
        pns = "http://schemas.microsoft.com/office/2006/keyEncryptor/password"
        old_node = old_doc.getElementsByTagNameNS(pns, "encryptedKey")[0]
        new_node = new_doc.getElementsByTagNameNS(pns, "encryptedKey")[0]

        self.assertNotEqual(old_node.getAttribute("saltValue"), new_node.getAttribute("saltValue"))
        # Encryption parameters and integrity fields are untouched.
        self.assertEqual(
            old_doc.getElementsByTagName("keyData")[0].toxml(),
            new_doc.getElementsByTagName("keyData")[0].toxml(),
        )
        self.assertEqual(
            old_doc.getElementsByTagName("dataIntegrity")[0].toxml(),
            new_doc.getElementsByTagName("dataIntegrity")[0].toxml(),
        )
        self.assertEqual(old_node.getAttribute("spinCount"), new_node.getAttribute("spinCount"))
        # EncryptionInfo version header retained.
        self.assertEqual(
            original[("EncryptionInfo",)][:8],
            rekeyed[("EncryptionInfo",)][:8],
        )

    def test_outfile_only_needs_write(self):
        sink = WriteOnlySink()
        with open(AGILE_DOCX, "rb") as f:
            OOXMLFile(f).rekey(sink, current_password=OLD_PASSWORD, new_password=NEW_PASSWORD)
        self.assertTrue(olefile.isOleFile(io.BytesIO(sink.getvalue())))

    def test_no_prior_load_key_needed(self):
        with open(AGILE_DOCX, "rb") as f:
            office_file = OOXMLFile(f)
            self.assertIsNone(office_file.secret_key)
            sink = WriteOnlySink()
            office_file.rekey(sink, current_password=OLD_PASSWORD, new_password=NEW_PASSWORD)

    def test_password_validation(self):
        cases = [
            ("", NEW_PASSWORD),
            (OLD_PASSWORD, ""),
            (OLD_PASSWORD, OLD_PASSWORD),
            (1234, NEW_PASSWORD),
            (OLD_PASSWORD, ("a", "b")),
        ]
        for old, new in cases:
            with self.subTest(old=old, new=new):
                with open(AGILE_DOCX, "rb") as f:
                    office_file = OOXMLFile(f)
                    sink = WriteOnlySink()
                    with self.assertRaises(ValueError):
                        office_file.rekey(sink, current_password=old, new_password=new)
                    self.assertEqual(sink.getvalue(), b"")

    def test_wrong_current_password(self):
        with open(AGILE_DOCX, "rb") as f:
            office_file = OOXMLFile(f)
            sink = WriteOnlySink()
            with self.assertRaises(exceptions.InvalidKeyError):
                office_file.rekey(sink, current_password="wrong", new_password=NEW_PASSWORD)
            self.assertEqual(sink.getvalue(), b"")

    def test_standard_encryption_rejected(self):
        with open(STANDARD_DOCX, "rb") as f:
            office_file = OOXMLFile(f)
            sink = WriteOnlySink()
            with self.assertRaises(exceptions.DecryptionError):
                office_file.rekey(sink, current_password=OLD_PASSWORD, new_password=NEW_PASSWORD)
            self.assertEqual(sink.getvalue(), b"")

    def test_tampered_payload_rejected_and_nothing_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            tampered = join(tmp, "tampered.docx")
            shutil.copy(AGILE_DOCX, tampered)
            ole = olefile.OleFileIO(tampered, write_mode=True)
            try:
                payload = bytearray(ole.openstream("EncryptedPackage").read())
                payload[500] ^= 0x01
                ole.write_stream("EncryptedPackage", bytes(payload))
            finally:
                ole.close()

            with open(tampered, "rb") as f:
                office_file = OOXMLFile(f)
                sink = WriteOnlySink()
                with self.assertRaises(exceptions.InvalidKeyError):
                    office_file.rekey(
                        sink,
                        current_password=OLD_PASSWORD,
                        new_password=NEW_PASSWORD,
                    )
                self.assertEqual(sink.getvalue(), b"")

    def test_extra_key_encapsulation_rejected(self):
        # Build an Agile container whose EncryptionInfo carries a second
        # (certificate) keyEncryptor, keeping the original payload.
        from msoffcrypto.method.container.ecma376_encrypted import (
            ECMA376Encrypted,
        )

        original = _ole_streams(AGILE_DOCX)
        info = original[("EncryptionInfo",)]
        xml = info[8:].decode("utf-8")
        extra = '<keyEncryptor uri="http://schemas.microsoft.com/office/2006/' 'keyEncryptor/certificate"><c:encryptedKey/></keyEncryptor>'
        modified_xml = xml.replace("</keyEncryptors>", extra + "</keyEncryptors>")
        modified_info = info[:8] + modified_xml.encode("utf-8")

        stream_contents = {path: content for path, content in original.items() if path not in (("EncryptedPackage",), ("EncryptionInfo",))}
        container = ECMA376Encrypted(
            original[("EncryptedPackage",)],
            modified_info,
            streamContents=stream_contents,
        )
        blob = io.BytesIO()
        container.write_to(blob)

        with tempfile.TemporaryDirectory() as tmp:
            modified = join(tmp, "two_encryptors.docx")
            with open(modified, "wb") as f:
                f.write(blob.getvalue())

            with open(modified, "rb") as f:
                office_file = OOXMLFile(f)
                sink = WriteOnlySink()
                with self.assertRaises(exceptions.DecryptionError):
                    office_file.rekey(
                        sink,
                        current_password=OLD_PASSWORD,
                        new_password=NEW_PASSWORD,
                    )
                self.assertEqual(sink.getvalue(), b"")

            with open(modified, "rb") as f:
                office_file = OOXMLFile(f)
                sink = WriteOnlySink()
                with self.assertRaises(exceptions.DecryptionError):
                    office_file.rekey(
                        sink,
                        current_password=OLD_PASSWORD,
                        new_password=NEW_PASSWORD,
                    )
                self.assertEqual(sink.getvalue(), b"")

    def test_delivered_ciphertext_is_the_verified_one(self):
        # If the backing source is corrupted after the payload was spooled, the
        # output must still embed the originally authenticated bytes.
        original_streams = _ole_streams(AGILE_DOCX)

        class CorruptingOle(olefile.OleFileIO):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._opens = 0

            def openstream(self, *args, **kwargs):
                self._opens += 1
                if self._opens >= 2:
                    self.fp.seek(0)
                    blob = bytearray(self.fp.read())
                    blob[700] ^= 0xFF
                    self.fp = io.BytesIO(bytes(blob))
                return super().openstream(*args, **kwargs)

        import msoffcrypto.format.ooxml as ooxml_module

        original_cls = ooxml_module.olefile.OleFileIO
        ooxml_module.olefile.OleFileIO = CorruptingOle
        try:
            with open(AGILE_DOCX, "rb") as f:
                sink = WriteOnlySink()
                OOXMLFile(f).rekey(
                    sink,
                    current_password=OLD_PASSWORD,
                    new_password=NEW_PASSWORD,
                )
        finally:
            ooxml_module.olefile.OleFileIO = original_cls

        rekeyed = _ole_streams(io.BytesIO(sink.getvalue()))
        self.assertEqual(
            rekeyed[("EncryptedPackage",)],
            original_streams[("EncryptedPackage",)],
        )

    def test_large_payload_keeps_internal_buffers_bounded(self):
        # A payload well above the 1 MiB budget must still flow through with
        # small internal buffers (data is spooled to disk).
        big = os.urandom(3 * 1024 * 1024 + 77)
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(
                "[Content_Types].xml",
                '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/' 'package/2006/content-types"></Types>',
            )
            z.writestr("big.bin", big)
        zbuf.seek(0)
        encrypted = io.BytesIO()
        OOXMLFile(zbuf).encrypt(OLD_PASSWORD, encrypted)

        with tempfile.TemporaryDirectory() as tmp:
            src = join(tmp, "big.docx")
            with open(src, "wb") as f:
                f.write(encrypted.getvalue())
            sink_path = join(tmp, "out.docx")
            with open(src, "rb") as f, open(sink_path, "wb") as out:
                OOXMLFile(f).rekey(out, current_password=OLD_PASSWORD, new_password=NEW_PASSWORD)

            with open(sink_path, "rb") as f:
                office_file = OOXMLFile(f)
                office_file.load_key(password=NEW_PASSWORD, verify_password=True)
                plaintext = io.BytesIO()
                office_file.decrypt(plaintext, authenticated=True)
            with zipfile.ZipFile(io.BytesIO(plaintext.getvalue())) as z:
                self.assertEqual(z.read("big.bin"), big)


class RekeyCLITest(unittest.TestCase):
    def _run(self, *args, env_old=OLD_PASSWORD, env_new=NEW_PASSWORD):
        env = dict(os.environ)
        env["PYTHONPATH"] = MODULE_BASE_DIR + os.pathsep + env.get("PYTHONPATH", "")
        if env_old is not None:
            env["MSOFFCRYPTO_OLD_PASSWORD"] = env_old
        else:
            env.pop("MSOFFCRYPTO_OLD_PASSWORD", None)
        if env_new is not None:
            env["MSOFFCRYPTO_NEW_PASSWORD"] = env_new
        else:
            env.pop("MSOFFCRYPTO_NEW_PASSWORD", None)
        return subprocess.run(
            [sys.executable, "-m", "msoffcrypto"] + list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )

    def test_success_to_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "out.docx")
            cp = self._run("--rekey", AGILE_DOCX, out)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertTrue(olefile.isOleFile(out))

    def test_success_stdout(self):
        cp = self._run("--rekey", AGILE_XLSX)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertTrue(olefile.isOleFile(io.BytesIO(cp.stdout)))

    def test_same_path_atomic_replace(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = join(tmp, "same.docx")
            shutil.copy(AGILE_DOCX, path)
            cp = self._run("--rekey", path, path)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(os.listdir(tmp), ["same.docx"])
            # The replaced file answers to the new password, not the old one.
            with open(path, "rb") as f:
                office_file = OOXMLFile(f)
                office_file.load_key(password=NEW_PASSWORD, verify_password=True)
                plaintext = io.BytesIO()
                office_file.decrypt(plaintext, authenticated=True)
            with open(join(OUTPUT_DIR, "example.docx"), "rb") as f:
                self.assertEqual(plaintext.getvalue(), f.read())

    def test_standard_sample_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "out.docx")
            cp = self._run("--rekey", STANDARD_DOCX, out)
            self.assertNotEqual(cp.returncode, 0)
            self.assertTrue(cp.stderr)
            self.assertFalse(os.path.exists(out))
            self.assertEqual(os.listdir(tmp), [])

    def test_wrong_password_leaves_out_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "out.docx")
            with open(out, "wb") as f:
                f.write(b"ORIGINAL")
            cp = self._run("--rekey", AGILE_DOCX, out, env_old="wrong")
            self.assertNotEqual(cp.returncode, 0)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), b"ORIGINAL")
            self.assertEqual(os.listdir(tmp), ["out.docx"])

    def test_missing_env_vars(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = join(tmp, "out.docx")
            cp = self._run("--rekey", AGILE_DOCX, out, env_old=None, env_new=None)
            self.assertNotEqual(cp.returncode, 0)
            self.assertFalse(os.path.exists(out))

    def test_stderr_never_contains_passwords(self):
        cp = self._run("--rekey", AGILE_DOCX, env_old="wrong-pw")
        self.assertNotEqual(cp.returncode, 0)
        self.assertNotIn(b"wrong-pw", cp.stderr)
        self.assertNotIn(NEW_PASSWORD.encode(), cp.stderr)

    def test_conflicting_flags_rejected(self):
        cp = self._run("--rekey", "-p", "x", AGILE_DOCX)
        self.assertNotEqual(cp.returncode, 0)


if __name__ == "__main__":
    unittest.main()
