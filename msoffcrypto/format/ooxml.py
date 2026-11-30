import base64
import hashlib
import io
import logging
import shutil
import tempfile
import zipfile
from struct import unpack
from xml.dom.minidom import parseString

import olefile

from msoffcrypto import exceptions
from msoffcrypto.format import base
from msoffcrypto.format.common import _parse_encryptionheader, _parse_encryptionverifier
from msoffcrypto.method.container.ecma376_encrypted import ECMA376Encrypted
from msoffcrypto.method.ecma376_agile import (
    ALGORITHM_HASH,
    ECMA376Agile,
)
from msoffcrypto.method.ecma376_standard import ECMA376Standard

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

#: OLE layout of an Agile-encrypted OOXML package.  Every path other than
#: EncryptionInfo must be carried over verbatim by a rekey operation.
_AGILE_OLE_PATHS = frozenset(
    [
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
    ]
)

#: Maximum single read while streaming the payload through the HMAC.  All
#: in-memory buffering performed by the rekey itself (stream chunks, the OLE
#: writer's sector/directory buffers, descriptor XML) stays well below the
#: shared 1 MiB budget; the authenticated payload and the output container are
#: spooled to temporary files.  olefile's own stream materialization and any
#: caller-provided streams are outside this budget.
_REKEY_CHUNK_SIZE = 64 * 1024

_PASSWORD_KEY_ENCRYPTOR_URI = "http://schemas.microsoft.com/office/2006/keyEncryptor/password"
_CERTIFICATE_KEY_ENCRYPTOR_URI = "http://schemas.microsoft.com/office/2006/keyEncryptor/certificate"


def _is_ooxml(file):
    if not zipfile.is_zipfile(file):
        return False
    try:
        zfile = zipfile.ZipFile(file)
        with zfile.open("[Content_Types].xml") as stream:
            xml = parseString(stream.read())
            # Heuristic
            if (
                xml.documentElement.tagName == "Types"
                and xml.documentElement.namespaceURI
                == "http://schemas.openxmlformats.org/package/2006/content-types"
            ):
                return True
            else:
                return False
    except Exception:
        return False


def _parseinfo_standard(ole):
    (headerFlags,) = unpack("<I", ole.read(4))
    (encryptionHeaderSize,) = unpack("<I", ole.read(4))
    block = ole.read(encryptionHeaderSize)
    blob = io.BytesIO(block)
    header = _parse_encryptionheader(blob)
    block = ole.read()
    blob = io.BytesIO(block)
    algIdMap = {
        0x0000660E: "AES-128",
        0x0000660F: "AES-192",
        0x00006610: "AES-256",
    }
    verifier = _parse_encryptionverifier(
        blob, "AES" if header["algId"] & 0xFF00 == 0x6600 else "RC4"
    )  # TODO: Fix
    info = {
        "header": header,
        "verifier": verifier,
    }
    return info


def _parseinfo_agile(ole):
    ole.seek(8)
    xml = parseString(ole.read())
    keyDataSalt = base64.b64decode(
        xml.getElementsByTagName("keyData")[0].getAttribute("saltValue")
    )
    keyDataHashAlgorithm = xml.getElementsByTagName("keyData")[0].getAttribute(
        "hashAlgorithm"
    )
    keyDataBlockSize = int(
        xml.getElementsByTagName("keyData")[0].getAttribute("blockSize")
    )
    encryptedHmacKey = base64.b64decode(
        xml.getElementsByTagName("dataIntegrity")[0].getAttribute("encryptedHmacKey")
    )
    encryptedHmacValue = base64.b64decode(
        xml.getElementsByTagName("dataIntegrity")[0].getAttribute("encryptedHmacValue")
    )
    password_node = xml.getElementsByTagNameNS(
        "http://schemas.microsoft.com/office/2006/keyEncryptor/password", "encryptedKey"
    )[0]
    spinValue = int(password_node.getAttribute("spinCount"))
    encryptedKeyValue = base64.b64decode(
        password_node.getAttribute("encryptedKeyValue")
    )
    encryptedVerifierHashInput = base64.b64decode(
        password_node.getAttribute("encryptedVerifierHashInput")
    )
    encryptedVerifierHashValue = base64.b64decode(
        password_node.getAttribute("encryptedVerifierHashValue")
    )
    passwordSalt = base64.b64decode(password_node.getAttribute("saltValue"))
    passwordHashAlgorithm = password_node.getAttribute("hashAlgorithm")
    passwordKeyBits = int(password_node.getAttribute("keyBits"))
    info = {
        "keyDataSalt": keyDataSalt,
        "keyDataHashAlgorithm": keyDataHashAlgorithm,
        "keyDataBlockSize": keyDataBlockSize,
        "encryptedHmacKey": encryptedHmacKey,
        "encryptedHmacValue": encryptedHmacValue,
        "encryptedVerifierHashInput": encryptedVerifierHashInput,
        "encryptedVerifierHashValue": encryptedVerifierHashValue,
        "encryptedKeyValue": encryptedKeyValue,
        "spinValue": spinValue,
        "passwordSalt": passwordSalt,
        "passwordHashAlgorithm": passwordHashAlgorithm,
        "passwordKeyBits": passwordKeyBits,
    }
    return info


def _parseinfo(ole):
    versionMajor, versionMinor = unpack("<HH", ole.read(4))
    if versionMajor == 4 and versionMinor == 4:  # Agile
        return "agile", _parseinfo_agile(ole)
    elif versionMajor in [2, 3, 4] and versionMinor == 2:  # Standard
        return "standard", _parseinfo_standard(ole)
    elif versionMajor in [3, 4] and versionMinor == 3:  # Extensible
        raise exceptions.DecryptionError(
            "Unsupported EncryptionInfo version (Extensible Encryption)"
        )
    raise exceptions.DecryptionError(
        "Unsupported EncryptionInfo version ({}:{})".format(versionMajor, versionMinor)
    )


class OOXMLFile(base.BaseOfficeFile):
    """Return an OOXML file object.

    Examples:
        >>> with open("tests/inputs/example_password.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.load_key(password="Password1234_", verify_password=True)

        >>> with open("tests/inputs/example_password.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.load_key(password="0000", verify_password=True)
        Traceback (most recent call last):
            ...
        msoffcrypto.exceptions.InvalidKeyError: ...
    """

    def __init__(self, file):
        self.format = "ooxml"

        file.seek(0)  # TODO: Investigate the effect (required for olefile.isOleFile)

        # olefile cannot process non password protected ooxml files.
        # TODO: this code is duplicate of OfficeFile(). Merge?
        if olefile.isOleFile(file):
            ole = olefile.OleFileIO(file)
            self.file = ole

            try:
                with self.file.openstream("EncryptionInfo") as stream:
                    self.encryption_info_bytes = stream.read()
            except IOError:
                raise exceptions.FileFormatError(
                    "Supposed to be an encrypted OOXML file, but no EncryptionInfo stream found"
                )

            self.type, self.info = _parseinfo(io.BytesIO(self.encryption_info_bytes))

            logger.debug("OOXMLFile.type: {}".format(self.type))

            self.secret_key = None

            if self.type == "agile":
                # TODO: Support aliases?
                self.keyTypes = ("password", "private_key", "secret_key")
            elif self.type == "standard":
                self.keyTypes = ("password", "secret_key")
            elif self.type == "extensible":
                pass
        elif _is_ooxml(file):
            self.type = "plain"
            self.file = file
            self.encryption_info_bytes = None
        else:
            raise exceptions.FileFormatError("Unsupported file format")

    def load_key(
        self, password=None, private_key=None, secret_key=None, verify_password=False
    ):
        """
        >>> with open("tests/outputs/ecma376standard_password_plain.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.load_key("1234")
        """
        if password:
            if self.type == "agile":
                self.secret_key = ECMA376Agile.makekey_from_password(
                    password,
                    self.info["passwordSalt"],
                    self.info["passwordHashAlgorithm"],
                    self.info["encryptedKeyValue"],
                    self.info["spinValue"],
                    self.info["passwordKeyBits"],
                )
                if verify_password:
                    verified = ECMA376Agile.verify_password(
                        password,
                        self.info["passwordSalt"],
                        self.info["passwordHashAlgorithm"],
                        self.info["encryptedVerifierHashInput"],
                        self.info["encryptedVerifierHashValue"],
                        self.info["spinValue"],
                        self.info["passwordKeyBits"],
                    )
                    if not verified:
                        raise exceptions.InvalidKeyError("Key verification failed")
            elif self.type == "standard":
                self.secret_key = ECMA376Standard.makekey_from_password(
                    password,
                    self.info["header"]["algId"],
                    self.info["header"]["algIdHash"],
                    self.info["header"]["providerType"],
                    self.info["header"]["keySize"],
                    self.info["verifier"]["saltSize"],
                    self.info["verifier"]["salt"],
                )
                if verify_password:
                    verified = ECMA376Standard.verifykey(
                        self.secret_key,
                        self.info["verifier"]["encryptedVerifier"],
                        self.info["verifier"]["encryptedVerifierHash"],
                    )
                    if not verified:
                        raise exceptions.InvalidKeyError("Key verification failed")
            elif self.type == "extensible":
                pass
            elif self.type == "plain":
                pass
        elif private_key:
            if self.type == "agile":
                self.secret_key = ECMA376Agile.makekey_from_privkey(
                    private_key, self.info["encryptedKeyValue"]
                )
            else:
                raise exceptions.DecryptionError(
                    "Unsupported key type for the encryption method"
                )
        elif secret_key:
            self.secret_key = secret_key
        else:
            raise exceptions.DecryptionError("No key specified")

    def decrypt(self, outfile, verify_integrity=False, authenticated=False):
        """
        >>> from msoffcrypto import exceptions
        >>> from io import BytesIO; outfile = BytesIO()
        >>> with open("tests/outputs/ecma376standard_password_plain.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.load_key("1234")
        ...     officefile.decrypt(outfile)
        Traceback (most recent call last):
        msoffcrypto.exceptions.DecryptionError: Unencrypted document

        When ``authenticated`` is true, the decrypted payload is only written to
        ``outfile`` after the payload HMAC, the declared/actual length and the
        resulting OOXML package have all been verified.  This is only supported
        for ECMA-376 Agile encryption; any other encryption method raises
        :class:`msoffcrypto.exceptions.DecryptionError`.
        """
        if authenticated:
            self._decrypt_authenticated(outfile)
            return

        if self.type == "agile":
            with self.file.openstream("EncryptedPackage") as stream:
                if verify_integrity:
                    verified = ECMA376Agile.verify_integrity(
                        self.secret_key,
                        self.info["keyDataSalt"],
                        self.info["keyDataHashAlgorithm"],
                        self.info["keyDataBlockSize"],
                        self.info["encryptedHmacKey"],
                        self.info["encryptedHmacValue"],
                        stream,
                    )
                    if not verified:
                        raise exceptions.InvalidKeyError(
                            "Payload integrity verification failed"
                        )

                obuf = ECMA376Agile.decrypt(
                    self.secret_key,
                    self.info["keyDataSalt"],
                    self.info["keyDataHashAlgorithm"],
                    stream,
                )
            outfile.write(obuf)
        elif self.type == "standard":
            with self.file.openstream("EncryptedPackage") as stream:
                obuf = ECMA376Standard.decrypt(self.secret_key, stream)
            outfile.write(obuf)
        elif self.type == "plain":
            raise exceptions.DecryptionError("Unencrypted document")
        else:
            raise exceptions.DecryptionError("Unsupported encryption method")

        # If the file is successfully decrypted, there must be a valid OOXML file, i.e. a valid zip file
        if not zipfile.is_zipfile(io.BytesIO(obuf)):
            raise exceptions.InvalidKeyError(
                "The file could not be decrypted with this password"
            )

    def _decrypt_authenticated(self, outfile):
        r"""
        Authenticate and decrypt an ECMA-376 Agile payload, then deliver it.

        The plaintext is staged on disk (never fully buffered in memory) and is
        only copied to ``outfile`` once the HMAC, the declared plaintext length
        and the OOXML (ZIP) structure have all been verified.  ``outfile`` only
        needs to support ``write()``.  On any failure the staged data is
        discarded and nothing is written to ``outfile``.
        """
        if self.type != "agile":
            raise exceptions.DecryptionError(
                "Authenticated decryption is only supported for Agile encryption"
            )

        # Staging the plaintext on disk keeps the extra memory footprint bounded
        # (the ciphertext is read in chunks of at most 64 KiB by the method).
        with self.file.openstream("EncryptedPackage") as stream:
            with tempfile.TemporaryFile() as staged:
                try:
                    ECMA376Agile.decrypt_authenticated(
                        self.secret_key,
                        self.info["keyDataSalt"],
                        self.info["keyDataHashAlgorithm"],
                        self.info["keyDataBlockSize"],
                        self.info["encryptedHmacKey"],
                        self.info["encryptedHmacValue"],
                        stream,
                        staged,
                    )

                    staged.seek(0)
                    if not zipfile.is_zipfile(staged):
                        raise exceptions.InvalidKeyError(
                            "The file could not be decrypted with this password"
                        )

                    staged.seek(0)
                    shutil.copyfileobj(staged, outfile, 64 * 1024)
                except BaseException:
                    # Discard the staged plaintext; nothing is delivered.
                    staged.seek(0)
                    staged.truncate()
                    raise

    def encrypt(self, password, outfile):
        """
        >>> from msoffcrypto.format.ooxml import OOXMLFile
        >>> from io import BytesIO; outfile = BytesIO()
        >>> with open("tests/outputs/example.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.encrypt("1234", outfile)
        """
        if self.is_encrypted():
            raise exceptions.EncryptionError("File is already encrypted")

        self.file.seek(0)

        buf = ECMA376Agile.encrypt(password, self.file)

        if not olefile.isOleFile(buf):
            raise exceptions.EncryptionError("Unable to encrypt this file")

        outfile.write(buf)

    def rekey(self, outfile, *, current_password, new_password):
        r"""
        Rotate the password wrapping of an Agile-encrypted OOXML package
        without decrypting its payload.

        ``current_password`` is verified against the existing password key
        encapsulation (no prior :meth:`load_key` call is needed) and the whole
        ``EncryptedPackage`` stream, including its 8-byte length header, is
        authenticated against the stored HMAC.  A fresh password salt and a new
        ``<p:encryptedKey>`` encapsulation are then generated for
        ``new_password``; the payload ciphertext, the ``keyData`` encryption
        parameters and the data-integrity fields are all preserved, so the
        payload HMAC stays valid over the exact same bytes.  Every other OLE
        stream keeps its original path and content.

        ``outfile`` only needs to support ``write()``.  On any failure nothing
        is written to it (it stays at zero bytes).

        Args:
            outfile: writable binary stream receiving the new OLE container.
            current_password: the password currently protecting the file.
            new_password: replacement password; must differ from
                ``current_password`` and both must be non-empty strings.

        Raises:
            ValueError: if either password is empty or not a string, or both
                passwords are equal.
            DecryptionError: if the file is not Agile, uses more than one key
                encapsulation (e.g. an additional certificate encryptor), or
                its OLE layout is not the standard Agile layout.
            InvalidKeyError: if the current password is wrong, the payload
                HMAC does not match, or the delivered ciphertext cannot be
                confirmed to be the authenticated one.
        """
        if not isinstance(current_password, str) or not isinstance(new_password, str):
            raise ValueError("Passwords must be strings")
        if not current_password or not new_password:
            raise ValueError("Passwords must be non-empty")
        if current_password == new_password:
            raise ValueError("current_password and new_password must differ")

        if self.type != "agile":
            raise exceptions.DecryptionError(
                "Rekey is only supported for ECMA-376 Agile encryption"
            )

        agile_info = self._parse_agile_descriptor()
        self._check_single_password_encryptor(agile_info)
        self._check_agile_ole_layout()

        # Verify the current password via its verifier hash.  This derives the
        # intermediate key in the same step.
        info = self.info
        if not ECMA376Agile.verify_password(
            current_password,
            info["passwordSalt"],
            info["passwordHashAlgorithm"],
            info["encryptedVerifierHashInput"],
            info["encryptedVerifierHashValue"],
            info["spinValue"],
            info["passwordKeyBits"],
        ):
            raise exceptions.InvalidKeyError("Current password is incorrect")

        secret_key = ECMA376Agile.makekey_from_password(
            current_password,
            info["passwordSalt"],
            info["passwordHashAlgorithm"],
            info["encryptedKeyValue"],
            info["spinValue"],
            info["passwordKeyBits"],
        )

        with tempfile.TemporaryFile() as payload_spool, tempfile.TemporaryFile() as container_spool:
            # One single read of the source: the exact bytes that pass the HMAC
            # are spooled to disk and later embedded verbatim, so re-reading a
            # source that changed underneath us cannot deliver different bytes.
            with self.file.openstream("EncryptedPackage") as stream:
                payload_digest, payload_size = ECMA376Agile.verify_and_spool(
                    secret_key,
                    info["keyDataSalt"],
                    info["keyDataHashAlgorithm"],
                    info["keyDataBlockSize"],
                    info["encryptedHmacKey"],
                    info["encryptedHmacValue"],
                    stream,
                    payload_spool,
                    max_request=_REKEY_CHUNK_SIZE,
                )

            new_encryption_info = self._build_rekeyed_encryption_info(
                agile_info, new_password, secret_key
            )

            stream_contents = self._read_passthrough_streams()

            container = ECMA376Encrypted.from_spool(
                payload_spool,
                new_encryption_info,
                stream_contents,
                payload_size,
            )
            container.write_spooled_to(
                container_spool, chunk_size=_REKEY_CHUNK_SIZE
            )

            # Confirm the container we are about to deliver really embeds the
            # authenticated payload, byte for byte.
            container_spool.seek(0)
            if not self._container_embeds_payload(
                container_spool,
                payload_size,
                payload_digest,
                info["keyDataHashAlgorithm"],
            ):
                raise exceptions.InvalidKeyError(
                    "Could not confirm the output contains the verified ciphertext"
                )

            container_spool.seek(0)
            shutil.copyfileobj(container_spool, outfile, _REKEY_CHUNK_SIZE)

    def _parse_agile_descriptor(self):
        """Parse the retained EncryptionInfo bytes (8-byte header + XML)."""
        return parseString(self.encryption_info_bytes[8:])

    @staticmethod
    def _check_single_password_encryptor(descriptor):
        encryptors = descriptor.getElementsByTagName("keyEncryptor")
        password_nodes = descriptor.getElementsByTagNameNS(
            _PASSWORD_KEY_ENCRYPTOR_URI, "encryptedKey"
        )
        certificate_nodes = descriptor.getElementsByTagNameNS(
            _CERTIFICATE_KEY_ENCRYPTOR_URI, "encryptedKey"
        )
        if len(password_nodes) != 1 or certificate_nodes or len(encryptors) != 1:
            raise exceptions.DecryptionError("Rekey requires exactly one password key encapsulation")

    def _check_agile_ole_layout(self):
        actual = frozenset(tuple(path) for path in self.file.listdir(streams=True, storages=False))
        if actual != _AGILE_OLE_PATHS:
            raise exceptions.DecryptionError("Unexpected OLE stream layout for an Agile-encrypted package")

    def _read_passthrough_streams(self):
        """Read every OLE stream except EncryptionInfo/EncryptedPackage."""
        contents = {}
        for path in self.file.listdir(streams=True, storages=False):
            if tuple(path) in (("EncryptedPackage",), ("EncryptionInfo",)):
                continue
            with self.file.openstream(path) as stream:
                contents[tuple(path)] = stream.read()
        return contents

    def _build_rekeyed_encryption_info(self, descriptor, new_password, secret_key):
        """Return the new EncryptionInfo bytes (header + updated XML)."""
        info = self.info
        (
            params,
            encrypted_verifier_input,
            encrypted_verifier_value,
            encrypted_key_value,
            _secret_key,
        ) = ECMA376Agile.generate_password_encryptor(
            new_password,
            spin_count=info["spinValue"],
            hash_algorithm=info["passwordHashAlgorithm"],
            key_bits=info["passwordKeyBits"],
            block_size=info["keyDataBlockSize"],
            salt_size=len(info["passwordSalt"]),
            # The payload, keyData and integrity fields are retained, so the
            # intermediate key protecting them must stay the same.
            secret_key=secret_key,
        )

        node = descriptor.getElementsByTagNameNS(_PASSWORD_KEY_ENCRYPTOR_URI, "encryptedKey")[0]
        node.setAttribute("saltValue", base64.b64encode(params.saltValue).decode())
        node.setAttribute(
            "encryptedVerifierHashInput",
            base64.b64encode(encrypted_verifier_input).decode(),
        )
        node.setAttribute(
            "encryptedVerifierHashValue",
            base64.b64encode(encrypted_verifier_value).decode(),
        )
        node.setAttribute("encryptedKeyValue", base64.b64encode(encrypted_key_value).decode())

        xml_bytes = descriptor.toxml(encoding="UTF-8")
        # Keep the original 8-byte EncryptionInfo version header.
        return self.encryption_info_bytes[:8] + xml_bytes

    @staticmethod
    def _container_embeds_payload(container_spool, payload_size, payload_digest, hash_algorithm):
        """Open the freshly written container and compare its payload."""
        hash_func = ALGORITHM_HASH.get(hash_algorithm, hashlib.sha1)
        try:
            ole = olefile.OleFileIO(container_spool)
        except Exception:
            return False
        try:
            with ole.openstream("EncryptedPackage") as stream:
                hasher = hash_func()
                total = 0
                while True:
                    chunk = stream.read(_REKEY_CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
                    total += len(chunk)
        except Exception:
            ole.close()
            return False
        else:
            ole.close()
            return total == payload_size and hasher.digest() == payload_digest

    def is_encrypted(self):
        """
        >>> with open("tests/inputs/example_password.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.is_encrypted()
        True
        >>> with open("tests/outputs/ecma376standard_password_plain.docx", "rb") as f:
        ...     officefile = OOXMLFile(f)
        ...     officefile.is_encrypted()
        False
        """
        # Heuristic
        if self.type == "plain":
            return False
        elif isinstance(self.file, olefile.OleFileIO):
            return True
        else:
            return False
