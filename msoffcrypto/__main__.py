import argparse
import getpass
import logging
import os
import stat
import sys
import tempfile

import olefile

from msoffcrypto import OfficeFile, exceptions
from msoffcrypto.format.ooxml import OOXMLFile, _is_ooxml

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())


def _get_version():
    if sys.version_info >= (3, 8):
        from importlib import metadata

        return metadata.version("msoffcrypto-tool")
    else:
        import pkg_resources

        return pkg_resources.get_distribution("msoffcrypto-tool").version


def ifWIN32SetBinary(io):
    if sys.platform == "win32":
        import msvcrt
        import os

        msvcrt.setmode(io.fileno(), os.O_BINARY)


def is_encrypted(file):
    r"""
    Test if the file is encrypted.

        >>> f = open("tests/inputs/plain.doc", "rb")
        >>> is_encrypted(f)
        False
    """
    # TODO: Validate file
    if not olefile.isOleFile(file):
        return False

    file = OfficeFile(file)

    return file.is_encrypted()


parser = argparse.ArgumentParser()
group = parser.add_mutually_exclusive_group()
group.add_argument("-p", "--password", nargs="?", const="", dest="password", help="password text")
group.add_argument("-t", "--test", dest="test_encrypted", action="store_true", help="test if the file is encrypted")
parser.add_argument("-e", dest="encrypt", action="store_true", help="encryption mode (default is false)")
parser.add_argument(
    "--rekey",
    dest="rekey",
    action="store_true",
    help="rotate the password of an Agile-encrypted OOXML file; passwords are read "
    "from MSOFFCRYPTO_OLD_PASSWORD and MSOFFCRYPTO_NEW_PASSWORD",
)
parser.add_argument(
    "--authenticated",
    dest="authenticated",
    action="store_true",
    help="verify the Agile payload HMAC before writing any plaintext (Agile only)",
)
parser.add_argument("-v", dest="verbose", action="store_true", help="print verbose information")
parser.add_argument("infile", nargs="?", type=argparse.FileType("rb"), help="input file")
parser.add_argument("outfile", nargs="?", help="output file (if blank, stdout is used)")


def _decrypt_to_stdout(file, authenticated):
    ifWIN32SetBinary(sys.stdout)
    outfile = sys.stdout.buffer if hasattr(sys.stdout, "buffer") else sys.stdout
    if authenticated:
        file.decrypt(outfile, authenticated=True)
    else:
        file.decrypt(outfile)
    outfile.flush()


def _decrypt_to_path(file, path, authenticated):
    """Decrypt to ``path``.

    With ``authenticated`` the plaintext is staged next to ``path`` and only
    atomically moved into place once every check has passed, so a failure leaves
    an existing ``path`` untouched and never creates a new one.
    """
    if not authenticated:
        with open(path, "wb") as outfile:
            file.decrypt(outfile)
        return

    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(prefix=".msoffcrypto-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as outfile:
            file.decrypt(outfile, authenticated=True)
            outfile.flush()
            os.fsync(outfile.fileno())
        # Keep the permissions of an existing output file; mkstemp creates 0600.
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
        except OSError:
            mode = None
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _rekey_passwords():
    """Read the rekey passwords from the environment.

    Raises ``SystemExit`` (usage error) if either variable is missing or
    empty.  The password values themselves are never echoed.
    """
    old_password = os.environ.get("MSOFFCRYPTO_OLD_PASSWORD")
    new_password = os.environ.get("MSOFFCRYPTO_NEW_PASSWORD")
    if not old_password or not new_password:
        print(
            "msoffcrypto-tool: --rekey requires MSOFFCRYPTO_OLD_PASSWORD and "
            "MSOFFCRYPTO_NEW_PASSWORD to be set to non-empty values",
            file=sys.stderr,
        )
        sys.exit(2)
    return old_password, new_password


def _rekey_to_stdout(file, old_password, new_password):
    ifWIN32SetBinary(sys.stdout)
    outfile = sys.stdout.buffer if hasattr(sys.stdout, "buffer") else sys.stdout
    file.rekey(
        outfile, current_password=old_password, new_password=new_password
    )
    outfile.flush()


def _rekey_to_path(file, path, old_password, new_password):
    """Rekey to ``path``, atomically replacing it only on full success.

    The new container is staged next to ``path``; a failure leaves an existing
    ``path`` untouched and never creates a new one.
    """
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(prefix=".msoffcrypto-rekey-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as outfile:
            file.rekey(
                outfile,
                current_password=old_password,
                new_password=new_password,
            )
            outfile.flush()
            os.fsync(outfile.fileno())
        try:
            mode = stat.S_IMODE(os.stat(path).st_mode)
        except OSError:
            mode = None
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main():
    args = parser.parse_args()

    if args.verbose:
        logger.removeHandler(logging.NullHandler())
        logging.basicConfig(level=logging.DEBUG, format="%(message)s")
        version = _get_version()
        logger.debug("Version: {}".format(version))

    if args.infile is None:
        parser.error("the following arguments are required: infile")

    if args.rekey:
        if args.encrypt or args.authenticated or args.password is not None or args.test_encrypted:
            parser.error("--rekey cannot be combined with -e, --authenticated, -p or -t")
        old_password, new_password = _rekey_passwords()
        try:
            file = OOXMLFile(args.infile)
            if args.outfile is None:
                _rekey_to_stdout(file, old_password, new_password)
            else:
                _rekey_to_path(file, args.outfile, old_password, new_password)
        except (exceptions.DecryptionError, exceptions.FileFormatError, ValueError) as exc:
            print("msoffcrypto-tool: {}".format(exc), file=sys.stderr)
            sys.exit(1)
        except OSError as exc:
            print("msoffcrypto-tool: {}".format(exc), file=sys.stderr)
            sys.exit(1)
        return

    if args.test_encrypted:
        if not is_encrypted(args.infile):
            print("{}: not encrypted".format(args.infile.name), file=sys.stderr)
            sys.exit(1)
        else:
            logger.debug("{}: encrypted".format(args.infile.name))
        return

    if args.password:
        password = args.password
    else:
        password = getpass.getpass()

    if args.encrypt:
        if not _is_ooxml(args.infile):
            raise exceptions.FileFormatError("Not an OOXML file")

        # OOXML is the only format we support for encryption
        file = OOXMLFile(args.infile)

        if args.outfile is None:
            ifWIN32SetBinary(sys.stdout)
            outfile = sys.stdout.buffer if hasattr(sys.stdout, "buffer") else sys.stdout
        else:
            outfile = open(args.outfile, "wb")
        try:
            file.encrypt(password, outfile)
            outfile.flush()
        finally:
            outfile.close()
        return

    if not olefile.isOleFile(args.infile):
        raise exceptions.FileFormatError("Not an OLE file")

    file = OfficeFile(args.infile)
    file.load_key(password=password)

    try:
        if args.outfile is None:
            _decrypt_to_stdout(file, args.authenticated)
        else:
            _decrypt_to_path(file, args.outfile, args.authenticated)
    except exceptions.DecryptionError as exc:
        # Includes InvalidKeyError.  Nothing has been delivered to stdout or to
        # the requested output path at this point.
        print("msoffcrypto-tool: {}".format(exc), file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        # Read/write failure: staged data (if any) has already been discarded.
        print("msoffcrypto-tool: {}".format(exc), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
