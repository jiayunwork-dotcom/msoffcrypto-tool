#!/usr/bin/env bash

set -ev

cd "$(dirname "$0")"

# Allow overriding the interpreter via PYTHON; prefer python3 (present on
# modern systems) and fall back to a bare ``python`` binary.
if [ -n "${PYTHON:-}" ]; then
    MSOFFCRYPTO_PYTHON="$PYTHON"
elif command -v python3 >/dev/null 2>&1; then
    MSOFFCRYPTO_PYTHON=python3
else
    MSOFFCRYPTO_PYTHON=python
fi

msoffcrypto-tool () {
    "$MSOFFCRYPTO_PYTHON" ../msoffcrypto "$@"
}

# Decryption

msoffcrypto-tool --test inputs/example_password.docx && : ; [ $? = 0 ]
msoffcrypto-tool --test outputs/example.docx && : ; [ $? = 1 ]
msoffcrypto-tool -p Password1234_ inputs/example_password.docx /tmp/example.docx
diff /tmp/example.docx outputs/example.docx

msoffcrypto-tool --test inputs/example_password.xlsx && : ; [ $? = 0 ]
msoffcrypto-tool --test outputs/example.xlsx && : ; [ $? = 1 ]
msoffcrypto-tool -p Password1234_ inputs/example_password.xlsx /tmp/example.xlsx
diff /tmp/example.xlsx outputs/example.xlsx

msoffcrypto-tool --test inputs/ecma376standard_password.docx && : ; [ $? = 0 ]
msoffcrypto-tool --test outputs/ecma376standard_password_plain.docx && : ; [ $? = 1 ]
msoffcrypto-tool -p Password1234_ inputs/ecma376standard_password.docx /tmp/ecma376standard_password_plain.docx
diff /tmp/ecma376standard_password_plain.docx outputs/ecma376standard_password_plain.docx

msoffcrypto-tool --test inputs/rc4cryptoapi_password.doc && : ; [ $? = 0 ]
msoffcrypto-tool --test outputs/rc4cryptoapi_password_plain.doc && : ; [ $? = 1 ]
msoffcrypto-tool -p Password1234_ inputs/rc4cryptoapi_password.doc /tmp/rc4cryptoapi_password_plain.doc
diff /tmp/rc4cryptoapi_password_plain.doc outputs/rc4cryptoapi_password_plain.doc

msoffcrypto-tool --test inputs/rc4cryptoapi_password.xls && : ; [ $? = 0 ]
msoffcrypto-tool --test outputs/rc4cryptoapi_password_plain.xls && : ; [ $? = 1 ]
msoffcrypto-tool -p Password1234_ inputs/rc4cryptoapi_password.xls /tmp/rc4cryptoapi_password_plain.xls
diff /tmp/rc4cryptoapi_password_plain.xls outputs/rc4cryptoapi_password_plain.xls

msoffcrypto-tool --test inputs/rc4cryptoapi_password.ppt && : ; [ $? = 0 ]
msoffcrypto-tool --test outputs/rc4cryptoapi_password_plain.ppt && : ; [ $? = 1 ]
msoffcrypto-tool -p Password1234_ inputs/rc4cryptoapi_password.ppt /tmp/rc4cryptoapi_password_plain.ppt
diff /tmp/rc4cryptoapi_password_plain.ppt outputs/rc4cryptoapi_password_plain.ppt

# Encryption

msoffcrypto-tool -e -p Password1234_ outputs/example.docx /tmp/example_password.docx
msoffcrypto-tool --test /tmp/example_password.docx && : ; [ $? = 0 ]
msoffcrypto-tool -p Password1234_ /tmp/example_password.docx /tmp/example.docx
diff /tmp/example.docx outputs/example.docx

msoffcrypto-tool -e -p Password1234_ outputs/example.xlsx /tmp/example_password.xlsx
msoffcrypto-tool --test /tmp/example_password.xlsx && : ; [ $? = 0 ]
msoffcrypto-tool -p Password1234_ /tmp/example_password.xlsx /tmp/example.xlsx
diff /tmp/example.xlsx outputs/example.xlsx

# Authenticated decryption (Agile only)

msoffcrypto-tool --authenticated -p Password1234_ inputs/example_password.docx /tmp/authenticated.docx
diff /tmp/authenticated.docx outputs/example.docx

msoffcrypto-tool --authenticated -p Password1234_ inputs/example_password.xlsx /tmp/authenticated.xlsx
diff /tmp/authenticated.xlsx outputs/example.xlsx

# stdout output
msoffcrypto-tool --authenticated -p Password1234_ inputs/example_password.docx > /tmp/authenticated_stdout.docx
diff /tmp/authenticated_stdout.docx outputs/example.docx

# wrong password: non-zero exit, empty stdout, OUT untouched / not created
if msoffcrypto-tool --authenticated -p wrong inputs/example_password.docx > /tmp/authenticated_bad.bin 2>/dev/null; then
    exit 1
fi
[ ! -s /tmp/authenticated_bad.bin ]
rm -f /tmp/authenticated_missing.docx
if msoffcrypto-tool --authenticated -p wrong inputs/example_password.docx /tmp/authenticated_missing.docx 2>/dev/null; then
    exit 1
fi
[ ! -e /tmp/authenticated_missing.docx ]
printf 'ORIGINAL' > /tmp/authenticated_existing.docx
if msoffcrypto-tool --authenticated -p wrong inputs/example_password.docx /tmp/authenticated_existing.docx 2>/dev/null; then
    exit 1
fi
[ "$(cat /tmp/authenticated_existing.docx)" = "ORIGINAL" ]

# non-Agile format: DecryptionError -> non-zero exit
if msoffcrypto-tool --authenticated -p Password1234_ inputs/ecma376standard_password.docx /tmp/authenticated_standard.docx 2>/dev/null; then
    exit 1
fi
[ ! -e /tmp/authenticated_standard.docx ]
