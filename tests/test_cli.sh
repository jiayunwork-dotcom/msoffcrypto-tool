#!/usr/bin/env bash

set -ev

cd "$(dirname "$0")"

msoffcrypto-tool () {
    python ../msoffcrypto "$@"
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

# Rekey (Agile only); passwords come from the environment

export MSOFFCRYPTO_OLD_PASSWORD=Password1234_
export MSOFFCRYPTO_NEW_PASSWORD=R3k3y!Secret

msoffcrypto-tool --rekey inputs/example_password.docx /tmp/rekeyed.docx
msoffcrypto-tool --test /tmp/rekeyed.docx && : ; [ $? = 0 ]
# New password opens it; authenticated decryption reproduces the plaintext.
msoffcrypto-tool --authenticated -p R3k3y!Secret /tmp/rekeyed.docx /tmp/rekeyed_plain.docx
diff /tmp/rekeyed_plain.docx outputs/example.docx
# Old password must no longer work.
if msoffcrypto-tool --authenticated -p Password1234_ /tmp/rekeyed.docx /tmp/rekeyed_old.docx 2>/dev/null; then
    exit 1
fi
[ ! -e /tmp/rekeyed_old.docx ]

# IN and OUT may be the same path; the output is replaced atomically.
cp inputs/example_password.xlsx /tmp/rekey_same.xlsx
msoffcrypto-tool --rekey /tmp/rekey_same.xlsx /tmp/rekey_same.xlsx
msoffcrypto-tool --authenticated -p R3k3y!Secret /tmp/rekey_same.xlsx /tmp/rekey_same_plain.xlsx
diff /tmp/rekey_same_plain.xlsx outputs/example.xlsx

# Standard encryption is rejected: no output created, non-zero exit.
if msoffcrypto-tool --rekey inputs/ecma376standard_password.docx /tmp/rekeyed_standard.docx 2>/dev/null; then
    exit 1
fi
[ ! -e /tmp/rekeyed_standard.docx ]

# Wrong current password: existing OUT is left untouched.
printf 'ORIGINAL' > /tmp/rekeyed_existing.docx
if MSOFFCRYPTO_OLD_PASSWORD=wrong msoffcrypto-tool --rekey inputs/example_password.docx /tmp/rekeyed_existing.docx 2>/dev/null; then
    exit 1
fi
[ "$(cat /tmp/rekeyed_existing.docx)" = "ORIGINAL" ]

# Missing environment variables: non-zero exit, nothing created.
unset MSOFFCRYPTO_NEW_PASSWORD
if msoffcrypto-tool --rekey inputs/example_password.docx /tmp/rekeyed_noenv.docx 2>/dev/null; then
    exit 1
fi
[ ! -e /tmp/rekeyed_noenv.docx ]
export MSOFFCRYPTO_NEW_PASSWORD=R3k3y!Secret
