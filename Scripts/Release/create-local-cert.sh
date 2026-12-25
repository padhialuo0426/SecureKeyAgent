#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Create a self-signed, locally trusted Code Signing certificate in the current user's
# login keychain so SecureKeyAgent builds have a stable signing identity without root ownership.
set -eu
umask 077

cert_name="${1:-SecureKeyAgent Local}"

if ! printf '%s' "$cert_name" | grep -Eq '^[A-Za-z0-9 ._()-]{1,64}$'; then
  echo "Invalid certificate name. Use 1-64 ASCII letters, digits, spaces, or . _ ( ) -." >&2
  exit 2
fi

if security find-identity -v -p codesigning 2>/dev/null | grep -Fq "\"$cert_name\""; then
  echo "Code signing identity '$cert_name' already exists:"
  security find-identity -v -p codesigning | grep -F "\"$cert_name\""
  exit 0
fi

tmp=$(mktemp -d)
cleanup() {
  for secret in "$tmp/key.pem" "$tmp/id.p12"; do
    if [ -f "$secret" ] && [ ! -L "$secret" ]; then
      size=$(stat -f '%z' "$secret" 2>/dev/null || echo 0)
      if [ "$size" -gt 0 ]; then
        dd if=/dev/zero of="$secret" bs=1 count="$size" conv=notrunc 2>/dev/null || true
      fi
    fi
  done
  rm -rf "$tmp"
}
trap cleanup EXIT

cat > "$tmp/cert.cfg" <<EOF
[ req ]
default_bits       = 3072
distinguished_name = req_dn
prompt             = no
x509_extensions    = v3_codesign

[ req_dn ]
CN = $cert_name

[ v3_codesign ]
keyUsage               = critical, digitalSignature
extendedKeyUsage       = critical, codeSigning
basicConstraints       = critical, CA:false
subjectKeyIdentifier   = hash
EOF

/usr/bin/openssl req -x509 -newkey rsa:3072 -sha256 -days 3650 -nodes \
  -config "$tmp/cert.cfg" \
  -keyout "$tmp/key.pem" \
  -out "$tmp/cert.pem" 2>/dev/null

login_kc="$HOME/Library/Keychains/login.keychain-db"
# Import PEM key and X.509 cert directly (no passphrase in argv, no silent -T /usr/bin/codesign grant).
security import "$tmp/key.pem" -k "$login_kc" -t priv -f openssl >/dev/null
security import "$tmp/cert.pem" -k "$login_kc" -t cert -f x509 >/dev/null
security add-trusted-cert -p codeSign -k "$login_kc" "$tmp/cert.pem"

echo "Created and trusted local code signing identity: $cert_name"
echo "Note: macOS Keychain will prompt for approval when codesign uses this certificate."
echo "Build and package with:"
echo "  make release SIGN_IDENTITY=\"$cert_name\""
