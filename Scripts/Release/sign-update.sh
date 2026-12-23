#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Sign the fixed manifest, never the release description or a user-provided command.
set -eu
umask 077
app=.build/SecureKeyAgent.app
version=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
file="SecureKeyAgent-$version-macOS-arm64.dmg"
image=".build/dist/$file"
key=${UPDATE_SIGNING_KEY:-}
signers=Resources/Updates/allowed_signers
namespace=securekeyagent-update-v1
test -f "$image" || { echo "Missing disk image" >&2; exit 1; }
grep -q '^securekeyagent-release namespaces="securekeyagent-update-v1" ' "$signers" || { echo "No update public key configured" >&2; exit 1; }
cmp "$signers" "$app/Contents/Resources/UpdateSigners"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
size=$(stat -f '%z' "$image")
digest=$(shasum -a 256 "$image" | awk '{print $1}')
printf '%s\n' padhialuo0426/SecureKeyAgent "v$version" "$file" "$size" "$digest" > "$dir/manifest"
if [ -n "$key" ]; then
  test -f "$key" || { echo "Missing signing identity" >&2; exit 1; }
  /usr/bin/ssh-keygen -Y sign -f "$key" -n "$namespace" "$dir/manifest"
else
  /usr/bin/swiftc -swift-version 6 -O Scripts/Release/EnclaveSigner.swift -o "$dir/EnclaveSigner"
  "$dir/EnclaveSigner" sign "$dir/manifest" "$signers"
fi
/usr/bin/ssh-keygen -Y verify -I securekeyagent-release -n "$namespace" -f "$signers" -s "$dir/manifest.sig" < "$dir/manifest"
test "$(shasum -a 256 "$image" | awk '{print $1}')" = "$digest" || { echo "Image changed during signing" >&2; exit 1; }
printf '<!-- SecureKeyAgent-Update-v1:%s -->\n' "$(base64 < "$dir/manifest.sig" | tr -d '\r\n')" > "$dir/marker"
mv "$dir/marker" ".build/dist/$file.update.md"
echo "Append .build/dist/$file.update.md to the GitHub release notes."
