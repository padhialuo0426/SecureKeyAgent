#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
stage=$(mktemp -d)
mount="$stage/mounted"
mkdir "$mount"
attached=false
cleanup() {
  if "$attached"; then hdiutil detach "$mount" || return; fi
  rm -rf "$stage"
}
trap cleanup EXIT
hdiutil attach -readonly -nobrowse -mountpoint "$mount" "$1"
attached=true
test "$(readlink "$mount/Applications")" = /Applications
unzip -tq "$mount/Sources/ThirdPartySources.zip"
codesign --verify --strict --deep "$mount/SecureKeyAgent.app"
app="$stage/Installed/SecureKeyAgent.app"
ditto "$mount/SecureKeyAgent.app" "$app"
hdiutil detach "$mount"
attached=false
codesign --verify --strict --deep "$app"
cmp LICENSE "$app/Contents/Resources/LICENSE.txt"
cmp Sources/ThirdParty/Argon2/LICENSE "$app/Contents/Resources/Argon2-LICENSE.txt"
cmp NOTICE "$app/Contents/Resources/NOTICE.txt"
cmp Resources/Updates/allowed_signers "$app/Contents/Resources/UpdateSigners"
helpers="$app/Contents/Helpers"
for binary in "$app/Contents/MacOS/KeyManager" "$helpers/secure-key-agent-manager"; do
  if LC_ALL=C grep -aFq "/Users/" "$binary"; then
    echo "Local build path found in $(basename "$binary")" >&2
    exit 1
  fi
done
for agent in ssh gpg; do
  plist="$app/Contents/Library/LaunchAgents/local.SecureKeyAgent.manager.$agent.plist"
  plutil -lint "$plist"
  test "$(plutil -extract BundleProgram raw "$plist")" = "Contents/Helpers/secure-key-agent-manager"
  test "$(plutil -extract ProgramArguments.1 raw "$plist")" = "_service"
  test "$(plutil -extract ProgramArguments.2 raw "$plist")" = "run"
  test "$(plutil -extract ProgramArguments.3 raw "$plist")" = "$agent"
done
for link in secure-key-agent askpass named-askpass job-askpass pinentry; do
  test "$(readlink "$helpers/$link")" = secure-key-agent-manager
done
test "$("$helpers/secure-key-agent" vault-path)" = "$HOME/.local/share/secure-key-agent"
"$helpers/secure-key-agent" security-status
for file in "$helpers/gpg" "$helpers/gpg-agent" "$app"/Contents/Frameworks/*.dylib; do
  codesign --verify --strict "$file"
  if otool -L "$file" | grep -E '^[[:space:]]+/(opt/homebrew|usr/local)/'; then exit 1; fi
done
for tool in gpg gpg-agent; do
  env -i PATH=/usr/bin:/bin HOME="$stage" "$helpers/$tool" --version >/dev/null
done
