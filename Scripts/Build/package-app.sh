#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
umask 022
minimum=26.0
timestamp=--timestamp=none
if [ "$1" != - ]; then timestamp=--timestamp; fi
case "${2:-}" in
  manager)
    name="SecureKeyAgent"
    identifier="local.SecureKeyAgent.manager"
    helper="secure-key-agent-manager"
    expected="$HOME/.local/share/secure-key-agent"
    swift build --scratch-path .build/manager -c release -Xswiftc -DSECURE_KEY_MANAGER
    bin=$(swift build --scratch-path .build/manager -c release --show-bin-path)
    ;;
  preview)
    name="SecureKeyAgent Preview"
    identifier="local.SecureKeyAgent.preview"
    helper="secure-key-agent"
    expected="$HOME/Library/Application Support/SecureKeyAgent Preview"
    bin=$(swift build -c release --show-bin-path)
    ;;
  *) echo "Choose manager or preview" >&2; exit 2 ;;
esac
app=".build/$name.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
install -m 644 LICENSE "$app/Contents/Resources/LICENSE.txt"
install -m 644 Sources/ThirdParty/Argon2/LICENSE "$app/Contents/Resources/Argon2-LICENSE.txt"
install -m 644 NOTICE "$app/Contents/Resources/NOTICE.txt"
install -m 755 "$bin/KeyManager" "$app/Contents/MacOS/KeyManager"
target="$app/Contents/Helpers/$helper"
install -m 755 "$bin/SecureKeyAgent" "$target"
# Keep local source and object paths out of distributed Mach-O debug maps.
# SwiftPM retains the unstripped products for local debugging.
/usr/bin/strip -S "$app/Contents/MacOS/KeyManager" "$target"
if [ "$2" = manager ]; then
  install -m 644 Resources/Updates/allowed_signers "$app/Contents/Resources/UpdateSigners"
  agents="$app/Contents/Library/LaunchAgents"
  mkdir -p "$agents"
  for file in Resources/LaunchAgents/*.plist; do
    plutil -lint "$file"
    install -m 644 "$file" "$agents/"
  done
  minimum=$(python3 Scripts/Build/bundle-gnupg.py "$app/Contents" "$1")
  for role in secure-key-agent named-askpass askpass job-askpass pinentry; do
    ln -sfn "$helper" "$app/Contents/Helpers/$role"
  done
fi
codesign --force --sign "$1" --identifier local.SecureKeyAgent --options runtime "$timestamp" "$target"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>KeyManager</string>
<key>CFBundleName</key><string>$name</string>
<key>CFBundleIdentifier</key><string>$identifier</string>
<key>CFBundleVersion</key><string>16</string>
<key>CFBundleShortVersionString</key><string>1.3.4</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>Keys</string>
<key>CFBundleIconName</key><string>Keys</string>
<key>LSMinimumSystemVersion</key><string>$minimum</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleLocalizations</key><array><string>en</string><string>zh-Hans</string><string>zh-Hant</string><string>ja</string><string>ko</string></array>
</dict></plist>
PLIST
# Use the native macOS icon compiler without changing the active CLI toolchain.
(
  if ! xcrun --find actool >/dev/null 2>&1; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
  fi
  xcrun actool Resources/Keys.icon --compile "$app/Contents/Resources" --platform macosx \
    --minimum-deployment-target 26.0 --app-icon Keys --output-partial-info-plist ".build/$2-icon.plist" \
    --output-format human-readable-text --warnings --errors
)
test -s "$app/Contents/Resources/Keys.icns"
test -s "$app/Contents/Resources/Assets.car"
# Ensure LaunchServices, Spotlight and iconservicesd (_iconservices) can read the bundle and icons.
chmod -R u+rwX,go+rX,go-w "$app"
codesign --force --options runtime "$timestamp" --sign "$1" "$app"
codesign --verify --deep --strict "$app"
test "$("$target" vault-path)" = "$expected"
"$target" security-status
printf '%s\n' "$app"
