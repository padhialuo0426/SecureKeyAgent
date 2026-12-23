#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
umask 077
app=".build/SecureKeyAgent Preview.app"
bin=$(swift build -c release --show-bin-path)
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
install -m 700 "$bin/KeyManager" "$app/Contents/MacOS/KeyManager"
install -m 700 .build/signed/secure-key-agent "$app/Contents/Helpers/secure-key-agent"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>KeyManager</string>
<key>CFBundleName</key><string>SecureKeyAgent Preview</string>
<key>CFBundleIdentifier</key><string>local.SecureKeyAgent.preview</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>0.1</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleIconFile</key><string>Keys.icns</string>
<key>LSMinimumSystemVersion</key><string>26.0</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleLocalizations</key><array><string>en</string><string>zh-Hans</string><string>zh-Hant</string><string>ja</string><string>ko</string></array>
</dict></plist>
PLIST
mkdir -p .build/Keys.iconset
swift Scripts/Icon.swift
iconutil -c icns .build/Keys.iconset -o "$app/Contents/Resources/Keys.icns"
codesign --force --options runtime --timestamp=none --sign "$1" "$app"
codesign --verify --deep --strict "$app"
printf '%s\n' "$app"
