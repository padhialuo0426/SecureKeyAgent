#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
umask 022
app=.build/SecureKeyAgent.app
version=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
filename="SecureKeyAgent-$version-macOS-arm64.dmg"
out=".build/dist/$filename"
mkdir -p .build/dmg/Sources .build/dist
if [ ! -x .build/dmg-tools/bin/dmgbuild ]; then
  python3 -m venv .build/dmg-tools
  .build/dmg-tools/bin/python -m pip install dmgbuild==2.0.0 ds_store==1.3.4 mac_alias==2.2.4
fi
python3 Scripts/Release/source-archive.py .build/dmg/Sources/ThirdPartySources.zip
cp LICENSE NOTICE .build/dmg/Sources/
swift Scripts/Release/DiskBackground.swift
codesign --verify --deep --strict "$app"
work=$(mktemp -d .build/dmg/pack.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
image="$work/SecureKeyAgent.dmg"
.build/dmg-tools/bin/dmgbuild -s Scripts/Release/dmg-settings.py SecureKeyAgent "$image"
if [ "$1" != "-" ]; then
  case "$1" in
    "Developer ID Application:"*) codesign --timestamp --sign "$1" "$image" ;;
    *) codesign --timestamp=none --sign "$1" "$image" ;;
  esac
  codesign --verify --strict "$image"
fi
hdiutil verify "$image"
sh Scripts/Checks/verify-dmg.sh "$image"
# A signature for an earlier build of the same version must not be reused.
rm -f "$out.update.md"
mv "$image" "$out"
(cd .build/dist && shasum -a 256 "$filename" > SHA256SUMS)
printf '%s\n' "$out"
