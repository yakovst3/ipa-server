#!/bin/bash
# Builds the app with swiftc alone (no Xcode project) and packs an unsigned IPA.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="${BUILD_DIR:-$ROOT/build}"
VERSION="${BUILD_NUMBER:-1}"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
MIN_IOS="15.0"

rm -rf "$BUILD"
mkdir -p "$BUILD/Payload/IPAServer.app"

SOURCES=("$ROOT"/Sources/*.swift)
echo "Compiling ${#SOURCES[@]} Swift files for arm64 iOS $MIN_IOS"
xcrun --sdk iphoneos swiftc \
  -sdk "$SDK" \
  -target "arm64-apple-ios$MIN_IOS" \
  -O -whole-module-optimization -parse-as-library \
  -o "$BUILD/Payload/IPAServer.app/IPAServer" \
  "${SOURCES[@]}"

cp "$ROOT/Sources/Info.plist" "$BUILD/Payload/IPAServer.app/Info.plist"
cp "$ROOT"/Icons/*.png "$BUILD/Payload/IPAServer.app/"
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $VERSION" "$BUILD/Payload/IPAServer.app/Info.plist"
/usr/libexec/PlistBuddy -c "Set :MinimumOSVersion $MIN_IOS" "$BUILD/Payload/IPAServer.app/Info.plist"

echo "Packing"
cd "$BUILD"
zip -qry "$ROOT/IPAServer-unsigned.ipa" Payload
cd "$ROOT"
ls -l IPAServer-unsigned.ipa
