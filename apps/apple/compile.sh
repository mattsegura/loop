#!/bin/sh
# Compile unsigned device bundles on machines with SDKs but no simulator runtime.
set -eu
cd "$(dirname "$0")"
dest="$PWD/../../target/apple/unsigned"
mkdir -p "$dest"
for app in LoopPhone LoopTV; do
    case "$app" in
        LoopPhone) sdk=iphoneos; triple=arm64-apple-ios17.0; family=1; id=companion ;;
        LoopTV) sdk=appletvos; triple=arm64-apple-tvos17.0; family=3; id=display ;;
    esac
    path="$(xcrun --sdk "$sdk" --show-sdk-path)"
    bundle="$dest/$app.app"
    mkdir -p "$bundle"
    xcrun --sdk "$sdk" swiftc -parse-as-library -sdk "$path" -target "$triple" \
      -module-name "$app" -module-cache-path "$dest/Modules" Loop/*.swift -o "$bundle/$app"
    python3 -ISB - "$bundle" "$app" "$family" "$id" <<'PY'
import plistlib, sys
bundle, name, family, identifier = sys.argv[1:]
with open(bundle + '/Info.plist', 'wb') as out:
    plistlib.dump(dict(CFBundleName=name, CFBundleDisplayName="Loop", CFBundleExecutable=name,
                       CFBundleIdentifier="sh.useloop."+identifier, CFBundlePackageType="APPL",
                       CFBundleShortVersionString="0.1.0", CFBundleVersion="1", MinimumOSVersion="17.0",
                       NSLocalNetworkUsageDescription="Connect to your selected Loop device.",
                       UIDeviceFamily=[int(family)], UILaunchScreen={}), out)
PY
    file "$bundle/$app"
done
