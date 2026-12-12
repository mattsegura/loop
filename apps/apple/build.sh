#!/bin/sh
set -eu
cd "$(dirname "$0")"
xcodegen generate
for app in LoopPhone LoopTV; do
  platform=iOS
  if [ "$app" = LoopTV ]; then platform=tvOS; fi
  xcodebuild -quiet -project LoopCompanion.xcodeproj -scheme "$app" \
    -destination "generic/platform=$platform" -derivedDataPath "$PWD/../../target/apple" \
    -configuration Debug CODE_SIGNING_ALLOWED=NO build
  echo "Built $app"
done
