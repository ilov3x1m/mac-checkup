#!/bin/bash
# Builds "build/Mac Checkup.app".
#   --install   moves it to /Applications
#   --share     builds it for Apple silicon and Intel, and packs the download "build/Mac-Checkup.zip"
set -euo pipefail
cd "$(dirname "$0")/.."

version="2.0"                   # the tag of a release has to be the same, see .github/workflows/build.yml
app="build/Mac Checkup.app" way="${1:-}"
# Replacing a program while it runs can crash it.
in_use() { pgrep -f "^$1/Contents/MacOS/MacCheckup" > /dev/null; }
if in_use "$PWD/$app" || { [ "$way" = "--install" ] && in_use "/Applications/Mac Checkup.app"; }; then echo "Quit Mac Checkup first, then run this again."; exit 1; fi

if [ "$way" = "--share" ]; then chips="arm64 x86_64"; else chips="$(uname -m)"; fi
parts="$(mktemp -d)"
trap 'rm -r "$parts"' EXIT
for chip in $chips; do
    swift build -c release --arch "$chip" --product MacCheckup
    swift build -c release --arch "$chip" --product TunnelHelper      # the only part that runs with administrator rights
    made="$(swift build -c release --arch "$chip" --show-bin-path)"
    for program in MacCheckup TunnelHelper; do cp "$made/$program" "$parts/$program-$chip"; done      # the next chip may use the same folder
done
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
for program in MacCheckup TunnelHelper; do lipo -create "$parts/$program-"* -output "$app/Contents/MacOS/$program"; done

"$app/Contents/MacOS/MacCheckup" --icon build/AppIcon.iconset       # the app draws its icon itself
iconutil -c icns build/AppIcon.iconset -o "$app/Contents/Resources/AppIcon.icns"
rm -r build/AppIcon.iconset

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>Mac Checkup</string>
    <key>CFBundleIdentifier</key><string>app.mac-checkup</string>
    <key>CFBundleExecutable</key><string>MacCheckup</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$version</string>
    <key>CFBundleVersion</key><string>2</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSDownloadsFolderUsageDescription</key><string>Mac Checkup looks for viruses in Downloads. It only reads the files, and sends nothing anywhere.</string>
    <key>NSDesktopFolderUsageDescription</key><string>Mac Checkup looks for viruses on the Desktop. It only reads the files, and sends nothing anywhere.</string>
    <key>NSDocumentsFolderUsageDescription</key><string>Mac Checkup looks for viruses in Documents. It only reads the files, and sends nothing anywhere.</string>
    <key>NSRemovableVolumesUsageDescription</key><string>Mac Checkup looks inside disk images, and at files that you choose. It only reads them, and sends nothing anywhere.</string>
    <key>NSNetworkVolumesUsageDescription</key><string>Mac Checkup looks at files that you choose. It only reads them, and sends nothing anywhere.</string>
    <key>NSLocalNetworkUsageDescription</key><string>Only needed for a VPN server in your own network.</string>
</dict>
</plist>
PLIST
codesign --force --sign - "$app/Contents/MacOS/TunnelHelper"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
echo "Built $app"

case "$way" in
--install)
    rm -rf "/Applications/Mac Checkup.app"
    mv "$app" /Applications/         # moved, not copied: Spotlight would show two apps with the same name
    echo "Installed in /Applications" ;;
--share)
    rm -f build/Mac-Checkup.zip
    ditto -c -k --keepParent "$app" build/Mac-Checkup.zip
    echo "Packed build/Mac-Checkup.zip" ;;
esac
