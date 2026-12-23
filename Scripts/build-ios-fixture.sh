#!/bin/bash
# Rebuilds the deliberately insecure iOS bundles used to regression-test
# AudiThor's checks: TestFixtures/VulnApp.xcarchive, VulnApp.ipa,
# VulnApp-appstore.ipa and VulnKit.xcframework.
# Requires Xcode (set DEVELOPER_DIR to pick one). No Xcode project.
# The throwaway keys and certificates are generated once and reused from the
# previous build so rebuilds are stable. Never use them for anything real.
set -euo pipefail
export LC_ALL=C TZ=UTC ZERO_AR_DATE=1
umask 022

FIXTURES="$(cd "$(dirname "$0")/../TestFixtures" && pwd)"
ARCHIVE="$FIXTURES/VulnApp.xcarchive"
XCFRAMEWORK="$FIXTURES/VulnKit.xcframework"
OPENSSL=/usr/bin/openssl

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cp -R "$FIXTURES/vulnios-src" "$WORK/src"
mkdir "$WORK/obj" "$WORK/out"
cd "$WORK"

device() { xcrun --sdk iphoneos "$@"; }

SDK_VERSION="$(device --show-sdk-version)"
XCODE_VERSION="$(xcrun xcodebuild -version | awk '/^Xcode/ { split($2, v, "."); printf "%d%d%d", v[1], v[2], v[3] }')"
CFLAGS=(-O0 -fno-builtin -fno-stack-protector -fno-objc-arc -D_FORTIFY_SOURCE=0 -Wno-deprecated-declarations)

binary_plist() { plutil -convert binary1 -o "$2" "$1"; }
sign() { codesign --force --sign - --timestamp=none "$@"; }

# Copies a file from the previous build if there is one; fails otherwise.
reuse() { [[ -f "$1" ]] && cp "$1" "$2"; }

private_key() { reuse "$1" "$2" || "$OPENSSL" genrsa -out "$2" 2048 2>/dev/null; }

# Zips the contents of a directory with fixed order and timestamps.
make_ipa() { # <directory> <output>
  find "$1" -exec touch -h -t 202601010000 {} +
  (cd "$1" && find . -mindepth 1 | sort | zip -X -q -y "$2" -@)
}

# Static Swift library for a stub module: swift_stub <sdk> <target> <module> <dir>
swift_stub() {
  mkdir -p "$4"
  xcrun --sdk "$1" swiftc -target "$2" -module-name "$3" -parse-as-library -Onone -wmo \
    -emit-module -emit-module-path "$4/$3.swiftmodule" -emit-object \
    -o "$4/$3.o" "src/stubs/$3.swift"
  xcrun --sdk "$1" libtool -static -o "$4/lib$3.a" "$4/$3.o"
}

# ---- VulnApp.xcarchive -------------------------------------------------------
APP="$WORK/out/VulnApp.xcarchive/Products/Applications/VulnApp.app"
AFN="$APP/Frameworks/AFNetworking.framework"
APPEX="$APP/PlugIns/ShareExt.appex"
mkdir -p "$AFN" "$APPEX" "$APP/Resources.bundle"
TARGET=arm64-apple-ios12.0

device clang -target "$TARGET" "${CFLAGS[@]}" -dynamiclib \
  -install_name @rpath/AFNetworking.framework/AFNetworking \
  -framework Foundation -o "$AFN/AFNetworking" src/afnetworking/AFHTTPSessionManager.m
binary_plist src/afnetworking/Info.plist "$AFN/Info.plist"

device clang -target "$TARGET" "${CFLAGS[@]}" -c -o obj/main.o src/app/main.m
device clang -target "$TARGET" "${CFLAGS[@]}" -c -o obj/legacy.o src/app/legacy.c
device clang -target "$TARGET" -o "$APP/VulnApp" obj/main.o obj/legacy.o "$AFN/AFNetworking" \
  -framework Foundation -framework Security -framework UIKit \
  -Wl,-U,'_OBJC_CLASS_$_UIWebView' -Wl,-rpath,@executable_path/Frameworks
# ld ignores -no_pie on arm64, so clear MH_PIE (0x200000) in mach_header_64.flags.
perl -e '
  open my $f, "+<:raw", $ARGV[0] or die "$ARGV[0]: $!";
  seek $f, 24, 0; read($f, my $flags, 4) == 4 or die "short read";
  seek $f, 24, 0; print $f pack("V", unpack("V", $flags) & ~0x200000);
  close $f or die "close: $!";
' "$APP/VulnApp"

swift_stub iphoneos "$TARGET" Alamofire obj/ext
device swiftc -target "$TARGET" -module-name ShareExt -parse-as-library -Onone -wmo \
  -application-extension -I obj/ext -Xlinker -force_load -Xlinker obj/ext/libAlamofire.a \
  -Xlinker -e -Xlinker _NSExtensionMain \
  -emit-executable -o "$APPEX/ShareExt" src/share-ext/ShareViewController.swift
binary_plist src/share-ext/Info.plist "$APPEX/Info.plist"

# Filled in before converting: plutil -replace on a binary plist reorders keys between runs.
sed -e "/<key>DTSDKName</{n;s/>.*</>iphoneos$SDK_VERSION</;}" \
    -e "/<key>DTXcode</{n;s/>.*</>$XCODE_VERSION</;}" src/app/Info.plist > app-Info.plist
binary_plist app-Info.plist "$APP/Info.plist"
cp src/app/config.json src/app/GoogleService-Info.plist "$APP/"

RES="$APP/Resources.bundle"
PREVIOUS="$ARCHIVE/Products/Applications/VulnApp.app"
binary_plist src/app/Resources-Info.plist "$RES/Info.plist"
private_key "$PREVIOUS/Resources.bundle/server_private.pem" "$RES/server_private.pem"
reuse "$PREVIOUS/Resources.bundle/pinned.cer" "$RES/pinned.cer" ||
  "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=fixture.example.com" \
    -keyout pinned.key -outform DER -out "$RES/pinned.cer" 2>/dev/null
reuse "$PREVIOUS/client.p12" "$APP/client.p12" || {
  "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=AudiThor Fixture Client" \
    -keyout client.key -out client.crt 2>/dev/null
  "$OPENSSL" pkcs12 -export -inkey client.key -in client.crt -name fixture-client \
    -passout pass:fixture-p12-password -out "$APP/client.p12"
}
cp src/archive-Info.plist out/VulnApp.xcarchive/Info.plist

# Inside out: framework, extension, app.
sign "$AFN"
sign --entitlements src/share-ext/entitlements.plist "$APPEX"
sign --entitlements src/app/entitlements.plist "$APP"

# ---- VulnApp.ipa -------------------------------------------------------------
mkdir -p ipa/Payload appstore/Payload
cp -R "$APP" ipa/Payload/
make_ipa ipa "$WORK/out/VulnApp.ipa"

# ---- VulnApp-appstore.ipa ----------------------------------------------------
# Imitates an App Store download: main app only, cryptid set to 1.
cp -R "$APP" appstore/Payload/
STORE_APP=appstore/Payload/VulnApp.app
rm -rf "$STORE_APP/PlugIns" "$STORE_APP/Frameworks"
perl -e '
  open my $f, "+<:raw", $ARGV[0] or die "$ARGV[0]: $!";
  read($f, my $header, 32) == 32 or die "short read";
  my $ncmds = (unpack("V8", $header))[4];
  my $offset = 32;
  for (1 .. $ncmds) {
    seek $f, $offset, 0; read($f, my $command, 8) == 8 or die "short read";
    my ($cmd, $size) = unpack("V2", $command);
    if ($cmd == 0x2C) {  # LC_ENCRYPTION_INFO_64: cmd, cmdsize, off, size, cryptid
      seek $f, $offset + 16, 0; print $f pack("V", 1);
      close $f or die "close: $!";
      exit 0;
    }
    $offset += $size;
  }
  die "no LC_ENCRYPTION_INFO_64\n";
' "$STORE_APP/VulnApp"
binary_plist src/app/iTunesMetadata.plist appstore/iTunesMetadata.plist
make_ipa appstore "$WORK/out/VulnApp-appstore.ipa"

# ---- VulnKit.xcframework -----------------------------------------------------
# build_kit <sdk> <target> <output binary>
build_kit() {
  local obj="obj/kit-$2"
  swift_stub "$1" "$2" Lottie "$obj"
  xcrun --sdk "$1" swiftc -target "$2" -module-name VulnKitAnimations -parse-as-library -Onone -wmo \
    -I "$obj" -emit-object -o "$obj/Animations.o" src/vulnkit/Animations.swift
  xcrun --sdk "$1" clang -target "$2" "${CFLAGS[@]}" -c -o "$obj/VulnKit.o" src/vulnkit/VulnKit.m
  # swiftc drives the link so the Swift runtime is found.
  xcrun --sdk "$1" swiftc -target "$2" -emit-library -o "$3" \
    "$obj/VulnKit.o" "$obj/Animations.o" -Xlinker -force_load -Xlinker "$obj/libLottie.a" \
    -framework Foundation -Xlinker -install_name -Xlinker @rpath/VulnKit.framework/VulnKit
  # The linker ad hoc signs arm64 output; the SDK is meant to ship unsigned.
  codesign --remove-signature "$3" 2>/dev/null || true
}

# Everything in a slice other than the binary.
kit_resources() {
  local bundle="$1/VulnKit_VulnKit.bundle"
  mkdir -p "$bundle" "$1/Headers" "$1/Modules"
  binary_plist src/vulnkit/Info.plist "$1/Info.plist"
  cp src/vulnkit/VulnKit.h "$1/Headers/"
  cp src/vulnkit/module.modulemap "$1/Modules/"
  binary_plist src/vulnkit/Bundle-Info.plist "$bundle/Info.plist"
  cp src/vulnkit/GoogleService-Info.plist kit_private.pem "$bundle/"
}

private_key "$XCFRAMEWORK/ios-arm64/VulnKit.framework/VulnKit_VulnKit.bundle/kit_private.pem" kit_private.pem

KIT=out/VulnKit.xcframework
DEVICE_KIT="$KIT/ios-arm64/VulnKit.framework"
SIM_KIT="$KIT/ios-arm64_x86_64-simulator/VulnKit.framework"
mkdir -p "$DEVICE_KIT" "$SIM_KIT" obj/sim-arm64 obj/sim-x86_64

build_kit iphoneos arm64-apple-ios14.0 "$DEVICE_KIT/VulnKit"
build_kit iphonesimulator arm64-apple-ios14.0-simulator obj/sim-arm64/VulnKit
build_kit iphonesimulator x86_64-apple-ios14.0-simulator obj/sim-x86_64/VulnKit
xcrun lipo -create obj/sim-arm64/VulnKit obj/sim-x86_64/VulnKit -output "$SIM_KIT/VulnKit"
kit_resources "$DEVICE_KIT"
kit_resources "$SIM_KIT"

# Written here because xcodebuild -create-xcframework does not keep a stable order.
library() { # <identifier> <variant or empty> <architecture>...
  local identifier="$1" variant="$2"
  shift 2
  printf '        <dict>\n'
  printf '            <key>BinaryPath</key>\n            <string>VulnKit.framework/VulnKit</string>\n'
  printf '            <key>LibraryIdentifier</key>\n            <string>%s</string>\n' "$identifier"
  printf '            <key>LibraryPath</key>\n            <string>VulnKit.framework</string>\n'
  printf '            <key>SupportedArchitectures</key>\n            <array>\n'
  printf '                <string>%s</string>\n' "$@"
  printf '            </array>\n'
  printf '            <key>SupportedPlatform</key>\n            <string>ios</string>\n'
  if [[ -n "$variant" ]]; then
    printf '            <key>SupportedPlatformVariant</key>\n            <string>%s</string>\n' "$variant"
  fi
  printf '        </dict>\n'
}
{
  cat <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>AvailableLibraries</key>
    <array>
PLIST
  library ios-arm64 '' arm64
  library ios-arm64_x86_64-simulator simulator arm64 x86_64
  cat <<'PLIST'
    </array>
    <key>CFBundlePackageType</key>
    <string>XFWK</string>
    <key>XCFrameworkFormatVersion</key>
    <string>1.0</string>
</dict>
</plist>
PLIST
} > "$KIT/Info.plist"

# ---- Install -----------------------------------------------------------------
rm -rf "$ARCHIVE" "$XCFRAMEWORK" "$FIXTURES/VulnApp.ipa" "$FIXTURES/VulnApp-appstore.ipa"
mv out/VulnApp.xcarchive out/VulnKit.xcframework out/VulnApp.ipa out/VulnApp-appstore.ipa "$FIXTURES/"
echo "Built TestFixtures/VulnApp.xcarchive and VulnApp.ipa (ad hoc signed)"
echo "Built TestFixtures/VulnApp-appstore.ipa (marked encrypted)"
echo "Built TestFixtures/VulnKit.xcframework (unsigned)"
