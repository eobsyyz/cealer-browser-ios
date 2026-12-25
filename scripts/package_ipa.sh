#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_DIR="$REPO_ROOT/ios/CealerBrowserApp"
BUNDLE_PATH="$APP_DIR/xtool/CealerBrowser.app"
DIST_DIR="$REPO_ROOT/dist"

HOST_OS="$(uname -s)"
VERSION_TAG="${1:-${TAG:-v1.0.0}}"
SHORT_VERSION="${VERSION_TAG#v}"
SHORT_VERSION="${SHORT_VERSION%%-*}"
if [[ ! "$SHORT_VERSION" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]]; then
  SHORT_VERSION="1.0.0"
fi

if [[ "$HOST_OS" == "Darwin" ]]; then
  STRIP="${STRIP:-$(xcrun -f strip)}"
else
  STRIP="${STRIP:-llvm-strip}"
fi

echo "==> Building Go core (SnirectCoreGo.xcframework)..."
SHORT_VERSION="$SHORT_VERSION" "$SCRIPT_DIR/build_ios_core.sh"

echo "==> Building CealerBrowser.app (release) with xtool..."
(cd "$APP_DIR" && xtool dev build -c release)

if [[ ! -d "$BUNDLE_PATH" ]]; then
  echo "error: built bundle not found at $BUNDLE_PATH" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

PAYLOAD_APP="$STAGE_DIR/Payload/CealerBrowser.app"
mkdir -p "$STAGE_DIR/Payload"
cp -R "$BUNDLE_PATH" "$PAYLOAD_APP"

APP_BIN="$PAYLOAD_APP/CealerBrowser"
FW_BIN="$PAYLOAD_APP/Frameworks/SnirectCoreGo.framework/SnirectCoreGo"

if [[ ! -f "$FW_BIN" ]]; then
  echo "error: SnirectCoreGo.framework not embedded in CealerBrowser.app/Frameworks/" >&2
  exit 1
fi

echo "==> Removing any stray entitlements/signature artifacts for clean Sideloadly re-signing..."
rm -rf "$PAYLOAD_APP/_CodeSignature" "$PAYLOAD_APP/embedded.mobileprovision"

echo "==> Stamping CFBundleShortVersionString=${SHORT_VERSION}..."
for plist in "$PAYLOAD_APP/Info.plist" "$PAYLOAD_APP/Frameworks/SnirectCoreGo.framework/Info.plist"; do
  if [[ -f "$plist" ]]; then
    python3 - "$plist" "$SHORT_VERSION" <<'PY'
import plistlib, sys
path, ver = sys.argv[1], sys.argv[2]
with open(path, "rb") as f:
    raw = f.read()
fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
data = plistlib.loads(raw)
data["CFBundleShortVersionString"] = ver
with open(path, "wb") as f:
    plistlib.dump(data, f, fmt=fmt)
PY
  fi
done

echo "==> Stripping Mach-O binaries..."
"$STRIP" -x "$APP_BIN"
"$STRIP" -x "$FW_BIN"

if [[ "$HOST_OS" == "Darwin" ]] && command -v otool >/dev/null 2>&1; then
  echo "==> Verifying @rpath and LC_LOAD_DYLIB..."
  app_hdr="$(otool -l "$APP_BIN")"
  grep -Fq "@executable_path/Frameworks" <<<"$app_hdr" || {
    echo "error: CealerBrowser missing LC_RPATH @executable_path/Frameworks" >&2
    exit 1
  }
  grep -Fq "@rpath/SnirectCoreGo.framework/SnirectCoreGo" <<<"$app_hdr" || {
    echo "error: CealerBrowser missing LC_LOAD_DYLIB @rpath/SnirectCoreGo.framework/SnirectCoreGo" >&2
    exit 1
  }
fi

IPA_NAME="CealerBrowser-ios-arm64-${VERSION_TAG}.ipa"
IPA_PATH="$DIST_DIR/$IPA_NAME"
SHA_PATH="${IPA_PATH}.sha256"

mkdir -p "$DIST_DIR"
rm -f "$IPA_PATH" "$SHA_PATH"

echo "==> Packaging zip-9 IPA: $IPA_PATH"
(cd "$STAGE_DIR" && zip -9qr "$IPA_PATH" Payload)
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIST_DIR" && sha256sum "$IPA_NAME" > "${IPA_NAME}.sha256")
else
  (cd "$DIST_DIR" && shasum -a 256 "$IPA_NAME" > "${IPA_NAME}.sha256")
fi

echo "==> Packaged successfully!"
ls -lh "$DIST_DIR"
cat "$SHA_PATH"
