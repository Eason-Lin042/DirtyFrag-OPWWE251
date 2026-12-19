#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT_DIR"

MODE="build"
for arg in "$@"; do
    case "$arg" in
        --clean)
            rm -rf build
            echo "Cleaned build/"
            exit 0
            ;;
        --install)
            MODE="install"
            ;;
        --run)
            MODE="run"
            ;;
        -h|--help)
            echo "Usage: $0 [--clean | --install | --run]"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/d/Android/SDK}}"
NDK_DIR="${ANDROID_NDK_HOME:-$(ls -d "$SDK_ROOT"/ndk/* 2>/dev/null | sort -V | tail -n 1)}"
BT_DIR="${ANDROID_BUILD_TOOLS:-$(ls -d "$SDK_ROOT"/build-tools/* 2>/dev/null | sort -V | tail -n 1)}"
ANDROID_JAR="${ANDROID_JAR:-$SDK_ROOT/platforms/android-34/android.jar}"

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        HOST_TAG="windows-x86_64"
        EXE_SUFFIX=".exe"
        ;;
    Darwin*)
        HOST_TAG="darwin-x86_64"
        EXE_SUFFIX=""
        ;;
    *)
        HOST_TAG="linux-x86_64"
        EXE_SUFFIX=""
        ;;
esac

CC="${CC:-$NDK_DIR/toolchains/llvm/prebuilt/$HOST_TAG/bin/armv7a-linux-androideabi34-clang}"
AAPT="$BT_DIR/aapt$EXE_SUFFIX"
ZIPALIGN="$BT_DIR/zipalign$EXE_SUFFIX"
D8_JAR="$BT_DIR/lib/d8.jar"
APKSIGNER_JAR="$BT_DIR/lib/apksigner.jar"

KEYSTORE="${KEYSTORE:-$ROOT_DIR/dfroot.keystore}"
KEY_ALIAS="${KEY_ALIAS:-dfroot}"
KEY_PASS="${KEY_PASS:-android}"

if [ ! -f "$CC" ]; then
    echo "NDK clang not found: $CC" >&2
    exit 1
fi
if [ ! -f "$ANDROID_JAR" ]; then
    echo "android.jar not found: $ANDROID_JAR" >&2
    exit 1
fi

BUILD_DIR="$ROOT_DIR/build"
NATIVE_OUT="$BUILD_DIR/native"
APK_WORK="$BUILD_DIR/apk"
APK_OUT="$BUILD_DIR/dfroot32.apk"

mkdir -p "$NATIVE_OUT" "$APK_WORK/classes" "$APK_WORK/dex"

echo "[1/6] Building native components..."
"$CC" -nostdlib -static -Wl,--build-id=none \
    -o "$NATIVE_OUT/splicehelper32" native/splicehelper32.S
"$CC" -c -o "$NATIVE_OUT/libcxx32.o" native/libcxx32.S
"$CC" -O2 -Wall -Wextra -fPIC -pie \
    -Wa,-I"$NATIVE_OUT" -Wa,-I"$ROOT_DIR/prebuilt" \
    -o "$NATIVE_OUT/libdfroot.so" \
    native/exp32.c native/elf_parser32.c "$NATIVE_OUT/libcxx32.o"
"$CC" -O2 -Wall -Wextra -fPIC -pie \
    -o "$NATIVE_OUT/libbootstrap.so" native/bootstrap32.c

echo "[2/6] Packaging manifest..."
"$AAPT" package -f \
    -M app/AndroidManifest.xml \
    -I "$ANDROID_JAR" \
    -F "$APK_WORK/base.apk"

echo "[3/6] Compiling Java sources..."
rm -rf "$APK_WORK/classes"/*
javac -source 8 -target 8 -Xlint:all,-options -encoding UTF-8 \
    -classpath "$ANDROID_JAR" \
    -d "$APK_WORK/classes" \
    app/src/df/root/*.java

echo "[4/6] Converting bytecode to DEX..."
rm -f "$APK_WORK/dex/classes.dex"
CLASS_FILES=()
while IFS= read -r -d '' f; do
    CLASS_FILES+=("$f")
done < <(find "$APK_WORK/classes" -name '*.class' -print0)
java -cp "$D8_JAR" com.android.tools.r8.D8 \
    --min-api 32 \
    --lib "$ANDROID_JAR" \
    --output "$APK_WORK/dex" \
    "${CLASS_FILES[@]}"

echo "[5/6] Assembling and aligning APK..."
python - "$APK_WORK" "$NATIVE_OUT" <<'PY'
import os
import sys
import zipfile

apk_work, native_out = sys.argv[1], sys.argv[2]
src = os.path.join(apk_work, "base.apk")
dst = os.path.join(apk_work, "unsigned.apk")

with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        zout.writestr(item, zin.read(item.filename))
    zout.write(os.path.join(apk_work, "dex", "classes.dex"), "classes.dex")
    for name in ("libdfroot.so", "libbootstrap.so"):
        zi = zipfile.ZipInfo(f"lib/armeabi-v7a/{name}")
        zi.external_attr = 0o100755 << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        with open(os.path.join(native_out, name), "rb") as fh:
            zout.writestr(zi, fh.read())
PY

"$ZIPALIGN" -f 4 "$APK_WORK/unsigned.apk" "$APK_WORK/aligned.apk"

echo "[6/6] Signing APK..."
if [ ! -f "$KEYSTORE" ]; then
    echo "Generating local debug keystore: $KEYSTORE"
    keytool -genkeypair -v \
        -keystore "$KEYSTORE" \
        -storepass "$KEY_PASS" \
        -keypass "$KEY_PASS" \
        -alias "$KEY_ALIAS" \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=DFRoot, OU=Dev, O=Local, L=Local, S=Local, C=US"
fi

java -cp "$APKSIGNER_JAR" com.android.apksigner.ApkSignerTool sign \
    --ks "$KEYSTORE" \
    --ks-pass "pass:$KEY_PASS" \
    --key-pass "pass:$KEY_PASS" \
    --out "$APK_OUT" \
    "$APK_WORK/aligned.apk"

echo "Built: $APK_OUT"

if [ "$MODE" = "install" ] || [ "$MODE" = "run" ]; then
    adb install -r "$APK_OUT"
fi

if [ "$MODE" = "run" ]; then
    adb logcat -c
    adb shell am force-stop df.root
    adb shell am start -n df.root/.MainActivity >/dev/null
    sleep 5
    adb logcat -d -s DFRoot32:I | tail -40
fi
