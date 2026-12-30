#!/bin/sh
# Build the Wayondroid runtime and its userspace binder daemon for Android.
#
# usage: build-android.sh --abi arm64-v8a|x86_64 --ndk NDK_DIR --out OUT_DIR
#
# The binaries are named lib*.so because Android's nativeLibraryDir only
# exposes shared-library-shaped files to the app, and the helper executes them.
set -eu

usage() {
    echo "usage: $0 --abi arm64-v8a|x86_64 --ndk NDK_DIR --out OUT_DIR" >&2
    exit 2
}

abi=
ndk=
out=
while [ $# -gt 0 ]; do
    case "$1" in
        --abi) abi=${2:-}; shift 2 ;;
        --ndk) ndk=${2:-}; shift 2 ;;
        --out) out=${2:-}; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$abi" ] && [ -n "$ndk" ] && [ -n "$out" ] || usage

case "$abi" in
    arm64-v8a) target=aarch64-linux-android26 ;;
    x86_64) target=x86_64-linux-android26 ;;
    *) echo "unsupported ABI: $abi" >&2; exit 2 ;;
esac

host_tag=linux-x86_64
cc="$ndk/toolchains/llvm/prebuilt/$host_tag/bin/$target-clang"
if [ ! -x "$cc" ]; then
    echo "NDK compiler not found: $cc" >&2
    exit 1
fi

dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build="build/android-$abi"

make -s -C "$dir" \
    BUILD="$build" \
    CC="$cc" \
    CFLAGS="-std=c11 -O2 -g -Wall -Wextra -fno-stack-protector -fPIE" \
    LDFLAGS="-pie" \
    "$build/wayondroid-runtime" "$build/binderd"

mkdir -p "$out"
cp -f "$dir/$build/wayondroid-runtime" "$out/libwayondroid_runtime.so"
cp -f "$dir/$build/binderd" "$out/libwayondroid_binderd.so"
chmod 755 "$out/libwayondroid_runtime.so" "$out/libwayondroid_binderd.so"
