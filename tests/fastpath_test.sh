#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
make -s

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

printf 'hello from guest rootfs' > "$tmpdir/hello.txt"

output=$("$PWD/build/wayondroid-runtime" "$tmpdir" 2>"$tmpdir/stderr") || {
    cat "$tmpdir/stderr" >&2
    exit 1
}

printf '%s\n' "$output"

printf '%s\n' "$output" | grep -qx 'fake_pid=4242'
printf '%s\n' "$output" | grep -qx 'read=hello from guest rootfs'

echo "fastpath test: PASS"
