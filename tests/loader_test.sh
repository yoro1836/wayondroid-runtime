#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
make -s

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

cp build/guest_hello "$tmpdir/guest_hello"
chmod 755 "$tmpdir/guest_hello"
printf 'hello from guest rootfs' > "$tmpdir/hello.txt"
ln -s /hello.txt "$tmpdir/link_to_hello"

output=$(WR_GUEST_TEST=yes "$PWD/build/wayondroid-runtime" "$tmpdir" \
    /guest_hello arg1 2>"$tmpdir/stderr") || {
    cat "$tmpdir/stderr" >&2
    exit 1
}

printf '%s\n' "$output"

printf '%s\n' "$output" | grep -qx 'guest_hello: pid=1'
printf '%s\n' "$output" | grep -qx 'guest_hello: ppid=0'
printf '%s\n' "$output" | grep -qx 'guest_hello: uid=0 euid=0 gid=0 egid=0'
printf '%s\n' "$output" | grep -qx 'guest_hello: mount=0'
printf '%s\n' "$output" | grep -qx 'guest_hello: argc=2 argv0=/guest_hello'
printf '%s\n' "$output" | grep -qx 'guest_hello: argv1=arg1'
printf '%s\n' "$output" | grep -qx 'guest_hello: env=yes'
printf '%s\n' "$output" | grep -qx 'guest_hello: read=hello from guest rootfs'
printf '%s\n' "$output" | grep -qx 'guest_hello: stat=0 uid=0 gid=0'
printf '%s\n' "$output" | grep -qx 'guest_hello: access=0'
printf '%s\n' "$output" | grep -qx 'guest_hello: proc=1'
printf '%s\n' "$output" | grep -qx 'guest_hello: symlink=hello from guest rootfs'

exec_output=$(WR_GUEST_TEST=yes "$PWD/build/wayondroid-runtime" "$tmpdir" \
    /guest_hello 2>"$tmpdir/exec_stderr") || {
    cat "$tmpdir/exec_stderr" >&2
    exit 1
}

printf '%s\n' "$exec_output"

printf '%s\n' "$exec_output" | grep -qx 'guest_hello: before_exec'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: pid=1'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: ppid=0'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: uid=0 euid=0 gid=0 egid=0'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: mount=0'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: argc=2 argv0=/guest_hello'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: argv1=after-exec'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: env=yes'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: read=hello from guest rootfs'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: stat=0 uid=0 gid=0'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: access=0'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: proc=1'
printf '%s\n' "$exec_output" | grep -qx 'guest_hello: symlink=hello from guest rootfs'

interp=$(readelf -l build/guest_dynamic |
    sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p' | head -n 1)
libc=$(ldd build/guest_dynamic | awk '/libc\.so/ {print $3; exit}')
[ -n "$interp" ] || { echo "dynamic guest has no interpreter" >&2; exit 1; }
[ -n "$libc" ] || { echo "could not find libc for dynamic guest" >&2; exit 1; }

mkdir -p "$tmpdir$(dirname "$interp")" "$tmpdir$(dirname "$libc")"
cp -L "$interp" "$tmpdir$interp"
cp -L "$libc" "$tmpdir$libc"
cp build/guest_dynamic "$tmpdir/guest_hello"

dynamic_output=$(WR_GUEST_TEST=yes "$PWD/build/wayondroid-runtime" "$tmpdir" \
    /guest_hello arg1 2>"$tmpdir/dynamic_stderr") || {
    cat "$tmpdir/dynamic_stderr" >&2
    exit 1
}

printf '%s\n' "$dynamic_output"

printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: pid=1'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: ppid=0'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: uid=0 euid=0 gid=0 egid=0'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: mount=0'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: argc=2 argv0=/guest_hello'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: argv1=arg1'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: env=yes'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: read=hello from guest rootfs'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: stat=0 uid=0 gid=0'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: access=0'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: proc=1'
printf '%s\n' "$dynamic_output" | grep -qx 'guest_hello: symlink=hello from guest rootfs'

dynamic_exec_output=$(WR_GUEST_TEST=yes "$PWD/build/wayondroid-runtime" "$tmpdir" \
    /guest_hello 2>"$tmpdir/dynamic_exec_stderr") || {
    cat "$tmpdir/dynamic_exec_stderr" >&2
    exit 1
}

printf '%s\n' "$dynamic_exec_output"

printf '%s\n' "$dynamic_exec_output" | grep -qx 'guest_hello: before_exec'
printf '%s\n' "$dynamic_exec_output" | grep -qx 'guest_hello: argv1=after-exec'
printf '%s\n' "$dynamic_exec_output" | grep -qx 'guest_hello: read=hello from guest rootfs'
printf '%s\n' "$dynamic_exec_output" | grep -qx 'guest_hello: stat=0 uid=0 gid=0'
printf '%s\n' "$dynamic_exec_output" | grep -qx 'guest_hello: access=0'
printf '%s\n' "$dynamic_exec_output" | grep -qx 'guest_hello: proc=1'
printf '%s\n' "$dynamic_exec_output" | grep -qx 'guest_hello: symlink=hello from guest rootfs'

echo "loader test: PASS"
