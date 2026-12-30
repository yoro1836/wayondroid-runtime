# wayondroid-runtime

A rootless container runtime for Wayondroid's Android guest.

`wayondroid-runtime` is an independent, Waydroid-specific rootless container
runtime. It is not a fork of UML, proot, or tawcroot. It borrows the seccomp
fast-path technique from [linux-um-arm64](https://github.com/yoro1836/linux-um-arm64)
— `SECCOMP_RET_TRAP` + an in-process `SIGSYS` stub and a shared-memory/futex
handoff — and applies it to a runtime built for Waydroid's arm64 guest.

## Status

The runtime boots a LineageOS 23.2 (Android 16) rootfs to
`sys.boot_completed=1` with a stable `system_server` and zygote. The host
prototype covers:

- selected guest syscalls with an in-process `svc #0` patcher, plus a seccomp
  SIGSYS fallback for generic syscall wrappers;
- static PIE, static ET_EXEC, and dynamically linked ELF guests, including a
  `PT_INTERP` interpreter from the rootfs;
- in-process `execve`, guest stack/`argv`/`envp`/auxv construction;
- fake-root IDs, guest PID 1, `getppid` 0, bind table, absolute symlinks,
  `/proc/self/fd`/`exe` tracking, `fstat`/`newfstatat`/`faccessat` ownership,
  guest-side permission checks for system files, `mount`/`mkdirat`/`mknodat`,
  `unshare`/`setns`, and `rt_sigaction` shadowing;
- a userspace `binderd` and in-handler binder shim, fake BPF maps,
  AF_UNIX `connect`/`sendto` path translation, and `SO_PEERCRED`
  virtualization;
- a per-process fd-path table large enough for `system_server`, and a shared
  cross-process futex lock.

The Android build is a bionic PIE executable; see below.

## Goals

- Run a Waydroid arm64 guest inside an ordinary Android app, with no root, no
  user namespaces, no `ptrace`, and no kernel module.
- Keep the hot path small: only selected syscalls are trapped; the rest run
  natively.
- Work on stock Android arm64 devices (bionic, SELinux enforcing, app uid).

## Non-goals (for now)

- Running arbitrary Linux distributions.
- Being compatible with UML, proot, or neoproot command lines.
- Replacing the Android kernel or booting a UML guest kernel.

## Architecture

```
Wayondroid app
└─ wayondroid-runtime (supervisor / userspace kernel)
   ├─ rootfs view, bind/mount table, fake uid/gid
   ├─ PID table, process tree, capabilities/cgroup state
   ├─ binderd and the in-handler binder shim
   └─ guest processes (stubs)
        └─ /system/bin/init → system_server → apps
```

- The **supervisor** owns container state and emulates the kernel behavior the
  Android guest expects.
- Each **guest process** runs as a small **stub**. The stub patches selected
  `svc #0` sites and installs a seccomp filter; selected syscalls are handled
  in-process or forwarded to the supervisor through shared memory and a futex
  handoff. Everything else runs natively.
- The guest's `/system/bin/init` runs as a stub; PID 1, root identity, mounts,
  `/proc`, and `/sys` are emulated by the supervisor.
- Wayondroid's display and audio services stay in Wayondroid. This repo
  provides the container/runtime layer.

See [docs/design.md](docs/design.md) for the design and
[docs/fastpath.md](docs/fastpath.md) for what is borrowed from the UML port.

## Android build

```sh
./build-android.sh --abi arm64-v8a \
    --ndk "$ANDROID_NDK_HOME" --out /path/to/jniLibs/arm64-v8a
```

This builds `wayondroid-runtime` and `binderd` for Android API 26 and stages
them as `libwayondroid_runtime.so` and `libwayondroid_binderd.so`. The
Wayondroid app builds the submodule this way from Gradle and starts
`libwayondroid_runtime.so` with the guest rootfs, `/system/bin/init`, and the
`/data` and `/run/user/1000` binds. `WR_BINDERD` points at the staged
`libwayondroid_binderd.so`.

## Host prototype

```sh
make
make test
```

The host tests create a tiny rootfs, run the supervisor, and check that the
stub sees guest PID 1, reads files through the supervisor's `openat`/FD passing
path, resolves an absolute symlink, reaches `/proc/cmdline` through a bind,
and can run static and dynamic guest binaries and `execve` between them.

Implemented:

- the minimal `svc #0` allowlist (openat/close/fstat/newfstatat/faccessat/
  readlinkat/getdents64/execve/mmap/mprotect/madvise/ioctl/getsockopt/sendto/
  connect/rt_sigaction/rt_sigprocmask/inotify_add_watch/getpid/getppid/
  getuid/geteuid/getgid/getegid/bpf) and the seccomp fallback;
- in-stub `SIGSYS` handler with saved register access;
- shared-memory request/response page and a futex wait/wake handoff;
- supervisor-side guest path translation, binds, and `SCM_RIGHTS` FD passing;
- ELF loader for ET_EXEC, static PIE, and dynamic ELF with `PT_INTERP`;
- guest stack, `argv`, `envp`, and auxv construction;
- in-process `execve` reload with the same seccomp filter and stub state;
- fake-root IDs, guest PID 1, `mount`/`umount2`, `mkdirat`, `mknodat`, `fstat`,
  `newfstatat`, `faccessat`, `readlinkat`, and AF_UNIX `bind`/`connect`/
  `sendto` path translation;
- userspace `binderd` + binder shim, fake BPF maps, `SO_PEERCRED`
  virtualization, and system-path access checks.

Not yet complete: full `/proc`/`/sys` synthesis, `/proc/sys` writes, a full
process table, cgroup/GPU acceleration, 32-bit guest support, and broader
Waydroid image testing.

## Roadmap

1. **Fast path** — done.
2. **Guest process lifecycle** — done.
3. **Filesystem semantics** — largely done.
4. **Android specifics** — binder, BPF, credentials, and access checks are done.
5. **Wayondroid integration** — the runtime is a submodule of the app and
   builds with the NDK; the host boots to `sys.boot_completed=1`.
6. **On-device testing and performance** — next.

## Reference material

- [linux-um-arm64](https://github.com/yoro1836/linux-um-arm64) — seccomp
  fast-path implementation and measurements (technique reference only).
- TAWC / tawcroot — the earlier runtime this project replaced, and the source
  of the Waydroid compatibility contract.
- [neoproot](https://github.com/Raymer8639/neoproot) — another UML-backed
  container supervisor, useful as a behavioral reference.

## License

GPL-3.0, matching Wayondroid. See [LICENSE](LICENSE).
