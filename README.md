# wayondroid-runtime

A rootless container runtime for Wayondroid's Android guest.

`wayondroid-runtime` is an independent, Waydroid-specific rootless container
runtime. It is not a fork of UML, proot, or tawcroot. It borrows the seccomp
fast-path technique from [linux-um-arm64](https://github.com/yoro1836/linux-um-arm64)
— `SECCOMP_RET_TRAP` + an in-process `SIGSYS` stub and a shared-memory/futex
handoff — and applies it to a runtime built for Waydroid's LineageOS 20 guest.

## Status

Milestone 1 is working on the host: a supervisor and a seccomp/SIGSYS stub
exchange `getpid` and `openat` requests through a shared page and a futex
handoff, and the supervisor passes an opened file descriptor back to the stub.

The prototype currently uses `memfd_create`, glibc, and `/proc/self/exe`. The
Android/bionic port will need its own shared-memory and launch path.

## Goals

- Run a Waydroid LineageOS 20 (Android 13) guest inside an ordinary Android
  app, with no root, no user namespaces, no `ptrace`, and no kernel module.
- Replace the per-process syscall emulation of tawcroot with a Waydroid-specific
  runtime.
- Keep the hot path small: only selected syscalls are trapped; the rest run
  natively.
- Work on stock Android arm64 devices (bionic, SELinux enforcing, app uid).

## Non-goals (for now)

- Running arbitrary Linux distributions.
- Being compatible with UML, proot, or neoproot command lines.
- Replacing the Android kernel or booting a UML guest kernel.

## Architecture (proposed)

```
Wayondroid app
└─ wayondroid-runtime (supervisor / userspace kernel)
   ├─ rootfs view, bind/mount table, owners, fake uid/gid
   ├─ PID table, process tree, capabilities, cgroup state
   ├─ binderd-facing binder shim
   └─ guest processes (stubs)
        └─ /system/bin/init → system_server → apps
```

- The **supervisor** owns container state and emulates the kernel behavior the
  Android guest expects. It can use libc, C++, and normal allocation.
- Each **guest process** runs as a small **stub**. The stub installs a seccomp
  filter, executes guest code, and forwards selected syscalls to the supervisor
  through shared memory and a futex handoff. Untrapped syscalls run natively.
- The guest's `/system/bin/init` runs as a stub; PID 1, root identity, mounts,
  `/proc`, and `/sys` are emulated by the supervisor.
- Wayondroid's display, audio, and GPU services stay in Wayondroid. This repo
  provides the container/runtime layer.

See [docs/design.md](docs/design.md) for the proposed design and
[docs/fastpath.md](docs/fastpath.md) for what is borrowed from the UML port.

## Prototype

```sh
make
make test
```

The test creates a tiny rootfs, runs the supervisor, and checks that the stub
sees guest PID 4242 and reads a file through the supervisor's `openat`/FD
passing path.

Implemented in the prototype:

- `SECCOMP_RET_TRAP` filter for `getpid` and `openat`;
- in-stub `SIGSYS` handler with saved register access;
- shared-memory request/response page;
- futex wait/wake handoff with a bounded spin;
- supervisor-side guest path translation and `SCM_RIGHTS` FD passing.

Not yet implemented: guest binary loading, PID 1 emulation, mount/proc/sys,
owner table, capabilities/cgroup, binder, Android build.

## Roadmap

1. **Fast-path prototype (host, done)**: stub + supervisor handoff for a few
   syscalls; host test.
2. **Guest process lifecycle**: ELF loader, `execve`, rootfs path translation,
   fake root.
3. **Filesystem semantics**: bind/mount table, `/proc`, `/sys`, ownership,
   readback and stat translation.
4. **Android specifics**: capabilities, cgroup, SELinux-permissive emulation,
   abstract sockets, binder shim.
5. **Wayondroid integration** and a boot test of the LineageOS 20 guest.

## Reference material

- [linux-um-arm64](https://github.com/yoro1836/linux-um-arm64) — seccomp
  fast-path implementation and measurements (technique reference only).
- [tawcroot](../wayondroid/tawcroot) in Wayondroid — the runtime this project is
  intended to replace, and the source of the Waydroid compatibility contract.
- [neoproot](https://github.com/Raymer8639/neoproot) — another UML-backed
  container supervisor, useful as a behavioral reference.

## License

GPL-3.0, matching Wayondroid. See [LICENSE](LICENSE).
