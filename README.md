# wayondroid-runtime

A rootless container runtime for Wayondroid's Android guest.

`wayondroid-runtime` is an independent, Waydroid-specific rootless container
runtime. It is not a fork of UML, proot, or tawcroot. It borrows the seccomp
fast-path technique from [linux-um-arm64](https://github.com/yoro1836/linux-um-arm64)
— `SECCOMP_RET_TRAP` + an in-process `SIGSYS` stub and a shared-memory/futex
handoff — and applies it to a runtime built for Waydroid's LineageOS 20 guest.

## Status

The host prototype now covers the seccomp fast path and a guest ELF loader:

- `getpid`, `openat`, and `execve` are trapped and handled through the
  supervisor/stub handoff;
- static PIE, static ET_EXEC, and dynamically linked ELF guests load from the
  rootfs, including a `PT_INTERP` interpreter from the rootfs;
- `execve` reloads a new guest image in the same stub process;
- the loader builds the guest stack, `argv`, `envp`, and auxv.
- `getuid`/`geteuid`/`getgid`/`getegid` report fake root (0).
- the supervisor has a bind table (`/proc`, `/sys`, and the standard
  `/dev` nodes by default), resolves absolute symlinks inside the rootfs, and
  tracks `/proc/self/fd` and `/proc/self/exe` for `readlinkat`;
- guest PID 1, `getppid` 0, `mount`/`umount2`, `mkdirat`, and `mknodat` are
  handled by the supervisor.
- the property area is usable: `fstat` reports fake-root ownership, and
  AF_UNIX `bind`/`connect` paths are translated into the rootfs;
- `unshare`/`setns` are accepted, so init's mount-namespace setup succeeds.
- path-based `newfstatat`/`faccessat` are translated and report fake-root
  ownership;
- a cross-process futex lock serializes requests from threads and forked
  children.

With a local Android 16 rootfs, `/system/bin/init` now reaches its second
stage, creates the property-service sockets, parses `init.rc`, runs the
early-init actions, and starts services such as `ueventd` and
`apexd-bootstrap`. The current Android 16 test stops when `apexd-bootstrap`
exits with status 127 and init begins a shutdown.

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

The tests create a tiny rootfs, run the supervisor, and check that the stub
sees guest PID 1, reads files through the supervisor's `openat`/FD passing
path, resolves an absolute symlink, reaches `/proc/cmdline` through a bind,
and can run static and dynamic guest binaries and `execve` between them.

Implemented:

- `SECCOMP_RET_TRAP` filter for the selected syscalls (`getpid`, `openat`,
  `execve`, `readlinkat`, `mkdirat`, `mknodat`, `mount`, ...);
- in-stub `SIGSYS` handler with saved register access;
- shared-memory request/response page;
- futex wait/wake handoff with a bounded spin;
- supervisor-side guest path translation and `SCM_RIGHTS` FD passing.
- ELF loader for ET_EXEC, static PIE, and dynamic ELF with `PT_INTERP`;
- guest stack, `argv`, `envp`, and auxv construction;
- in-process `execve` reload with the same seccomp filter and stub state.
- fake-root ID syscalls (`getuid`, `geteuid`, `getgid`, `getegid`).
- `SIGSYS` handler shadowing (`rt_sigaction` for `SIGSYS`), so guest libc can
  install its own crash handler without replacing the runtime handler;
- bind table, absolute symlink resolution, `/proc/self/fd`/`exe` path tracking,
  guest PID 1, `mount`/`umount2`, `mkdirat`, `mknodat`, fake-root `fstat`, and
  AF_UNIX `bind`/`connect`.
- `newfstatat`/`faccessat` path translation with fake-root ownership, and a
  shared futex lock for concurrent threads/forks.

Not yet implemented: `symlink`/`unlink`/`rename` and other path-mutating
syscalls, `/proc`/`/sys` synthesis, `/proc/sys` writes, process table,
capabilities/cgroup, binder, Android build.

## Roadmap

1. **Fast-path prototype (host, done)**: stub + supervisor handoff for a few
   syscalls; host test.
2. **Guest process lifecycle (loader/execve done)**: ELF loader, `execve`,
   rootfs path translation, fake-root IDs; stat ownership remains.
3. **Filesystem semantics (partly done)**: bind table, basic mount, absolute
   symlinks; `/proc`/`/sys` synthesis, ownership, and stat translation remain.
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
