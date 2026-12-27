# wayondroid-runtime — design sketch

This is a working design, not a frozen specification. It is written for the
Waydroid LineageOS 20 (Android 13) guest that Wayondroid boots today.

## Why a new runtime

tawcroot is a general-purpose proot replacement. It emulates a rootfs view,
fake root, mounts, `/proc`, namespaces, and Android quirks inside every guest
process, with a large freestanding SIGSYS handler. That has served Wayondroid
well, but it is a broad codebase with a compatibility surface inherited from
desktop Linux use cases.

The target here is narrower: one Android guest, booted by an app, with a known
set of services. The runtime can own that contract directly.

## Process model

```
wayondroid-runtime (supervisor)
  ├─ container state
  │    rootfs, binds, mount table, owners, fake uid/gid
  │    PID table, process tree, capabilities, cgroup state
  │    binder shim ↔ binderd
  └─ guest processes (stubs)
       ├─ /system/bin/init (guest PID 1)
       ├─ servicemanager, hwservicemanager, surfaceflinger
       ├─ zygote64 → system_server → apps
       └─ exec sessions
```

The supervisor is a normal bionic process. It can use libc, C++, allocation,
locks, and threads without the async-signal-safety constraints of a SIGSYS
handler.

A guest process is a **stub**:

- It runs the guest binary and installs a seccomp filter.
- It traps only the syscalls the supervisor must see.
- It forwards requests to the supervisor through a shared page and futex.
- It returns results to the guest exactly as the kernel would.

The stub is small and freestanding. The supervisor is where the policy and
filesystem logic live.

## What the supervisor owns

### Filesystem view

- The rootfs directory and its path translation.
- Bind entries: host path → guest path, read-only or read-write.
- The mount table, including the emulated mount namespace.
- Ownership translation (`--owners`-style) and fake root uid/gid.
- `/proc`, `/sys`, `/dev`, `/run/user/1000` views.
- Read-only access to the guest image and writable `/data`.

### Process view

- The guest PID table (guest PID 1, parent/child relationships, process groups).
- `getpid`, `getppid`, `kill`, `tgkill`, `wait` behavior.
- Signal delivery and reaping, with the supervisor as the container's
  subreaper.
- Capabilities and `PR_SET_KEEPCAPS` emulation.
- Cgroup v2 state exposed to the guest.
- The init environment and `/system/bin/init` entry.

### Android view

- `ro.*` property behavior that affects boot (through the guest's own init).
- SELinux-permissive files under `/sys/fs/selinux`.
- Abstract Unix socket namespacing.
- Binder ioctl shim and the binderd transport.
- `SO_PEERCRED` and other credential views.

The Wayondroid side keeps display, audio, GPU, and the app UI.

## Syscall flow

A path-bearing syscall is the common case:

1. The guest calls `openat(AT_FDCWD, "/system/bin/init", ...)`.
2. The stub's filter traps it and the SIGSYS handler captures the registers.
3. The stub puts the syscall number and arguments in the shared page and wakes
   the supervisor.
4. The supervisor translates the path, applies bind/root rules, and returns a
   translated path or an error.
5. The stub performs the real `openat` (or the supervisor does and passes the
   FD back; see the open question below).
6. The stub writes the return value into the saved register state and returns.

The initial implementation should choose one rule for each class of syscall
instead of switching dynamically. The main classes are:

- **Translate and run in stub**: `openat`, `stat`/`newfstatat`, `access`,
  `readlink`, `chdir`, `getcwd`.
- **Supervisor handles state**: `mount`, `umount2`, `unshare`, `setns`,
  `sethostname`, `setdomainname`.
- **Supervisor handles identity**: `getpid`, `getppid`, `getuid`, `geteuid`,
  `setuid`, `setresuid`, `getgroups`, `prctl`.
- **Supervisor synthesizes**: `/proc` reads, `stat` ownership, `getdents64`
  filtering, `SO_PEERCRED`.
- **Guest/exec**: `execve`, `clone`, `fork`, `vfork`, signal return.
- **Binder**: `ioctl` on binder FDs.

## Exec and the ELF loader

The guest's binaries are built for Android and use guest interpreter paths
(`/system/bin/linker64`). A plain host `execve` would resolve that interpreter
against the host root, not the guest rootfs.

The runtime needs one of:

- a small ELF loader that maps the guest executable and its interpreter from
  the rootfs, then starts them with a guest stack and auxv (the tawcroot
  approach);
- a host `execve` after arranging the guest interpreter path and environment
  so the host linker resolves the guest rootfs (simpler, but needs a stable
  way to rewrite the interpreter path);
- a loader helper process per exec.

This is milestone 2. The loader should be shared code, not duplicated in the
stub and supervisor.

## PID 1 and the container tree

The Android guest expects its init to be PID 1. Without a kernel PID namespace,
the runtime emulates it:

- guest processes see guest PIDs from the supervisor's table;
- `getpid`/`getppid` and `/proc` views use guest PIDs;
- `kill`/`tgkill` map guest PIDs to host PIDs;
- the supervisor is the subreaper for the container tree;
- orphans reparent to the guest init.

The Wayondroid keeper still owns the process tree for stop/pause/resume. The
runtime should expose enough process metadata for that supervision.

## Binder

The guest still needs binder. Two options:

1. Keep Wayondroid's `binderd` and implement the binder ioctl shim in the
   runtime (or keep it in the stub). This preserves the existing binderd
   transport and Android behavior.
2. Use a real kernel binder driver. That requires a guest kernel (UML or
   otherwise), which is outside this repo's scope for now.

The first option is the default. The binder shim is a sizable piece of
tawcroot's compatibility surface; it should be ported deliberately, with tests.

## Startup interface

Wayondroid currently spawns tawcroot with arguments like:

```
-r <rootfs> --init --all-caps --fake-net --cgroup --owners \
  -b <host>:<guest> ... -- /system/bin/init second_stage
```

The new runtime should keep a similar command-line surface for the first
integration, then replace it with a structured request (JSON or a binary
protocol) once the shape is stable. Keeping the CLI close to tawcroot makes it
possible to A/B the two runtimes from the same app build.

## Milestones

1. **Fast-path prototype (done, host)** — stub + supervisor handoff for
   `getpid` and `openat`; host test; no Android dependencies.
2. **Exec and rootfs (partly done, host)** — ELF loader (ET_EXEC, static PIE,
   dynamic PT_INTERP), `execve`, rootfs path translation, fake-root IDs.
   Bind table and absolute symlink resolution are in; stat ownership remains.
3. **Init session (partly done, host)** — PID 1, basic mount/mkdir/mknod,
   property area, AF_UNIX sockets, mount-namespace setup, path `stat`/`access`,
   and concurrent request locking are in. Process table, subreaper,
   `/proc`/`/sys` synthesis, and `/run/user/1000` remain.
4. **Android boot** — capabilities, cgroup, SELinux-permissive, owners,
   abstract sockets; boot the Waydroid LineageOS 20 image to a shell.
5. **Wayondroid integration** — replace tawcroot in the rootless engine behind
   a switch; keep tawcroot as a fallback while the new runtime stabilizes.
6. **Full guest** — binder shim, zygote/system_server, display/audio/GPU
   handoff, permissions dialogs and app launch.

## Open questions

- **Guest memory**: translate-and-run-in-stub, shared buffers, or
  `process_vm_readv`? Measure on the target app uid first.
- **Language**: C for the stub; C++ for the supervisor, or keep both C? The
  supervisor wants libc and data structures; the stub wants to stay small.
- **Threads**: does the supervisor serialize per-process state, or use a
  thread per guest process? How does the futex handoff scale?
- **`clone`/`fork`**: does the child inherit the stub filter and shared page
  directly, or does it start a new stub through the supervisor?
- **Exec**: one loader implementation for both `execve` and the initial
  launch; how much of tawcroot's loader can be reused (MIT) versus rewritten?
- **Binder**: port tawcroot's shim into the stub, or move it into the
  supervisor and forward ioctls?
- **Process tree**: how much of tawcroot's `--init` behavior is required for
  Android init, and how much can be simplified now that only Waydroid images
  matter?
- **Compatibility tests**: which Waydroid boot checks become the runtime's
  acceptance tests, and which tawcroot quirks are still load-bearing?

## Non-goals for the first cut

- Desktop Linux distros, systemd, proot command-line compatibility.
- A UML guest kernel.
- Snapshots, live migration, multiple containers per supervisor (can come
  later).
- Replacing Wayondroid's display, audio, or GPU stack.
