# The seccomp fast path we borrow

This note records what `wayondroid-runtime` takes from the UML arm64 port.
The reference is the `um-arm64` branch of
[linux-um-arm64](https://github.com/yoro1836/linux-um-arm64). We borrow the
technique, not the kernel.

## Source files worth reading

- [`arch/um/kernel/skas/stub_exe.c`](https://github.com/yoro1836/linux-um-arm64/blob/um-arm64/arch/um/kernel/skas/stub_exe.c)
  — the stub entry point, seccomp filter installation, and the SIGSYS handler
  registration.
- [`arch/um/kernel/skas/stub.c`](https://github.com/yoro1836/linux-um-arm64/blob/um-arm64/arch/um/kernel/skas/stub.c)
  — the in-stub signal handler, register save/restore, futex handoff, and FD
  passing.
- [`arch/um/include/shared/skas/stub-futex.h`](https://github.com/yoro1836/linux-um-arm64/blob/um-arm64/arch/um/include/shared/skas/stub-futex.h)
  — the spin/park handoff protocol.
- [`arch/um/os-Linux/skas/process.c`](https://github.com/yoro1836/linux-um-arm64/blob/um-arm64/arch/um/os-Linux/skas/process.c)
  — the kernel-side wait and handoff path.
- [`tools/um-arm64/doc/30-syscall-budget.md`](https://github.com/yoro1836/linux-um-arm64/blob/um-arm64/tools/um-arm64/doc/30-syscall-budget.md)
  — host syscall budget and why the seccomp path avoids ptrace.
- [`tools/um-arm64/doc/80-performance.md`](https://github.com/yoro1836/linux-um-arm64/blob/um-arm64/tools/um-arm64/doc/80-performance.md)
  — measurements and the cost model.

## The shape of the fast path

1. A **stub** process runs guest code. It installs a seccomp filter with
   `SECCOMP_RET_TRAP` for the syscalls it needs to intercept.
2. The filter uses the syscall's instruction pointer to distinguish calls made
   by the stub itself from calls made by guest code. The stub's own syscalls
   are allowed directly, so the stub can use libc/raw syscalls without
   recursively trapping itself.
3. A trapped syscall delivers `SIGSYS` to the stub. The handler captures the
   guest register state (including the signal `ucontext` and architecture
   state not covered by the mcontext), writes a request into shared memory,
   and hands the request to the "kernel" side.
4. The handoff is a shared word plus a futex: each side briefly spins, then
   parks in `FUTEX_WAIT`/`FUTEX_WAKE` if the peer is not keeping up. The spin
   budget is adaptive and bounded.
5. The kernel side handles the syscall, writes the result (and, when needed,
   passes file descriptors over a Unix socket), and flips the word back. The
   stub restores the guest registers and returns from the signal handler.
6. Untrapped syscalls never enter this path. They execute natively.

The key properties for an Android app sandbox are:

- no `ptrace`,
- no `CAP_SYS_ADMIN`,
- no user namespaces,
- no kernel module,
- only `seccomp`, `futex`, shared memory, signals, and Unix sockets.

## What we take

- The `SECCOMP_RET_TRAP` + in-stub `SIGSYS` shape.
- IP-based filtering so the stub can keep using libc or raw syscalls.
- A shared-memory request/response area with a futex handoff.
- The spin-then-park protocol and its bounded budget.
- FD passing over a Unix socket for operations that need descriptors.
- The discipline of keeping the stub small and freestanding.

## What we leave behind

- The UML kernel, guest physical memory, page-table handling, and stub MMU.
- UML's page-fault path. Our guest processes run on the host kernel and only
  need syscall interception.
- UML's threading model and its kernel threads. Our supervisor is a normal
  Android userspace process.
- UML's `/proc` and device emulation. Our supervisor implements the subset the
  Waydroid Android guest needs.

## The open design question: guest memory

UML's kernel can read guest memory because guest physical memory is mapped into
the UML kernel process. A container supervisor does not have that luxury: each
guest process has its own address space. There are three practical options:

1. **Translate paths in the stub, execute the real syscall in the stub.**
   The stub asks the supervisor for a translated path or a small result, then
   issues the real syscall itself. This avoids guest-memory access for the
   common path, at the cost of keeping some logic in the stub.
2. **Shared memory buffers.** The stub copies syscall arguments/results into
   shared memory. Works for path strings and small structs, but not for large
   read/write buffers without extra copies.
3. **`process_vm_readv` / `/proc/<pid>/mem`.** The supervisor reads and writes
   guest memory directly. Simple, but the app sandbox and ptrace access rules
   need to be verified on target devices.

The first milestone should measure these before committing to one. The likely
shape is (1) for path-bearing syscalls and (2) or (3) only where the supervisor
must inspect or synthesize data.

The current host prototype takes the third route for `openat`: the stub copies
the guest path into the shared page, the supervisor opens the translated host
path, and the descriptor is returned over a Unix socket with `SCM_RIGHTS`. It
is deliberately simple; the next step is to measure it against the
translate-in-stub alternative.

## What "fast" means here

The UML measurements are for a full guest kernel: the seccomp path removes
almost all `ptrace` and `wait4` traffic and is roughly 5x cheaper per syscall
than the ptrace path in their microbenchmark. That number is not a prediction
for this runtime. Our comparison is against tawcroot's in-process handler, and
our handoff has different costs. The design goal is simply: trap only what
needs emulation, keep the handoff bounded, and measure against tawcroot before
declaring a win.
