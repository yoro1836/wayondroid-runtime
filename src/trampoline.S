/*
 * Shared syscall trampoline for svc #0 patching.
 *
 * Entry state (from the per-site stub):
 *   sp points at a 32-byte frame containing the guest's original x16, x17,
 *   and x30, x30 contains the return address (site + 4), and x16 contains the
 *   address of the per-site return stub.
 *
 * The guest frame is laid out as:
 *   0x000..0x0f7  x0..x30 (x16 is not preserved; it is a scratch register)
 *   0x0f8         original x30
 *   0x100         return address (site + 4)
 *   0x120..0x31f  q0..q31
 *   0x320         fpcr
 *   0x328         fpsr
 */

    .text
    .align 4
    .global wr_patch_dispatch_asm
    .type wr_patch_dispatch_asm, %function
wr_patch_dispatch_asm:
    sub sp, sp, #0x330

    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30, [sp, #240]

    /* Save the return stub address and the guest return PC. */
    str x16, [sp, #0x108]
    str x30, [sp, #256]

    mrs x16, fpcr
    mrs x17, fpsr
    str x16, [sp, #0x320]
    str x17, [sp, #0x328]

    stp q0,  q1,  [sp, #0x120]
    stp q2,  q3,  [sp, #0x140]
    stp q4,  q5,  [sp, #0x160]
    stp q6,  q7,  [sp, #0x180]
    stp q8,  q9,  [sp, #0x1a0]
    stp q10, q11, [sp, #0x1c0]
    stp q12, q13, [sp, #0x1e0]
    stp q14, q15, [sp, #0x200]
    stp q16, q17, [sp, #0x220]
    stp q18, q19, [sp, #0x240]
    stp q20, q21, [sp, #0x260]
    stp q22, q23, [sp, #0x280]
    stp q24, q25, [sp, #0x2a0]
    stp q26, q27, [sp, #0x2c0]
    stp q28, q29, [sp, #0x2e0]
    stp q30, q31, [sp, #0x300]

    mov x0, sp
    bl wr_patch_dispatch_c

    ldr x16, [sp, #0x320]
    ldr x17, [sp, #0x328]
    msr fpcr, x16
    msr fpsr, x17

    ldp q0,  q1,  [sp, #0x120]
    ldp q2,  q3,  [sp, #0x140]
    ldp q4,  q5,  [sp, #0x160]
    ldp q6,  q7,  [sp, #0x180]
    ldp q8,  q9,  [sp, #0x1a0]
    ldp q10, q11, [sp, #0x1c0]
    ldp q12, q13, [sp, #0x1e0]
    ldp q14, q15, [sp, #0x200]
    ldp q16, q17, [sp, #0x220]
    ldp q18, q19, [sp, #0x240]
    ldp q20, q21, [sp, #0x260]
    ldp q22, q23, [sp, #0x280]
    ldp q24, q25, [sp, #0x2a0]
    ldp q26, q27, [sp, #0x2c0]
    ldp q28, q29, [sp, #0x2e0]
    ldp q30, q31, [sp, #0x300]

    ldp x0,  x1,  [sp, #0]
    ldp x2,  x3,  [sp, #16]
    ldp x4,  x5,  [sp, #32]
    ldp x6,  x7,  [sp, #48]
    ldp x8,  x9,  [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30, [sp, #0x108]

    /* Return through the per-site stub, which restores x16, x17 and x30. */
    add sp, sp, #0x330
    ret
    .size wr_patch_dispatch_asm, .-wr_patch_dispatch_asm
