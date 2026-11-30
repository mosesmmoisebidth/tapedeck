/*
 * tapedeck: branch counter calibration loop.
 *
 *   uint64_t td_calib_loop(uint64_t n);      n must be at least 1
 *
 * Each iteration executes exactly:
 *   one je   that is never taken                         (conditional)
 *   one jmp  to the next instruction                     (unconditional)
 *   one jne  back edge, taken except on the last pass    (conditional)
 *
 * So for n iterations the hardware sees:
 *   all retired conditional branches     2n
 *   taken conditional branches only      n - 1
 *   all retired branches                 3n  (plus the final ret)
 *
 * tapedeck runs this for n and 2n and compares the counter deltas. Only an
 * event that counts "all retired conditional branches" grows by exactly 2n,
 * so this tells us, on any CPU, which raw event to use as the replay clock.
 */
        .intel_syntax noprefix
        .text
        .globl  td_calib_loop
        .type   td_calib_loop, @function
        .p2align 4
td_calib_loop:
        xor     eax, eax
.Lloop:
        cmp     rax, -1
        je      .Lnever                 /* never taken */
        jmp     .Lnext                  /* unconditional, keeps "all branches" apart */
.Lnext:
        add     rax, 1
        cmp     rax, rdi
        jne     .Lloop                  /* taken n - 1 times */
        ret
.Lnever:
        ud2
        .size   td_calib_loop, . - td_calib_loop

        .section .note.GNU-stack, "", @progbits
