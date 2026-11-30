/*
 * tapedeck preload: the one system call instruction allowed through untraced.
 *
 *   long td_raw_syscall(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
 *
 * Moves the C arguments into the system call registers and executes
 * `syscall`. The seccomp filter installed by the preload lets a call through
 * without stopping for ptrace only when the instruction pointer is
 * td_raw_syscall_ret, the address right after this `syscall`. Every other
 * system call in the program still stops for tapedeck.
 *
 *   C ABI:    rdi rsi rdx rcx r8 r9 [rsp+8]
 *   syscall:  rax rdi rsi rdx r10 r8 r9
 */
        .intel_syntax noprefix
        .text
        .globl  td_raw_syscall
        .hidden td_raw_syscall
        .type   td_raw_syscall, @function
        .p2align 4
td_raw_syscall:
        mov     rax, rdi            /* system call number */
        mov     rdi, rsi            /* a0 */
        mov     rsi, rdx            /* a1 */
        mov     rdx, rcx            /* a2 */
        mov     r10, r8             /* a3 */
        mov     r8, r9              /* a4 */
        mov     r9, [rsp + 8]       /* a5, passed on the stack */
        syscall
        .globl  td_raw_syscall_ret
        .hidden td_raw_syscall_ret
td_raw_syscall_ret:
        ret
        .size   td_raw_syscall, . - td_raw_syscall

/*
 *   long td_raw_traced(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
 *
 * The same, through a different `syscall` instruction, which the filter does
 * not allow: the call stops for tapedeck. Used for every call the preload
 * makes the ordinary way, so none of them goes through a patched libc site.
 */
        .globl  td_raw_traced
        .hidden td_raw_traced
        .type   td_raw_traced, @function
        .p2align 4
td_raw_traced:
        mov     rax, rdi
        mov     rdi, rsi
        mov     rsi, rdx
        mov     rdx, rcx
        mov     r10, r8
        mov     r8, r9
        mov     r9, [rsp + 8]
        syscall
        ret
        .size   td_raw_traced, . - td_raw_traced

/*
 * td_hook_entry: where patched libc system call sites end up.
 *
 * tapedeck replaces `mov $NR, %eax; syscall` inside libc with a jump to a
 * small stub of its own (written into td_stub_area below):
 *
 *     mov     $NR, %eax
 *     movabs  $RETURN, %r11       ; the address after the original syscall
 *     jmp     td_hook_entry
 *
 * So here: rax = system call number, rdi rsi rdx r10 r8 r9 = its arguments,
 * r11 = where to go back to. A `syscall` instruction would have clobbered
 * rcx and r11 and kept everything else, so that is the contract: rax gets
 * the result, every other register except rcx and r11 is preserved, and the
 * 128 bytes below the stack pointer (the red zone the interrupted code may
 * be using) are left alone. td_hook is C compiled without SSE registers, so
 * vector registers need no saving.
 */
        .globl  td_hook_entry
        .hidden td_hook_entry
        .type   td_hook_entry, @function
        .p2align 4
td_hook_entry:
        lea     rsp, [rsp - 128]    /* step over the red zone (lea keeps flags) */
        push    r11                 /* return address */
        push    rbx
        push    rdi
        push    rsi
        push    rdx
        push    r10
        push    r8
        push    r9
        mov     rbx, rsp            /* to undo the alignment below */
        and     rsp, -16
        sub     rsp, 8
        push    r9                  /* a5: the 7th C argument, on the stack */
        mov     r9, r8              /* a4 */
        mov     r8, r10             /* a3 */
        mov     rcx, rdx            /* a2 */
        mov     rdx, rsi            /* a1 */
        mov     rsi, rdi            /* a0 */
        mov     rdi, rax            /* nr */
        call    td_hook
        mov     rsp, rbx
        pop     r9
        pop     r8
        pop     r10
        pop     rdx
        pop     rsi
        pop     rdi
        pop     rbx
        pop     r11
        lea     rsp, [rsp + 128]
        jmp     r11
        .size   td_hook_entry, . - td_hook_entry

/*
 * Room for the per-site stubs tapedeck writes (32 bytes each), next to libc
 * so a 32-bit relative jump reaches. Filled with int3 until written.
 */
        .section .text.tapedeck_stubs, "ax", @progbits
        .p2align 12
        .globl  td_stub_area
        .hidden td_stub_area
td_stub_area:
        .fill   65536, 1, 0xcc
        .globl  td_stub_area_end
        .hidden td_stub_area_end
td_stub_area_end:

        .section .note.GNU-stack, "", @progbits
