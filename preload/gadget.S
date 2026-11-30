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

        .section .note.GNU-stack, "", @progbits
