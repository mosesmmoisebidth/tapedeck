/*
 * tapedeck: replacement bodies for the vDSO's clock functions.
 *
 * The vDSO is a small library the kernel maps into every process. Its
 * clock_gettime and friends compute the time in user space, from the TSC and
 * from a data page (vvar) that the kernel updates in the background. ptrace
 * sees none of that, so a recording could not capture what the program saw,
 * and a replay would compute a different time.
 *
 * Right after exec, tapedeck overwrites the start of each vDSO function with
 * one of the stubs below. A stub makes the real system call instead, which is
 * then recorded like any other call and replayed from the trace.
 *
 * The stubs keep the C calling convention: the arguments are already in rdi,
 * rsi and rdx, which is where the syscall instruction expects them, and the
 * result comes back in rax. They are never executed inside tapedeck; their
 * bytes are copied into the traced program.
 *
 *   b8 NN NN 00 00     mov  eax, NR
 *   0f 05              syscall
 *   c3                 ret
 */
        .intel_syntax noprefix
        .section .rodata.tapedeck_stubs, "a"

#define STUB(name, nr)                  \
        .globl td_stub_##name;          \
td_stub_##name:                         \
        mov     eax, nr;                \
        syscall;                        \
        ret;                            \
        .globl td_stub_##name##_end;    \
td_stub_##name##_end:

STUB(clock_gettime, 228)
STUB(gettimeofday, 96)
STUB(time, 201)
STUB(getcpu, 309)
STUB(clock_getres, 229)

        .section .note.GNU-stack, "", @progbits
