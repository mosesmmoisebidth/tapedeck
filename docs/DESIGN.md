# How tapedeck works

tapedeck records a Linux x86-64 program once and can then run that exact execution again, as
often as you like, forwards and backwards. This document explains the mechanisms, in the order
a recording meets them. File names point at the code.

## 1. The one rule: everything nondeterministic goes in the trace

A program's execution is determined by its code, its initial memory, and every value that
enters it from outside. Code and memory are reproducible if addresses are (ASLR off, see
`src/launch.cpp`). Everything else that can differ between two runs is captured:

| source | how it is captured |
|---|---|
| system call results | ptrace stops at each call; the result and every byte the kernel wrote into the program's memory go in the trace (`src/syscall_model.cpp` knows, per call, where the kernel writes) |
| CPU clock (`rdtsc`, `rdtscp`) | `PR_SET_TSC` makes them fault; tapedeck emulates them and records the value |
| clock functions in the vDSO | overwritten at exec with stubs that make real system calls (`asm/vdso_stubs.S`), so they are recorded like any call |
| `AT_RANDOM` (16 bytes the kernel puts on the stack for stack canaries) | read at exec and written back in replay |
| asynchronous signals | recorded with the exact moment they arrived (next section) |
| thread interleaving | tapedeck schedules threads itself and records every hand-over (section 6) |
| `rseq`, `io_uring`, `clone3` | refused with ENOSYS at record time; glibc falls back to calls tapedeck understands |

The trace (`src/trace.cpp`) is a stream of events: system calls, clock reads, signals, thread
starts, exits, exec, and thread switches. Each carries "blobs": memory the kernel wrote,
string arguments for display, registers, siginfo. Files the program maps are copied into the
trace so replay never needs the originals.

## 2. Naming a moment: retired conditional branches

To deliver a signal in replay at the same instruction as in the recording, tapedeck needs a
precise notion of "where in the execution" something happened. The instruction pointer alone
is not enough (a loop passes the same address many times). tapedeck uses a hardware
performance counter of **retired conditional branches**, counted in user space only, and
stamps every event with it ("ticks").

The counter must be exact and deterministic, which varies by CPU. `tapedeck envcheck` runs a
hand-written assembly loop with a known number of branches (`asm/calibrate.S`) under every
candidate counter configuration and picks the one whose count is exact and identical across
runs (`0x5111c4` on Tiger Lake). A moment is then (event index, thread, ticks, registers);
the registers settle the rare case of the same address and count, such as part way through a
`rep movsb`.

## 3. Replay

`ReplaySession` (`src/session.cpp`) runs the program again under ptrace with the recorded
environment and stack limits. At each system call it checks that the call is the next
recorded event: same number, same arguments, same instruction pointer, same branch count.
Any mismatch is a divergence, reported with both sides.

Most calls are **emulated**: the kernel never makes them, and tapedeck writes the recorded
result and memory into the program. Calls that shape the process (`mmap`, `brk`, `mprotect`,
signal handlers, `clone`) are **made for real**, with file mappings filled from the trace's
copies, so addresses come out the same.

Replay runs under `PTRACE_SYSEMU` whenever no real call is in progress: the kernel stops at
each call's entry and does not make the call, so an emulated call costs a single stop. A call
that must really happen is rewound to its `syscall` instruction and made again under
`PTRACE_SYSCALL`.

**Signals at the exact instruction.** A signal the program does not cause itself (a timer, a
Ctrl-C) is delivered at its recorded moment:

1. Arm the branch counter to interrupt `T - margin` branches ahead (the interrupt lands a few
   branches late, "skid"; tapedeck measured +20 here and keeps a margin of 100).
2. Put an `int3` on the target address and run until the branch count matches too.
3. Compare the full register set; single-step if needed (a `rep` instruction part way through).
4. Deliver the signal with the recorded siginfo.

## 4. Going backwards

Every few events, tapedeck takes a **checkpoint**: it points the program at a `syscall`
instruction (in its own vDSO stub) with `rax = SYS_clone` and flags `CLONE_PARENT | SIGCHLD`.
The program forks; the child belongs to tapedeck (not to the program, which therefore never
sees a SIGCHLD) and stays stopped as a frozen copy of that moment.

To reach an earlier moment, tapedeck forks a fresh copy of the newest checkpoint before it and
runs forward to the exact moment (branch count plus registers, as above). On top of that:

- **reverse-step**: go to the previous instruction's moment.
- **reverse-continue**: run forward from a checkpoint to "now", collecting every breakpoint and
  watchpoint hit; the last one is where execution stops. If none, go back one checkpoint and
  repeat.
- **reverse watchpoints** use the debug registers (DR0 to DR3) and stop *before* the write, as
  gdb expects.

"Who wrote this value?" in the studio is a watchpoint plus reverse-continue: about 10 ms from
the end of the demo recording.

**Several threads and processes.** fork copies only the thread that calls it, so a checkpoint
is a frozen copy of each process plus, for every other thread, what it takes to recreate it:
registers (TLS base included), signal mask, branch count, robust futex list and the address
the kernel clears when the thread ends (`pthread_join` waits on it). Restoring forks each copy
again and recreates the other threads by injecting `clone` calls, then puts that state back. A
thread parked at a call it has yet to make is put back at an identical entry stop. Replay
makes child processes with exit signal 0, so the kernel never sends the program a SIGCHLD of
its own (the recorded one is delivered at its moment), and a restored copy runs exactly like
the original.

## 5. Recording faster: the preload library

A ptrace stop costs tens of microseconds and a traced call costs two of them, so a program
making thousands of calls records slowly. tapedeck loads `libtapedeck_preload.so`
(`preload/`) into the program with `LD_PRELOAD`:

- Its constructor installs a **seccomp filter** whose only rule is: a system call made from
  one particular `syscall` instruction (a nine-instruction gadget in `preload/gadget.S`) is
  allowed; everything else returns `SECCOMP_RET_TRACE`, which stops for tapedeck. tapedeck then
  runs the program with `PTRACE_CONT` and sees only those seccomp stops.
- It replaces the glibc functions for calls that **never block** (stat family, `statx`,
  xattrs, `readlink`, clock reads, `close`, `lseek`, most of `fcntl`, opening directories).
  Each makes its call through the gadget and appends the call, its result, every byte the
  kernel wrote and its path strings to a 1 MB buffer per thread.
- At each stop, tapedeck copies the thread's buffer into the trace (as ordinary events,
  marked "in process") and zeroes the buffer's header.

Calls that may block are never buffered: a thread blocked in a buffered call would keep the
CPU while tapedeck waits for its next stop.

**libc's own calls.** glibc's `readdir` makes its `getdents64` call directly, through no
function a library can replace. So after the first traced call from a libc site of the form
`mov $NR, %eax; syscall`, the recorder rewrites those 7 bytes into a jump to a 20-byte stub
(`mov $NR, %eax; movabs $RETURN, %r11; jmp td_hook_entry`). The assembly hook steps over the
128-byte red zone, keeps every register a `syscall` keeps, aligns the stack and calls C code
compiled without vector registers, which buffers the call or makes it through a second,
traced `syscall` instruction. A site is never patched if a jump in libc may land on its
`syscall`, if any thread or saved signal frame would resume there, or if the call is about to
be restarted. The patch goes into the trace and replay applies it at the same event.

**Keeping replay exact.** Replay runs the same library without the filter (its `seccomp` call
is emulated), so each buffered call stops like any other and is answered from the trace. The
program's code path, and so its branch count, is identical. The program reads the buffer
header, so replay zeroes it at the same events as the recorder. A signal or time slice that
lands between a buffered call and the end of its record waits (the thread finishes the record
under a hardware watchpoint on a busy flag), so every buffered call lies wholly before or
after the stop.

Result: `find /usr/include` records at 118x native with every call stopping, 3.0x with the
library.

**Replaying them with no stop either.** While a thread runs freely in replay, its preload's
untraced `syscall` becomes a 2-byte jump to `td_replay_stub` (assembly, in the same file), and
tapedeck writes the thread's next recorded answers into its buffer. The stub copies each
answer's bytes with `rep movsb`, sets the result and returns, with no conditional branch (so
the branch count stays exact); it leaves `rcx` and `r11` as a `syscall` would, and both paths
store the same words below the stack pointer, so registers and memory are identical. Each
answer says where to go next: the next answer, or a stop pad for the first call not fed, from
which tapedeck puts the thread back before the `syscall`. At the next stop it reads the feed
cursor to count the answers taken. Replay of `find /usr/include` takes 0.11 s instead of 4 s.

## 6. Threads

With more than one thread, tapedeck runs one thread at a time (`src/recorder.cpp`, the
scheduler at the end). The running thread keeps the CPU until:

- its **time slice** ends: the branch counter interrupts it after 50,000 branches; the switch
  is recorded at (ticks, registers), like a signal; or
- it enters a call that **may block** (a futex wait, a read, a sleep): the switch is recorded
  at the call's entry, and the call's result is written to the trace when the thread next
  gets the CPU, so the trace stays in execution order.

Replay keeps the current thread's state in its usual fields and parks the others; a switch
swaps them (`switch_to`). A preemption point is landed exactly before handing over. `clone` is
made for real and the program is given the recorded thread id, as the result and in the
memory clone writes it to. A data race that loses a different number of updates on every run
replays losing exactly the same ones.

**Child processes** are scheduled the same way. A vfork (`posix_spawn`) keeps the parent
waiting inside the call until the child has exec'd, so the recorder writes the call and the
child's start as soon as the child exists and runs the child. In replay, each parked thread
remembers its process and the memory handle follows the current thread; the vfork is made as a
plain `clone` while the parent stays parked, as it was in the recording; a child's exit ends
only that process. Writes are marked at record time if they reached the program's original
stdout or stderr (compared by device and inode), so replay prints exactly what the terminal
showed, even when a child's fd 1 is a pipe.

## 7. Front ends

- **tapedeck studio** (`studio/`): Dear ImGui on SDL2 and OpenGL 3, Zydis for disassembly,
  elfutils libdw for line tables, variables and call frame unwinding. The replay engine runs
  on a worker thread, because ptrace only accepts requests from the thread that attached.
- **gdb remote protocol** (`src/gdbserver.cpp`): target description, registers, memory,
  breakpoints and watchpoints, `vCont`, and `bs`/`bc` for reverse execution, so stock gdb
  drives a recording with `reverse-continue`, `reverse-step` and backwards watchpoints.
- **timeline export** (`src/export.cpp`): Trace Event JSON for the Perfetto UI, one lane per
  thread, on a program-wide clock built from each thread's branch increments.

## 8. Testing

`tests/smoke.sh` records and replays real programs (`date`, `ls`, `find`, Python), test
programs for each mechanism (clock reads, a crash, timer signals landing mid-loop, a data
race, a producer and consumers, signals and time slices landing inside buffered calls), runs
time-travel checks through the engine and through gdb, and validates the timeline export. Every
replay must match the recording event for event, with branch counts checked at every event.

## Limits

No checkpoint is taken while a vfork child still shares its parent's memory or a signal is
pending, so going backwards there replays from the last checkpoint before. Calls that may
block (reads and writes on pipes and sockets) still stop for tapedeck. Programs that install
their own seccomp filters may need `--no-buffer`.
