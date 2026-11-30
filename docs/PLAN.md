# tapedeck roadmap

tapedeck records a Linux x86-64 program while it runs, replays that run exactly, and lets you
step backwards through it in a normal debugger. The program crashes, you type
`reverse-continue`, and you land on the line that wrote the bad value.

This file is the plan. Each phase ends with a test that proves it works, and nothing is called
done until that test passes in CI or on the bench machine.

## How record and replay work

A program only learns about the outside world in two ways: system calls (files, network,
clock, random numbers) and a few CPU instructions that read the machine (`rdtsc`, `cpuid`).
Everything else it does is pure computation, and pure computation is deterministic.

**Record.** tapedeck runs the program under `ptrace`. Every system call result, and every byte
the kernel writes into the program's memory, goes into the trace. `rdtsc` is made to trap
(`prctl(PR_SET_TSC, PR_TSC_SIGSEGV)`), so tapedeck sees and stores every clock read. Address
space randomisation is turned off so pointers are the same on every run.

**Replay.** tapedeck starts the same program again. When it makes a system call, tapedeck
cancels the real call and writes back the saved result. The program sees exactly the same
inputs, so it walks exactly the same path, instruction for instruction.

**Replay is often faster than the original run.** Sleeps, network waits and slow disk reads
come back instantly from the trace.

**Exact moments.** The CPU's hardware counter of retired conditional branches ("ticks"),
together with the registers, names any point in the run precisely. To stop on an exact
instruction, tapedeck programs the counter to interrupt a little before the target, then
single-steps the last few instructions.

**Going backwards.** A CPU cannot run in reverse. During replay tapedeck keeps snapshots of the
process, made with `fork` (copy-on-write, so they are cheap). To reach an earlier moment, it
resumes the nearest snapshot before that moment and runs forward to the exact tick.
`reverse-continue` runs forward from a snapshot and remembers the last breakpoint or watchpoint
hit before "now", then goes there.

## The UI

No new debugger to learn. tapedeck speaks the GDB remote protocol, including the reverse
execution packets (`bs`, `bc`), so existing tools work on top of it:

- **gdb**: `reverse-step`, `reverse-next`, `reverse-finish`, `reverse-continue`, and
  `watch -l x` followed by `reverse-continue` to find who last wrote `x`.
- **VS Code**: through the C/C++ extension's gdb remote mode, or Midas (a VS Code adapter built
  for rr-style reverse debugging). Seer (a Qt gdb GUI with a reverse mode) and gdbgui also
  work over the same protocol. Phase 5 tests each one and documents the best setup.
- **Timeline**: `tapedeck export` writes the trace in the Chrome trace event format, which
  opens in the Perfetto UI (ui.perfetto.dev). It runs in the browser and handles millions of
  events: every system call, signal, clock read and snapshot, per thread, on a zoomable
  timeline.

## Phases

Done: Phases 0 to 7, Phase 8, child processes (including ones killed by signals),
checkpoints with several threads and processes, and tapedeck studio. Open items: a thread
exiting with pthread_exit while it is the process's first thread, and buffered calls that
block (read/write on pipes still stop for tapedeck).

### Checkpoints with several threads and processes (done)
A checkpoint is a frozen copy (fork) of each process, plus what it takes to recreate every
thread fork does not copy: registers (TLS base included), signal mask, branch count, robust
futex list, and the address the kernel clears when the thread ends. Restoring forks each copy
again and recreates the other threads with injected `clone` calls. A thread parked at a call
it has yet to make is put back at an identical entry stop (it makes the call again with all
signals blocked for that moment). Replay makes child processes with exit signal 0, so the
kernel never sends the program a SIGCHLD of its own; restored copies, which are not the
program's children, run exactly the same way. Reverse steps in the multithreaded test: 830 ms
before, about 40 ms now.

Verifying it found and fixed several older stepping bugs: a step out of a fork or exec event
now completes the call; a step applies a thread switch due there; a step that switches threads
lands at the next thread's stop as it is; a jump to an event whose stop arrives with a switch
stops there; reverse steps fast-forward only to events with a stop of their own. Checks: twelve
random jumps per program land exactly where fresh forward-only sessions do, and 20 to 30 steps
forward then back visit the same moments from many starting points, across threads, vfork and
children killed by signals.

### Child processes (done)
The recorder schedules child processes like threads, one at a time. A vfork (`posix_spawn`,
Python's `subprocess`: `clone` with `CLONE_VFORK`) keeps the parent waiting inside the call
until the child has exec'd, so the recorder writes the call and the child's start as soon as
the child exists, then a "waits for its vfork child" switch, and runs the child. Writes and
opens count as calls that may block while more than one thread or process is alive (a full
pipe whose reader is stopped). In replay each parked thread remembers its process and the
memory handle follows the current thread; fork is made for real and the child gets its
recorded id (as the result, and where `CLONE_CHILD_SETTID` points in the child's memory); a
vfork is made as a plain `clone` while the parent stays parked, which is how the recording
ran it; a child's exit ends only that process; the kernel's SIGCHLD is dropped and the
recorded one delivered at its moment. Writes that reached the program's original stdout or
stderr are marked at record time (by device and inode, whatever the fd), so replay output is
exactly what the terminal showed.

### tapedeck studio (done)
A desktop debugger built with Dear ImGui (docking) on SDL2 and OpenGL 3, Zydis for
disassembly and elfutils libdw for DWARF line tables, variables and call frame unwinding.
Timeline of every event, source with breakpoints, disassembly, registers, call stack,
variables with "who wrote it?" (hardware watchpoint plus reverse-continue), memory, output.
The replay engine runs on a worker thread because ptrace only accepts the thread that
attached. `--run` and `--screenshot` drive it from scripts for tests and images.

### Phase 0: environment check
`tapedeck envcheck` finds the right branch counter for the CPU by calibrating every candidate
against a hand-written assembly loop with an exactly known number of branches, and checks the
count is identical across runs. It also checks ptrace, `rdtsc` trapping and CPUID faulting.
**Done when:** it picks `0x5111c4` on Tiger Lake and reports the count as deterministic.

### Phase 1: tracer and recorder
Spawn the program under ptrace with ASLR off. Log every system call with its arguments, path
strings and result. Trap and emulate `rdtsc`/`rdtscp`. Stamp each event with ticks. Binary
trace format, `tapedeck dump`, `tapedeck bench`.
**Done when:** two recordings of a deterministic program produce identical event streams,
ticks included.

### Phase 2: replay
Emulate system calls from the trace: cancel the real call, write back the result and every
byte of memory it changed. Really perform the calls that shape the address space (`mmap`,
`brk`, `mprotect`, `munmap`), mapping saved copies of files. Fix the remaining sources of
difference: restore the `AT_RANDOM` bytes, disable `rseq`, patch the vDSO so clock calls
become real (recorded) system calls. A divergence detector compares every system call and
register set to the trace and reports the first mismatch.
**Done when:** `date`, a program reading `/dev/urandom` and a program reading the clock a
million times replay with identical output, 1,000 replays in a row.

### Phase 3: exact positions and signals
Record asynchronous signals at (ticks, instruction pointer, registers). In replay, use the
counter's overflow interrupt plus single-stepping to deliver each signal at the same
instruction. CPUID faulting so `cpuid` results are recorded too.
**Done when:** a program driven by a `SIGALRM` timer replays with every signal landing on the
same instruction (register hash match).

### Phase 4: going backwards
Fork snapshots, created by injecting a small hand-written assembly stub into the tracee.
`reverse-step`, `reverse-next`, `reverse-finish`, `reverse-continue`. Hardware watchpoints
(debug registers DR0 to DR3) for "who wrote this value".
**Done when:** the crash demo goes from the crash back to the line that wrote the bad value.

### Phase 5: GDB server and UIs (release v0.1.0)
GDB remote protocol server: target description, registers, memory, breakpoints, watchpoints,
`vCont`, `bs`/`bc`. Test gdb, VS Code and Seer end to end.
**Done when:** a full reverse debugging session works in VS Code with stack and locals.

### Phase 6: timeline (release v0.2.0)
Perfetto export and recording statistics.

**Done.** `tapedeck export [-o FILE] [TRACE_DIR]` writes Trace Event JSON (Perfetto UI,
chrome://tracing): a lane per thread, an instant marker per event (category: system call, in
process system call, signal, clock read, thread, process; arguments: event number, the full
formatted event, the thread's branch count) and a "running" bar per stretch on the CPU. Time
axis: a program-wide branch clock, built by adding each thread's branch increments in
execution order (valid because threads run one at a time); event numbers without a counter.
Recording statistics are in `tapedeck dump --summary` and the meta file (including how many
calls were recorded in process).

### Phase 7: threads (release v0.3.0)
Run all threads on one core, record each thread switch at a tick count, replay the same
interleaving. Demo: a data race that loses an order once in 100 runs is recorded once and then
replays every time.

### Phase 8: speed (release v1.0.0)
A seccomp-bpf filter plus a small library loaded into the program, so common system calls are
recorded inside the process without a ptrace stop (the syscall buffering idea from rr).
Published benchmarks against native runs and against rr.

**First part (done).** `libtapedeck_preload.so` (preload/) is loaded with `LD_PRELOAD`. Its
constructor installs a seccomp filter whose only rule is: a system call made from one
instruction, the `syscall` in a nine-instruction assembly gadget (preload/gadget.S), is
allowed; every other call stops for tapedeck (`SECCOMP_RET_TRACE`). It then replaces the glibc
functions for calls that never block (stat family, `statx`, xattrs, `readlink`, clock reads,
`close`, `lseek`, most of `fcntl`, and `open`/`openat` of directories or with `O_NONBLOCK`). Each
makes its call through the gadget and appends the call, its result, every byte the kernel
wrote and its path strings to a 1 MB buffer per thread. The recorder runs threads with
`PTRACE_CONT` and sees only the remaining calls, as seccomp stops; at each stop it copies the
thread's buffer into the trace, in order, as ordinary events marked "in process", and zeroes
the header.

Details that keep replay exact:
- Replay runs the same library without the filter (the `seccomp` call is emulated), so each
  buffered call stops like any other and is answered from the trace. The program's code path,
  and so its branch count, is identical in both.
- The program reads the buffer header, so replay zeroes it at the same events as the recorder
  (computed from the trace: the first stop of a thread after it buffered calls).
- A signal or a time slice can arrive between a buffered call and the end of its record. The
  header has a busy flag; the recorder single-steps the thread until the record is complete,
  holding the signal back, then delivers it with its original siginfo. A signal handler
  calling a buffered function in the middle of another one makes its call the traced way.
- Calls that may block are never buffered: a thread blocked in a buffered call would hold the
  CPU while the recorder waits for its next stop.

Measured (i7-1165G7, WSL2): `ls -la /usr/bin` 71x slower than native with every call stopping,
4.4x with the library; `find` 74x to 48x (the rest are calls glibc makes internally, through
no function a library can replace); a loop reading the clock under a 1 ms timer 3,162x to 222x.

**Replay, one stop per call (done).** Replay runs the program under `PTRACE_SYSEMU` whenever
no real call is in progress: the kernel stops at each call's entry and never makes the call,
so a call answered from the trace costs one stop instead of an entry and an exit stop. A call
that must really happen (`mmap`, `clone`, `exit`) is rewound to its `syscall` instruction and
made again under `PTRACE_SYSCALL`. Before a checkpoint fork the thread is first moved to a
real exit stop. Replay of `ls -la /usr/bin` went from 1.05 s to 0.55 s, `find` from 5.6 s to
2.9 s; `TAPEDECK_NO_SYSEMU=1` keeps the old path.

**libc's own call sites (done).** Calls glibc makes internally go through no function a
preload can replace, so the recorder patches libc at run time. After a traced call made from
`mov $NR, %eax; syscall` (b8 NN NN NN NN 0f 05) in libc's code, it writes a 20-byte stub into
an area the preload reserves (`mov $NR, %eax; movabs $RETURN, %r11; jmp td_hook_entry`) and
replaces the 7 bytes with `jmp stub` plus a 2-byte nop. `td_hook_entry` (assembly) steps over
the 128-byte red zone, saves the registers a `syscall` would preserve, aligns the stack and
calls `td_hook` (C compiled with `-mgeneral-regs-only`, so vector registers need no saving),
which records the call in process if it never blocks, else makes it through a second, traced
`syscall` instruction. The instruction after the original syscall is untouched, so code that
returns there is unaffected. A site is never patched if:
- some direct jump or call in libc may land on its `syscall` (all of libc's code is scanned
  as bytes, once per libc file; the result is cached under the trace root);
- any thread is stopped at that `syscall`, blocked in the call there (a restart resumes at
  the `syscall`), or has the address of that `syscall` in the top 64 KB of its stack (a
  signal frame of an interrupted, restartable call);
- the call just returned an ERESTART code;
- the call is clone, fork, vfork, exec, exit or sigreturn.
The patch bytes go into the event (blob `kPatch`, trace format 5) and replay writes them at
the same event, after the call has been made. `find /usr/include`: 118x native when every
call stops, 48x with the preload alone, 3.0x with patching; 44,098 of its 44,450 calls are
recorded in process. `TAPEDECK_NO_PATCH=1` turns patching off.

A signal or time slice landing in the middle of writing a record is held back while a
hardware watchpoint on the record's busy flag lets the thread finish it at full speed (one
stop, instead of single-stepping hundreds of instructions, during which a 1 ms timer signal
would arrive and be lost).

**Replaying buffered calls with no stop (done).** In replay, the preload's untraced `syscall`
becomes a 2-byte jump to `td_replay_stub` (preload/gadget.S) while the thread runs freely.
tapedeck writes the recorded answers into the second half of the thread's buffer; the stub
copies each answer's bytes with `rep movsb`, sets the result and returns, with no conditional
branch, so the branch count is exactly the recorded one; registers end as a `syscall` leaves
them and both paths store the same words below the stack pointer, so memory is identical too.
Each answer names where to go next: the next answer, or a stop pad (`int3`) for the first call
not fed, after which tapedeck puts the thread back before the `syscall` and lets it stop the
ordinary way. That is how a jump or a reverse step stops exactly at a buffered call, and how a
program making a call the recording does not have is still caught. At each stop tapedeck reads
the feed cursor to count the answers taken. Feeding is off while watchpoints are set (the stub
writes the program's memory in user mode). Replay of `find /usr/include`: 4.0 s before,
0.11 s now; `ls -la /usr/bin`: 0.91 s to 0.16 s. `TAPEDECK_NO_FEED=1` turns it off.

### Phase 9: release polish
Static binaries, a `.deb`, an install script, docs, the demo GIF and a write-up.

## No-PMU mode

rr refuses to run without hardware performance counters, which rules out many VMs and CI
runners. tapedeck falls back instead: ticks are off, and asynchronous signals and thread
switches are only allowed at system call boundaries, in both record and replay, so the two
still match. It is slower for some programs, but it runs in CI and in VMs.

## The demo

`examples/strategy`: a toy market maker reads a market data tape, timestamps with `rdtsc`, and
at 10:31:07 sends an order at a nonsense price. Record it once. In replay:
`watch -l order.price`, then `reverse-continue`, and gdb stops on the line that priced off a
stale quote. About 20 seconds as a GIF.

## Headline numbers

Measured and published with the machine and the date:

- recording overhead (times slower than native) on a benchmark set
- replay time compared to the original run
- trace size per second of recording
- time for `reverse-continue` to find a write 10 seconds back

## Releases

GitHub Releases with `tapedeck-<version>-x86_64-linux.tar.gz`, a `.deb`, `SHA256SUMS` and
notes for each version. CI builds and tests every push.

## Scope

x86-64 Linux only. Not planned for now: memory shared with processes outside the recording,
`io_uring`, GPU drivers, programs that use ptrace themselves.
