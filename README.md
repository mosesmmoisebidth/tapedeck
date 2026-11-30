# tapedeck

Record a Linux program once. Replay it exactly. Step backwards to the bug.

tapedeck is a time-travel debugger for x86-64 Linux, written from scratch in C++20 and x86-64
assembly. It records everything a program receives from the outside world, replays the run
instruction for instruction, and lets you run it backwards: put a watchpoint on a variable,
press "run backwards", and land on the instruction that last wrote it.

![tapedeck studio, three "who wrote it?" clicks back from a crash, on the line that wrote the bad value](docs/images/demo-market-maker.png)

*A toy market maker ([examples/strategy](examples/strategy)) aborted on a risk check: "order
price 90.77 is far from the market". From the crash, three clicks on "who wrote it?" ran the
recording backwards: `order_price` was written by `quote_order()` from `fair`, `fair` was
written by `on_quote()` from `last_ask`, and `last_ask` was written here, as `0`, from a
damaged line of market data (`ask = 0` in the locals). Each step took a few milliseconds.*

**Demo video (2 minutes):** [docs/media/tapedeck-demo.mp4](docs/media/tapedeck-demo.mp4) shows
recording, replay, the studio controls (run and step forwards and backwards, breakpoints,
"who wrote it?"), the gdb server, threads and recording speed, all from real runs.

> **Status:** recording (with common calls recorded inside the process), exact replay
> (including multithreaded programs and child processes: shells, pipelines, `subprocess`),
> exact signal delivery, reverse execution, the desktop debugger and a gdb server work. Next: more speed. See the [roadmap](docs/PLAN.md), and
> [how it works](docs/DESIGN.md) for the mechanisms in detail.

## Why

When a trading system makes a bad decision, the first question is "what did it see?". Firms
answer it by replaying the same market data to reproduce the same decision. tapedeck applies
that idea to any program: record the run once, then replay it as many times as you need, and
go backwards from the failure to its cause.

## What it does

**Record.** `tapedeck record -- ./program` runs the program under `ptrace` and saves every
system call result, every byte the kernel writes into its memory, every CPU clock read
(`rdtsc` is made to fault and is emulated), and every signal. Each event is stamped with its
exact position in the run: the number of conditional branches the program had retired, read
from a hardware counter that `tapedeck envcheck` calibrates against
[a hand-written assembly loop](asm/calibrate.S).

**Replay.** `tapedeck replay` runs the program again and feeds it the recorded answers. Calls
that shape the process (`mmap`, `brk`, signal state) are really performed, with mapped files
refilled from copies saved in the trace. The vDSO clock functions are overwritten with
[assembly stubs](asm/vdso_stubs.S) that make real system calls, so time is recorded too.
Every system call, address and branch count is checked against the recording; the first
mismatch is reported with both sides. Timer signals and other asynchronous signals are
delivered at exactly the recorded instruction: the branch counter interrupts the program just
before the spot, an `int3` takes it to the exact address, and the full register set confirms
the moment.

**Threads.** With more than one thread, tapedeck runs one thread at a time: the running thread
keeps the CPU until its time slice ends (a branch counter interrupt after 50,000 branches) or
it enters a call that may block, such as a futex wait. Every hand-over is recorded at its
exact position, so the replay interleaves the threads identically, data races included.

**Go backwards.** Replay is an engine (`ReplaySession`) with breakpoints, hardware
watchpoints, single-step, and the same in reverse. It keeps checkpoints: frozen copies of the
process made by pointing it at a `syscall` instruction with `clone(CLONE_PARENT | SIGCHLD)`.
To reach an earlier moment it resumes the nearest checkpoint and runs forward to the exact
branch count and registers. `reverse-continue` runs forward from a checkpoint collecting
breakpoint and watchpoint hits and stops at the last one.

**tapedeck studio** is the desktop debugger, built with Dear ImGui: a clickable timeline of
every event, source with breakpoints, disassembly (Zydis), registers, call stack (DWARF CFI
via elfutils), variables, memory and output, with run, step, next line and all of them
backwards. The replay engine runs on its own thread, so the window stays responsive.

**gdb.** `tapedeck gdb` replays the latest recording under stock gdb through the gdb remote
protocol, so `break`, `watch`, `continue`, `step` and also `reverse-continue`, `reverse-step`,
`reverse-next` and `reverse-finish` all work:

```
$ tapedeck gdb
(gdb) break apply
(gdb) continue
Breakpoint 1, apply (amount=1) at watch.c:9
(gdb) watch balance
(gdb) continue
Hardware watchpoint 2: balance
Old value = 1000
New value = 1001
(gdb) reverse-continue
...
```

A recorded crash stops at the fault, like a live debugger, and from there you can step
backwards. `tapedeck serve -p 5555` runs the server alone, for any gdb front end. In VS Code
(C/C++ extension), a launch configuration like this one connects to it; reverse commands go
through the debug console as `-exec reverse-continue`. (This uses the same protocol that gdb
uses; it has not been tested in VS Code yet.)

```json
{ "name": "tapedeck", "type": "cppdbg", "request": "launch",
  "program": "${workspaceFolder}/build/tests/watch", "cwd": "${workspaceFolder}",
  "MIMode": "gdb", "miDebuggerServerAddress": "localhost:5555" }
```

**Timeline.** `tapedeck export` writes the recording as Trace Event JSON for the
[Perfetto UI](https://ui.perfetto.dev) (Open trace file; it parses the file in the browser) or
`chrome://tracing`: one lane per thread, a marker for every system call, signal, clock read
and thread switch with its full details, and a bar for each stretch a thread held the CPU. The
time axis is the program's own progress in conditional branches (1 ns on the axis = 1 branch):
each thread counts its own branches, and since tapedeck runs one thread at a time, adding up
the increments in execution order gives one clock for the whole program.

## The demo

```
cmake -S . -B build && cmake --build build -j
./build/tapedeck record -- ./build/examples/market_maker examples/strategy/tape.csv
./build/tapedeck studio
```

The program stops with `RISK: order price 90.77 is far from the market (100.91)`. In the
studio, press End, then use "who wrote it?" in the Globals tab on `order_price`, then on
`fair`, then on `last_ask`. The last one lands on `last_ask = ask;` with `ask = 0`; the call
stack shows the parser in `main()` that accepted a line with no ask price. See
[examples/strategy/README.md](examples/strategy/README.md).

## Verified

- `date`, random bytes, 2,000 clock reads, `getpid`, a `SIGSEGV` crash, `ls`, `sort` and
  **Python 3** replay with identical output and identical branch counts at every event, even
  after the input file is deleted. 2,300 replays in a row without a single divergence.
- A loop interrupted by a 2 ms timer 20+ times, whose result depends on the exact instruction
  each signal hit, replays identically 50 times in a row.
- Two threads racing on an unlocked counter lose a different number of updates on every run
  (350,003, then 299,991, then 350,004); each replay loses exactly the same ones. A producer
  and two consumers on a mutex and condition variables (1,500 blocking hand-offs) replay with
  the same split of work every time.
- Programs that start child processes replay too, each child with its own memory: a shell
  pipeline (`echo hi | tr a-z A-Z`), a `$(...)` subshell, Python's `subprocess.run` and
  `os.posix_spawn` (whose `clone(CLONE_VFORK)` keeps the parent waiting inside the call
  until the child execs). 10 replays in a row of each match event for event. Children that
  crash or are killed with SIGTERM or SIGKILL replay too.
- Going backwards works while several threads or processes run: twelve random jumps per
  program land exactly where fresh forward-only sessions do, and stepping forwards then
  backwards visits the same moments, across thread switches, vfork and children killed by
  signals. A reverse step in the multithreaded test takes about 40 ms.
- A watchpoint on a variable written 20 times stops on the same 20 writes going backwards
  from the end, each at the identical moment. 300 steps forward then 300 reverse-steps across
  system calls visit the same moments.
- In the studio, "who wrote it?" from the end of a recording finds the write in 9 ms.
- Stock gdb 12 drives a recording through `tapedeck gdb`: breakpoints and watchpoints in both
  directions, backtraces, and a recorded `SIGSEGV` stopping at the fault.

The tests are in [tests/](tests/): `ctest --test-dir build --output-on-failure`.

## Install

Prebuilt for x86-64 Linux with glibc 2.35 or newer (Ubuntu 22.04 and later), from the
[releases](https://github.com/mosesmmoisebidth/tapedeck/releases):

```
# into ~/.local (checks the download against the release's SHA256SUMS)
curl -fsSL https://raw.githubusercontent.com/mosesmmoisebidth/tapedeck/main/tools/install.sh | sh

# or the Debian/Ubuntu package
sudo apt install ./tapedeck_<version>_amd64.deb

# or from source
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
cmake --install build --component tapedeck --prefix ~/.local
```

**Windows.** tapedeck is built on Linux kernel features (ptrace, seccomp, the branch counter,
`rdtsc` trapping) that Windows does not have, so on Windows it runs inside WSL 2 and debugs
Linux programs; it does not record native `.exe` programs. The Windows release,
`tapedeck-<version>-windows-x64.zip`, holds `tapedeck.exe`, a small native launcher
([windows/tapedeck_win.cpp](windows/tapedeck_win.cpp)), and the Linux build:

```
.\tapedeck.exe install                    # puts the Linux build into WSL (~/.local), once
.\tapedeck.exe record -- ls -la /usr/bin  # then every command runs inside WSL, in this folder
.\tapedeck.exe studio                     # the window opens on the Windows desktop (WSLg)
```

Windows paths in arguments (`C:\...`) become WSL paths, exit codes pass through, and
`TAPEDECK_WSL_DISTRO` picks a distribution other than the default. macOS has no equivalent
of these kernel features and is not supported.

## Quick start

```
cmake -S . -B build && cmake --build build -j
./build/tapedeck envcheck          # what this machine supports
./build/tapedeck record -- date    # record
./build/tapedeck replay            # replay the latest recording
./build/tapedeck dump              # every event in the trace
./build/tapedeck export            # a timeline for ui.perfetto.dev
./build/tapedeck studio            # open it in the desktop debugger
./build/tapedeck gdb               # or in gdb, with reverse execution
```

Requirements: x86-64 Linux, kernel 5.3 or newer, g++ 11 or newer, CMake 3.20 or newer. Exact
signal placement and going backwards need a hardware branch counter (most bare-metal Intel
and AMD machines, and WSL2 on recent Windows). The studio also needs SDL2, OpenGL and elfutils
`libdw`; without them it is skipped.

In the studio: F5 run, Shift+F5 run backwards, F10 next line, Shift+F10 previous line, F11
step one instruction, Shift+F11 step back, F9 breakpoint, Home start, End end.

## Recording overhead

i7-1165G7, WSL2, November 2026, from `tapedeck bench -n 9` (native runs and both kinds of
recording take turns; medians). "Every call stops" is `tapedeck record --no-buffer`:

| program | native | every call stops | tapedeck |
|---|---|---|---|
| `find /usr/include -name '*.h'` (44,450 system calls) | 41 ms | 118x | **3.0x** |
| `ls -la /usr/bin` (7,961 system calls) | 14 ms | 63x | **3.3x** |
| `python3 -c pass` | 15 ms | 6.4x | **4.0x** |
| clock reads under a 1 ms timer signal | 1.7 ms | 1,661x | **17x** |
| compute loop (2M iterations, 58 system calls) | 3.9 ms | 3.0x | 3.6x |
| the market maker demo (rdtsc-heavy, 84 system calls) | 6.2 ms | 3.7x | 5.4x |

A ptrace stop costs tens of microseconds, and a traced system call costs two of them. So the
common calls that never block (the stat family, `statx`, `getdents64`, xattrs, `readlink`,
clock reads, `close`, `lseek`, most of `fcntl`, opening directories) are recorded inside the
program instead, by `libtapedeck_preload.so`:

- A seccomp filter lets system calls through untraced from exactly one `syscall` instruction,
  in a small assembly gadget; every other call still stops for tapedeck.
- The library replaces those glibc functions with versions that make the call through the
  gadget and append it, with every byte the kernel wrote, to a buffer that tapedeck copies
  into the trace at the next stop.
- Calls glibc makes internally (`readdir`, `opendir`, `closedir`) go through no function a
  library can replace. So after the first traced call from a `mov $NR, %eax; syscall` site in
  libc, tapedeck rewrites those 7 bytes into a jump to a per-site stub that leads into the
  library's assembly hook (see [preload/gadget.S](preload/gadget.S)). It first checks that
  no jump in libc lands on that `syscall`, and that no thread or saved signal frame would
  resume there.

Replay is still checked at every event. It runs under `PTRACE_SYSEMU`, so each call answered
from the trace costs one stop instead of two, and the buffered calls cost none: a branch-free
assembly stub hands the program their recorded answers (replay of the `find` above: 4.0 s
with a stop per call, 0.11 s now). The library costs a few milliseconds at startup, which shows on the short programs at
the bottom of the table.

## License

MIT, see [LICENSE](LICENSE). The studio embeds the Inter and JetBrains Mono fonts, both under
the SIL Open Font License (see [studio/fonts](studio/fonts)).
