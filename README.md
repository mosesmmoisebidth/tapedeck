# tapedeck

Record a Linux program once. Replay it exactly. Step backwards to the bug.

tapedeck is a time-travel debugger for x86-64 Linux, written from scratch in C++20 and x86-64
assembly. It records everything a program receives from the outside world, replays the run
instruction for instruction, and lets you run it backwards inside gdb or VS Code.

> **Status:** Phase 1 of 9 done: recording works. Replay is next. See the
> [roadmap](docs/PLAN.md).

## Why

When a trading system makes a bad decision, the first question is "what did it see?". Firms
answer it by replaying the same market data to reproduce the same decision. tapedeck applies
that idea to any program: record the run once, then replay it as many times as you need, and
go backwards from the failure to its cause.

## What works today

**`tapedeck record`** runs a program under `ptrace` with address randomisation off. It logs
every system call with its arguments and result, and makes `rdtsc` fault so that every read of
the CPU clock is caught, emulated and stored. Each event is stamped with its exact position in
the run: the number of conditional branches the program had executed ("ticks"), read from a
hardware counter.

```
$ tapedeck record -- date
Mon Nov 30 03:28:33 AM EST 2026

tapedeck: recorded 63 events (52 system calls, 9 clock reads, 0 signals) in 0.014 s
tapedeck: trace saved to /home/moses/.local/share/tapedeck/date-0

$ tapedeck dump
#  event         ticks      tid  what
       0             0     1269  exec /usr/bin/date
       1             0     1269  execve("/usr/bin/date", ["date"], envp) = 0
       2             0     1269  rdtsc = 0x00000049a6db9a50  at 0x7ffff7fe404c
       3           421     1269  rdtsc = 0x00000049a6dfa11d  at 0x7ffff7fe452a
       4          3547     1269  brk(0) = 0x55555556f000
       5          4422     1269  arch_prctl(0x3001, 0x7fffffffdbc0) = -1 EINVAL
       6          5394     1269  mmap(0, 0x2000, 3, 34, -1, 0) = 0x7ffff7fb9000
       7          5708     1269  access("/etc/ld.so.preload", 4) = -1 ENOENT
       8          5713     1269  rdtsc = 0x00000049a700c993  at 0x7ffff7fe637a
       9          5822     1269  openat(AT_FDCWD, "/etc/ld.so.cache", 0x80000, 0) = 4
      ...
```

The `rdtsc` events at `0x7ffff7fe....` come from glibc's dynamic loader, which reads the clock
before `main` even starts. tapedeck catches those too.

**Determinism, tested.** Two recordings of the same program produce the same event stream: the
same calls, the same addresses, the same tick positions. Only values that come from outside the
program differ (clock readings, process ids), and those are exactly what the trace stores for
replay.

**`tapedeck envcheck`** finds the right hardware counter for the CPU. It calibrates every
candidate against [a hand-written assembly loop](asm/calibrate.S) with an exactly known number
of branches:

```
    0x5111c4  BR_INST_RETIRED.COND (Ice Lake and newer)             counted 200000, need 200000, same every run  <- exact
    0x5101c4  BR_INST_RETIRED.CONDITIONAL (Nehalem to Comet Lake)   counted 100000, need 200000, same every run

result: fast mode, exact positions using counter 0x5111c4
```

**`tapedeck bench`** measures recording overhead. Current numbers (i7-1165G7, WSL2, Nov 2026):

| program | native | recorded | overhead |
|---|---|---|---|
| compute loop (2M iterations) | 4.2 ms | 10.8 ms | 2.6x |
| `ls -la /usr/bin` (7,948 system calls) | 14.2 ms | 1.06 s | 75x |

Every system call currently costs two ptrace stops, which is why the call-heavy program is
slow. Phase 8 removes most of those stops (see the roadmap), and this table will show the
before and after.

## Quick start

```
cmake -S . -B build && cmake --build build -j
./build/tapedeck envcheck
./build/tapedeck record -- date
./build/tapedeck dump
ctest --test-dir build --output-on-failure
```

Requirements: x86-64 Linux, kernel 5.3 or newer, g++ 11 or newer, CMake 3.20 or newer. A
hardware performance counter is optional: without one, tapedeck records without ticks.

## How it works

A program only learns about the outside world through system calls and a few CPU instructions
such as `rdtsc`. tapedeck records the results of all of them using `ptrace`. On replay it feeds
the saved results back, so the program follows exactly the same path. Snapshots taken with
`fork` and the CPU's branch counter let it jump back to any exact instruction. The full design
is in [docs/PLAN.md](docs/PLAN.md).

## License

MIT, see [LICENSE](LICENSE).
