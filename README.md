# tapedeck

Record a Linux program once. Replay it exactly. Step backwards to the bug.

tapedeck is a time-travel debugger for x86-64 Linux, written from scratch in C++20 and x86-64
assembly. It records everything a program receives from the outside world, replays the run
instruction for instruction, and lets you run it backwards inside gdb or VS Code.

> **Status:** early development, Phase 0 of 9. See the [roadmap](docs/PLAN.md).

## Why

When a trading system makes a bad decision, the first question is "what did it see?". Firms
answer it by replaying the same market data to reproduce the same decision. tapedeck applies
that idea to any program: record the run once, then replay it as many times as you need, and
go backwards from the failure to its cause.

## How it works

A program only learns about the outside world through system calls and a few CPU instructions
such as `rdtsc`. tapedeck records the results of all of them using `ptrace`. On replay it feeds
the saved results back, so the program follows exactly the same path. Snapshots taken with
`fork` and the CPU's branch counter let it jump back to any exact instruction. The full design
is in [docs/PLAN.md](docs/PLAN.md).

## License

MIT, see [LICENSE](LICENSE).
