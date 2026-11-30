tapedeck for Windows
====================

tapedeck is a time-travel debugger for x86-64 Linux programs: record a program once, replay
that exact run as often as you like, and step backwards through it. It is built on Linux
kernel features (ptrace, seccomp, the CPU's branch counter, rdtsc trapping) that Windows does
not have, so on Windows it runs inside WSL 2, the real Linux kernel that comes with Windows 10
and 11. tapedeck.exe makes that transparent: you type tapedeck commands in PowerShell or cmd,
and they run inside WSL in your current folder.

What it debugs: Linux programs (built in WSL, or any Linux x86-64 binary). It does not record
native Windows .exe programs.

Setup
-----

1. WSL 2 (once). If `wsl --status` fails, in an administrator PowerShell run

       wsl --install

   and restart Windows. Ubuntu 22.04 or newer works out of the box.

2. Install tapedeck into WSL, from the folder you unzipped:

       .\tapedeck.exe install

   This copies the bundled Linux build (tapedeck-<version>-x86_64-linux.tar.gz) to ~/.local
   inside WSL and runs `tapedeck envcheck`, which tells you whether this machine has the
   hardware branch counter that going backwards needs (recent Windows on Intel and AMD does).

3. Optional: add this folder to your PATH, so `tapedeck` works from anywhere.

Use
---

    tapedeck record -- ls -la /usr/bin      record a Linux program
    tapedeck replay                         replay the latest recording exactly
    tapedeck studio                         the desktop debugger (its window opens on your
                                            Windows desktop through WSLg)
    tapedeck gdb                            debug the recording in gdb, forwards and backwards
    tapedeck export                         a timeline for https://ui.perfetto.dev

Arguments that are Windows paths (C:\...) are turned into WSL paths (/mnt/c/...).
To use a WSL distribution other than the default one, set TAPEDECK_WSL_DISTRO, for example
`$env:TAPEDECK_WSL_DISTRO = "Ubuntu-24.04"`.

Note for PowerShell 5.1: it drops double quotes inside arguments to native programs (its own
long-standing bug). Use cmd, PowerShell 7, or single quotes without embedded double quotes.

More: https://github.com/mosesmmoisebidth/tapedeck
