// tapedeck: how each system call is recorded and replayed.
#pragma once

#include <sys/types.h>

#include <cstdint>

#include "trace.hpp"

namespace td {

enum class ReplayMode {
  kEmulate,               // skip the real call; return the recorded result and memory writes
  kExecute,               // really perform it: it shapes the address space or signal state
  kExecuteThenSetResult,  // perform it, then return the recorded result (set_tid_address)
  kMmap,                  // map anonymous memory at the recorded address, fill from the trace
  kMremap,                // perform it, forcing the recorded destination
  kSignalSelf,            // kill/tgkill/tkill aimed at the program itself: perform it
  kExec,                  // execve: perform it
  kUnsupported,           // new processes (fork, vfork, clone without CLONE_THREAD)
  kCloneThread,           // clone with CLONE_THREAD: perform it, then hand out the recorded thread id
};

ReplayMode replay_mode(uint64_t nr);

// Calls the recorder makes fail with ENOSYS, so the program falls back to
// something that can be replayed: rseq (the kernel writes into it in the
// background) and io_uring (the kernel does I/O behind ptrace's back).
bool record_blocks(uint64_t nr);

// Recording, at the syscall-exit stop of an emulated call: saves every byte
// the kernel wrote into the program's memory, as kMemWrite blobs. Returns
// false if tapedeck has no model of the call, so the caller can warn.
bool capture_outputs(pid_t tid, Event& e);

}  // namespace td
