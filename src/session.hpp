// tapedeck: the replay engine, with time travel.
//
// A ReplaySession replays a recording under full control: run forward to a
// breakpoint or watchpoint, step one instruction, jump to any event, and do
// all of that backwards too. Backwards works through checkpoints: frozen
// copies of the process (made by having it fork) taken every few events. To
// reach an earlier moment we resume the nearest checkpoint before it and run
// forward to that exact moment, located by the retired-branch count and the
// registers.
#pragma once

#include <sys/types.h>
#include <sys/user.h>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "trace.hpp"

namespace td {

// One point in the replayed execution. Two moments with the same next event,
// branch count and registers are the same point in time.
struct Moment {
  size_t event = 0;        // index of the next recorded event to replay
  uint64_t ticks = 0;      // conditional branches retired so far
  user_regs_struct regs{};
  bool at_event = false;   // stopped at event `event` itself, before replaying it
  bool at_end = false;     // the program has ended
  uint32_t tid = 0;        // the thread (as recorded) that is running at this moment
};

struct Stop {
  enum Kind {
    kStep,        // one step done
    kBreakpoint,  // a breakpoint hit (addr)
    kWatchpoint,  // a watched location was written (addr)
    kEvent,       // stopped at the requested event
    kSignal,      // a signal is about to be delivered to the program
    kStart,       // reached the start of the recording (going backwards)
    kEnd,         // reached the end of the recording
    kDiverged,    // the replay stopped matching the recording (message)
  };
  Kind kind = kStep;
  uint64_t addr = 0;
  int signo = 0;
  std::string message;
  // A watchpoint hit going backwards stops just before the write, like gdb
  // expects: memory still holds the old value, and this is the new one.
  uint64_t new_value = 0;
};

struct SessionOptions {
  std::string trace_dir;
  // Called with the program's recorded output (fd 1 or 2) as replay passes
  // it, tagged with the event that wrote it. Going backwards and forwards
  // again calls it again for the same event.
  std::function<void(size_t event, int fd, const char* data, size_t len)> on_output;
  // Events between automatic checkpoints. 0 disables checkpoints (and with
  // them, going backwards), which is what a plain `tapedeck replay` uses.
  size_t checkpoint_every = 32;
};

class ReplaySession {
 public:
  ReplaySession();
  ~ReplaySession();
  ReplaySession(const ReplaySession&) = delete;
  ReplaySession& operator=(const ReplaySession&) = delete;

  // Loads the trace and starts the program. On success it is stopped right
  // after its execve returned, before its first instruction: the start.
  bool open(const SessionOptions& opt, std::string* error);

  const std::vector<Event>& events() const;
  const std::map<std::string, std::string>& meta() const;
  const std::string& trace_dir() const;
  bool ticks_checked() const;
  bool can_reverse() const;  // checkpoints are working

  bool at_end() const;
  bool diverged() const;
  const std::string& divergence() const;
  int exit_code() const;
  size_t next_event() const;
  uint64_t ticks() const;
  Moment moment() const;
  bool regs(user_regs_struct* r) const;
  bool fpregs(user_fpregs_struct* f) const;  // x87 and SSE state
  bool read_memory(uint64_t addr, void* buf, size_t len) const;
  pid_t pid() const;
  size_t checkpoint_count() const;

  void set_breakpoint(uint64_t addr, bool enabled);
  const std::set<uint64_t>& breakpoints() const;
  // Stops right after a write to [addr, addr+len). len 1, 2, 4 or 8, aligned. Up to 4.
  bool set_watchpoint(uint64_t addr, int len, bool enabled);
  std::vector<std::pair<uint64_t, int>> watchpoints() const;

  Stop cont();
  Stop step();
  Stop reverse_cont();
  Stop reverse_step();
  Stop run_to_event(size_t index);  // forward or backward
  Stop seek(const Moment& m);
  Stop restart();                   // back to the start

  struct Stats {
    uint64_t emulated = 0;
    uint64_t executed = 0;
    uint64_t clock_reads = 0;
    uint64_t signals = 0;
  };
  const Stats& stats() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace td
