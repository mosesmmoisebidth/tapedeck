// tapedeck studio: the replay engine on its own thread.
//
// ptrace only accepts requests from the thread that attached, so one worker
// thread owns the ReplaySession and does every operation. The UI posts
// commands and reads snapshots; it never touches the session, and it keeps
// drawing at full speed while a long reverse search runs.
#pragma once

#include <sys/user.h>

#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "debuginfo.hpp"
#include "session.hpp"

namespace studio {

enum class Cmd {
  kCont,
  kReverseCont,
  kStep,
  kReverseStep,
  kNextLine,
  kPrevLine,
  kRunToEvent,
  kRestart,
  kToEnd,
  kToggleBreakpoint,
  kToggleWatch,
  kWhoWrote,
  kMemoryView,
  kSelectFrame,
  kQuit,
};

struct Command {
  Cmd cmd = Cmd::kStep;
  uint64_t a = 0;
  int64_t b = 0;
  std::string label;  // for "who wrote" messages
  int var_kind = -1;  // VarInfo::Kind of the variable, for showing its value
};

struct VarValue {
  VarInfo info;
  uint64_t addr = 0;
  bool readable = false;
  std::string value;
};

struct Snapshot {
  uint64_t serial = 0;
  bool ready = false;
  std::string error;  // the recording could not be opened
  bool busy = false;
  std::string busy_what;
  std::string status;  // what the last operation did
  bool status_is_error = false;
  uint64_t wrote_at = 0;  // after "who wrote it?": address of the writing instruction
  td::Moment moment;
  bool at_end = false;
  bool diverged = false;
  std::string divergence;
  user_regs_struct regs{};
  user_regs_struct prev_regs{};
  bool have_regs = false;
  bool have_prev = false;
  uint64_t code_addr = 0;
  std::vector<uint8_t> code;
  std::vector<Frame> frames;
  int selected_frame = 0;
  std::vector<VarValue> locals;
  std::vector<VarValue> globals;
  uint64_t mem_addr = 0;
  std::vector<uint8_t> mem;
  std::set<uint64_t> breakpoints;
  std::vector<std::pair<uint64_t, int>> watches;
  size_t checkpoints = 0;
  bool can_reverse = false;
  std::string output;
  double op_ms = 0;
};

class Engine {
 public:
  Engine() = default;
  ~Engine();
  Engine(const Engine&) = delete;
  Engine& operator=(const Engine&) = delete;

  void start(const std::string& trace_dir);
  void post(Command c);
  uint64_t serial() const;
  Snapshot snapshot() const;

  // Fixed once snapshot().ready is true.
  const std::vector<td::Event>& events() const { return events_; }
  const std::map<std::string, std::string>& meta() const { return meta_; }
  const DebugInfo& debug() const { return debug_; }
  const std::string& trace_dir() const { return trace_dir_; }

 private:
  void run();
  void execute(const Command& c);
  void publish(bool busy, const std::string& what);
  void fill(Snapshot& s);
  void load_debug_info();
  std::string describe(const td::Stop& s);
  td::Stop next_line();
  td::Stop prev_line();
  uint64_t frame_cfa(const user_regs_struct& r);

  std::string trace_dir_;
  std::thread thread_;
  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::deque<Command> queue_;
  Snapshot snap_;

  // Worker thread only.
  std::unique_ptr<td::ReplaySession> session_;
  std::vector<td::Event> events_;
  std::map<std::string, std::string> meta_;
  DebugInfo debug_;
  std::map<size_t, std::string> outputs_;
  size_t out_event_ = SIZE_MAX;
  int selected_frame_ = 0;
  uint64_t mem_addr_ = 0;
  user_regs_struct last_regs_{};
  bool have_last_ = false;
  std::string status_;
  bool status_error_ = false;
  uint64_t wrote_at_ = 0;
};

}  // namespace studio
