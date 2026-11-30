// tapedeck: the trace format.
//
// A trace is a directory:
//   meta     key=value lines: program, arguments, counter, machine, results
//   env      the environment the program started with, NUL separated
//   events   "TAPEDECK" + u32 version + u32 reserved, then length-prefixed
//            little-endian frames, one per event, in the order they happened
//   files/   copies of every file the program mapped into memory
#pragma once

#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "util.hpp"

namespace td {

inline constexpr char kTraceMagic[8] = {'T', 'A', 'P', 'E', 'D', 'E', 'C', 'K'};
inline constexpr uint32_t kTraceVersion = 7;

enum class EventKind : uint8_t {
  kExec = 1,         // the program image was replaced (execve succeeded)
  kSyscall = 2,      // one system call: arguments and result
  kRdtsc = 3,        // one rdtsc or rdtscp, emulated by tapedeck
  kSignal = 4,       // a signal delivered to the program
  kThreadStart = 5,  // a new thread or process joined the recording
  kExit = 6,         // a thread or process ended
  kSwitch = 7,       // this thread stops running here and another one takes the CPU
};

// Why a thread gave up the CPU (kSwitch).
inline constexpr uint8_t kSwitchPreempted = 0;  // its time slice ran out, at (ticks, registers)
inline constexpr uint8_t kSwitchBlocked = 1;    // it entered a system call that may block (nr)
inline constexpr uint8_t kSwitchVfork = 2;      // its vfork made a child; it waits until the child execs or exits

enum class BlobTag : uint8_t {
  kStringArg = 1,    // key = argument index, data = the C string it pointed to
  kDataPreview = 2,  // key = argument index, data = first bytes of a buffer passed in
  kStringList = 3,   // key = argument index, data = strings of an argv-style array, NUL separated
  kMemWrite = 4,     // key = address, data = bytes the kernel wrote there
  kAtRandom = 5,     // key = address, data = the 16 AT_RANDOM bytes the kernel gave the program
  kMappedFile = 6,   // key = file offset, data = name of the saved copy under files/
  kRegs = 7,         // data = user_regs_struct at the moment of a signal
  kSigInfo = 8,      // data = the siginfo_t the signal carried
  kPatch = 9,        // key = address, data = code tapedeck wrote there after this call (a patched libc site)
  kEcho = 10,        // key = 1 or 2: this write reached the program's original stdout or stderr
};

struct Blob {
  BlobTag tag = BlobTag::kStringArg;
  uint64_t key = 0;
  std::string data;
};

struct Event {
  EventKind kind = EventKind::kSyscall;
  uint32_t tid = 0;
  uint64_t ticks = kNoTicks;
  uint64_t rip = 0;

  // kSyscall
  uint64_t nr = 0;
  uint64_t args[6] = {};
  int64_t ret = 0;
  bool returned = true;  // false for exit/exit_group, or a thread that died inside the call
  bool buffered = false; // recorded inside the program by the preload, without a ptrace stop

  // kRdtsc
  uint64_t tsc = 0;
  uint32_t tsc_aux = 0;
  bool rdtscp = false;

  // kSignal
  int32_t signo = 0;
  int32_t si_code = 0;

  // kThreadStart
  uint32_t parent_tid = 0;
  bool new_process = false;

  // kExit
  int32_t wait_status = 0;

  // kSwitch (nr holds the system call for kSwitchBlocked)
  uint8_t switch_reason = kSwitchPreempted;

  // kExec
  std::string path;

  std::vector<Blob> blobs;

  const Blob* find_blob(BlobTag tag, uint64_t key) const;
  const Blob* find_blob(BlobTag tag) const;  // first blob with this tag, any key
};

class TraceWriter {
 public:
  TraceWriter() = default;
  ~TraceWriter();
  TraceWriter(const TraceWriter&) = delete;
  TraceWriter& operator=(const TraceWriter&) = delete;

  bool open(const std::string& path);
  void write(const Event& e);
  void close();
  uint64_t bytes_written() const { return bytes_; }

 private:
  void flush();
  FILE* f_ = nullptr;
  std::vector<uint8_t> buf_;
  uint64_t bytes_ = 0;
};

// Reads every event in an events file. If the file ends in a damaged frame
// (for example the recorder was killed), returns the events before it and
// describes the problem in `warning`.
bool read_trace_events(const std::string& path, std::vector<Event>* out, std::string* error,
                       std::string* warning);

using Meta = std::vector<std::pair<std::string, std::string>>;
bool write_meta(const std::string& path, const Meta& meta);
std::map<std::string, std::string> read_meta(const std::string& path);

}  // namespace td
