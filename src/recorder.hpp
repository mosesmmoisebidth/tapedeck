// tapedeck: recording a program under ptrace.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace td {

struct RecordOptions {
  std::vector<std::string> argv;
  std::string trace_dir;              // empty: next free directory under the trace root
  bool use_ticks = true;              // use the hardware branch counter if it is exact
  bool use_buffer = true;             // record common calls inside the program (the preload)
  bool quiet = false;                 // no warnings or summary on stderr
  bool child_output_to_null = false;  // send the program's stdout and stderr to /dev/null
};

struct RecordResult {
  bool started = false;  // the program was exec'd (false: it could not be run)
  int exit_code = 0;     // like a shell: the exit code, or 128 + signal number
  std::string trace_dir;
  uint64_t events = 0;
  uint64_t syscalls = 0;
  uint64_t buffered = 0;  // of those, recorded inside the program by the preload
  uint64_t patched_sites = 0;  // libc system call sites rerouted into the preload
  uint64_t clock_reads = 0;
  uint64_t signals = 0;
  uint64_t threads = 1;
  uint64_t trace_bytes = 0;  // the events file
  uint64_t file_bytes = 0;   // copies of mapped files
  double seconds = 0;        // from spawn until the last tracee exited
  bool ticks = false;
  uint64_t ticks_event = 0;
};

RecordResult record(const RecordOptions& opt);

// Where traces go by default: $TAPEDECK_DIR, else $XDG_DATA_HOME/tapedeck,
// else ~/.local/share/tapedeck. The newest trace is linked as <root>/latest.
std::string default_trace_root();

}  // namespace td
