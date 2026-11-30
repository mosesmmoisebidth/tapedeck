// tapedeck: replaying a recording.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace td {

struct ReplayOptions {
  std::string trace_dir;
  bool echo_output = true;  // write the program's stdout/stderr output again, as recorded
};

struct ReplayResult {
  bool ok = false;         // every event replayed and matched
  std::string error;       // the replay could not start (bad trace, unsupported feature)
  std::string divergence;  // where and how the replay stopped matching the recording
  int exit_code = 0;       // the program's exit code, like a shell
  size_t total_events = 0;
  size_t matched = 0;
  uint64_t emulated = 0;   // system calls answered from the trace
  uint64_t executed = 0;   // system calls really performed (memory layout, signals)
  uint64_t clock_reads = 0;
  uint64_t signals = 0;
  bool ticks_checked = false;
  double seconds = 0;
};

ReplayResult replay(const ReplayOptions& opt);

}  // namespace td
