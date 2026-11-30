// tapedeck dump: print a trace, one event per line.
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

#include "commands.hpp"
#include "format.hpp"
#include "recorder.hpp"
#include "syscalls.hpp"
#include "trace.hpp"
#include "util.hpp"

namespace td {

int cmd_dump(int argc, char** argv) {
  bool summary = false;
  std::string dir;
  for (int i = 0; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--summary" || a == "-s") {
      summary = true;
    } else if (a == "-h" || a == "--help") {
      printf("usage: tapedeck dump [--summary] [TRACE_DIR]\n"
             "  TRACE_DIR defaults to the latest recording\n");
      return 0;
    } else if (!a.empty() && a[0] == '-') {
      fprintf(stderr, "tapedeck dump: unknown option %s\n", a.c_str());
      return 2;
    } else {
      dir = a;
    }
  }
  if (dir.empty()) dir = default_trace_root() + "/latest";

  std::vector<Event> events;
  std::string error, warning;
  if (!read_trace_events(dir + "/events", &events, &error, &warning)) {
    fprintf(stderr, "tapedeck dump: %s\n", error.c_str());
    return 1;
  }
  auto meta = read_meta(dir + "/meta");

  printf("trace      %s\n", dir.c_str());
  std::string args;
  int argc_meta = atoi(meta["argc"].c_str());
  for (int i = 0; i < argc_meta; ++i) args += (i ? " " : "") + meta["arg" + std::to_string(i)];
  printf("program    %s\n", args.c_str());
  printf("ticks      %s\n", meta["ticks_event"] == "none"
                                ? "none (no hardware counter)"
                                : (meta["ticks_event"] + " (retired conditional branches)").c_str());
  if (meta.count("exit_code")) printf("exit code  %s\n", meta["exit_code"].c_str());
  printf("events     %zu\n", events.size());
  if (!warning.empty()) printf("warning    %s\n", warning.c_str());
  printf("\n");

  if (summary) {
    std::map<std::string, uint64_t> counts;
    for (const Event& e : events) {
      if (e.kind == EventKind::kSyscall) counts[syscall_name(e.nr)]++;
      else if (e.kind == EventKind::kRdtsc) counts[e.rdtscp ? "(rdtscp)" : "(rdtsc)"]++;
      else if (e.kind == EventKind::kSignal) counts["(signal)"]++;
    }
    std::vector<std::pair<std::string, uint64_t>> rows(counts.begin(), counts.end());
    std::sort(rows.begin(), rows.end(), [](const auto& x, const auto& y) {
      return x.second != y.second ? x.second > y.second : x.first < y.first;
    });
    printf("  %8s  %s\n", "count", "event");
    for (const auto& [name, n] : rows) {
      printf("  %8llu  %s\n", static_cast<unsigned long long>(n), name.c_str());
    }
    return 0;
  }

  printf("# %6s  %12s  %7s  %s\n", "event", "ticks", "tid", "what");
  for (size_t i = 0; i < events.size(); ++i) {
    const Event& e = events[i];
    std::string ticks = e.ticks == kNoTicks
                            ? std::string("-")
                            : std::to_string(static_cast<unsigned long long>(e.ticks));
    printf("  %6zu  %12s  %7u  %s\n", i, ticks.c_str(), e.tid, format_event(e).c_str());
  }
  return 0;
}

}  // namespace td
