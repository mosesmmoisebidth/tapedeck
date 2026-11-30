// tapedeck export: a recording as a timeline for the Perfetto UI
// (https://ui.perfetto.dev) or chrome://tracing, in the Trace Event JSON
// format. One lane per thread; every system call, signal, clock read and
// thread switch is a marker with its details, and the stretches where each
// thread held the CPU are bars.
//
// The time axis is the program's own progress, not wall-clock time: retired
// conditional branches. Each thread has its own branch counter, but tapedeck
// runs one thread at a time, so adding up each thread's increments in
// execution order gives a single clock for the whole program. Shown as
// nanoseconds: 1 ns on the axis is one branch. Without a branch counter the
// axis is the event number (1 us per event).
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
namespace {

std::string json_str(const std::string& s) {
  std::string o = "\"";
  for (unsigned char c : s) {
    switch (c) {
      case '"': o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\n': o += "\\n"; break;
      case '\t': o += "\\t"; break;
      default:
        if (c < 0x20) {
          o += strprintf("\\u%04x", c);
        } else {
          o += static_cast<char>(c);
        }
    }
  }
  return o + "\"";
}

struct Marker {
  std::string name;
  const char* cat;
};

Marker marker_for(const Event& e) {
  switch (e.kind) {
    case EventKind::kSyscall:
      return {syscall_name(e.nr), e.buffered ? "system call (in process)" : "system call"};
    case EventKind::kRdtsc: return {e.rdtscp ? "rdtscp" : "rdtsc", "clock read"};
    case EventKind::kSignal: return {signal_name(e.signo), "signal"};
    case EventKind::kThreadStart: return {e.new_process ? "new process" : "new thread", "thread"};
    case EventKind::kExit: return {"exit", "process"};
    case EventKind::kExec: return {"exec", "process"};
    case EventKind::kSwitch:
      if (e.switch_reason == kSwitchVfork) return {"waits for its vfork child", "thread"};
      return {e.switch_reason == kSwitchBlocked ? "waits in " + syscall_name(e.nr) + "()" : "time slice over", "thread"};
  }
  return {"?", "other"};
}

}  // namespace

int cmd_export(int argc, char** argv) {
  std::string dir, out;
  for (int i = 0; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "-o" || a == "--output") {
      if (i + 1 >= argc) {
        fprintf(stderr, "tapedeck export: %s needs a file name\n", a.c_str());
        return 2;
      }
      out = argv[++i];
    } else if (a == "-h" || a == "--help") {
      printf("usage: tapedeck export [-o FILE] [TRACE_DIR]\n"
             "  writes the recording as a timeline (Trace Event JSON) for https://ui.perfetto.dev\n"
             "  or chrome://tracing; FILE defaults to TRACE_DIR/timeline.json\n");
      return 0;
    } else if (!a.empty() && a[0] == '-') {
      fprintf(stderr, "tapedeck export: unknown option %s\n", a.c_str());
      return 2;
    } else {
      dir = a;
    }
  }
  if (dir.empty()) dir = default_trace_root() + "/latest";
  if (out.empty()) out = dir + "/timeline.json";

  std::vector<Event> ev;
  std::string error, warning;
  if (!read_trace_events(dir + "/events", &ev, &error, &warning)) {
    fprintf(stderr, "tapedeck export: %s\n", error.c_str());
    return 1;
  }
  auto meta = read_meta(dir + "/meta");
  bool have_ticks = meta["ticks_event"] != "none";
  std::string program;
  int nargs = atoi(meta["argc"].c_str());
  for (int i = 0; i < nargs; ++i) program += (i ? " " : "") + meta["arg" + std::to_string(i)];

  FILE* f = fopen(out.c_str(), "w");
  if (!f) {
    fprintf(stderr, "tapedeck export: cannot write %s\n", out.c_str());
    return 1;
  }
  uint32_t pid = ev.empty() ? 1 : ev[0].tid;
  bool first = true;
  auto emit = [&](const std::string& obj) {
    fprintf(f, "%s\n%s", first ? "" : ",", obj.c_str());
    first = false;
  };
  fprintf(f, "{\"displayTimeUnit\":\"ns\",\"traceEvents\":[");
  emit(strprintf("{\"name\":\"process_name\",\"ph\":\"M\",\"pid\":%u,\"args\":{\"name\":%s}}", pid,
                 json_str(program + (have_ticks ? "  (time axis: conditional branches, 1 ns = 1 branch)"
                                                : "  (time axis: event number, 1 us = 1 event)"))
                     .c_str()));

  // The program-wide clock, in branches (or events), and each thread's last
  // branch count. A thread's counter starts at 0 when it starts.
  uint64_t clock = 0;
  std::map<uint32_t, uint64_t> last;
  std::map<uint32_t, bool> named;
  auto name_thread = [&](uint32_t tid, const std::string& what) {
    if (named[tid]) return;
    named[tid] = true;
    emit(strprintf("{\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":%u,\"tid\":%u,\"args\":{\"name\":%s}}", pid, tid,
                   json_str(what).c_str()));
  };
  auto ts = [&](uint64_t t) { return have_ticks ? t / 1000.0 : static_cast<double>(t); };

  // Who holds the CPU: a bar per stretch.
  uint32_t running = pid;
  uint64_t run_start = 0;
  auto close_run = [&](uint64_t end) {
    if (end > run_start) {
      emit(strprintf("{\"name\":\"running\",\"cat\":\"cpu\",\"ph\":\"X\",\"ts\":%.3f,\"dur\":%.3f,\"pid\":%u,\"tid\":%u}",
                     ts(run_start), ts(end) - ts(run_start), pid, running));
    }
  };

  name_thread(pid, strprintf("thread %u (main)", pid));
  for (size_t i = 0; i < ev.size(); ++i) {
    const Event& e = ev[i];
    // The thread this event happens on: a new thread is announced by its parent.
    uint32_t on = e.kind == EventKind::kThreadStart ? e.parent_tid : e.tid;
    if (have_ticks) {
      if (e.ticks != kNoTicks && e.kind != EventKind::kThreadStart) {
        uint64_t prev = last.count(on) ? last[on] : 0;
        if (e.ticks >= prev) clock += e.ticks - prev;
        last[on] = e.ticks;
      }
      clock += 1;  // keep events strictly in order
    } else {
      clock = i;
    }
    if (on != running) {
      close_run(clock);
      running = on;
      run_start = clock;
    }
    if (e.kind == EventKind::kThreadStart) {
      last[e.tid] = 0;
      name_thread(e.tid, strprintf("thread %u", e.tid));
    }
    name_thread(on, strprintf("thread %u", on));
    Marker m = marker_for(e);
    std::string args = strprintf("\"event\":%zu,\"what\":%s", i, json_str(format_event(e)).c_str());
    if (e.ticks != kNoTicks && e.kind != EventKind::kThreadStart) {
      args += strprintf(",\"thread branches\":%llu", static_cast<unsigned long long>(e.ticks));
    }
    emit(strprintf("{\"name\":%s,\"cat\":%s,\"ph\":\"i\",\"s\":\"t\",\"ts\":%.3f,\"pid\":%u,\"tid\":%u,\"args\":{%s}}",
                   json_str(m.name).c_str(), json_str(m.cat).c_str(), ts(clock), pid, on, args.c_str()));
  }
  close_run(clock);
  fprintf(f, "\n]}\n");
  bool ok = fclose(f) == 0;
  if (!ok) {
    fprintf(stderr, "tapedeck export: cannot write %s\n", out.c_str());
    return 1;
  }
  printf("%s\n", out.c_str());
  fprintf(stderr, "tapedeck: %zu events, %zu threads; open it at https://ui.perfetto.dev (Open trace file)\n",
          ev.size(), named.size());
  return 0;
}

}  // namespace td
