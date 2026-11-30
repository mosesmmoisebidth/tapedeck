// tapedeck dump: print a trace, one event per line.
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "commands.hpp"
#include "recorder.hpp"
#include "syscalls.hpp"
#include "trace.hpp"
#include "util.hpp"

namespace td {
namespace {

// A negative C int (an fd of -1, AT_FDCWD) arrives in a 64-bit register with
// the upper half zero, not sign-extended. Read such values as int32.
int32_t as_int32(uint64_t v) { return static_cast<int32_t>(static_cast<uint32_t>(v)); }

std::string format_arg(uint64_t v) {
  int64_t s = static_cast<int64_t>(v);
  if (s > -4096 && s < 4096) return std::to_string(s);
  if ((v >> 32) == 0 && as_int32(v) < 0 && as_int32(v) > -4096) return std::to_string(as_int32(v));
  return strprintf("0x%llx", static_cast<unsigned long long>(v));
}

std::string signal_name(int sig) {
  const char* n = sigabbrev_np(sig);
  return n ? std::string("SIG") + n : strprintf("signal %d", sig);
}

std::string format_syscall(const Event& e) {
  int idx[2];
  int nstr = syscall_string_args(e.nr, idx);
  bool path_at_1 = (nstr > 0 && idx[0] == 1);
  std::string s = syscall_name(e.nr) + "(";
  int n = syscall_arity(e.nr);
  for (int i = 0; i < n; ++i) {
    if (i) s += ", ";
    if (const Blob* b = e.find_blob(BlobTag::kStringArg, i)) {
      s += "\"" + escape_bytes(b->data, 96) + "\"";
    } else if (const Blob* p = e.find_blob(BlobTag::kDataPreview, i)) {
      s += "\"" + escape_bytes(p->data.substr(0, 32), 32) + "\"";
      if (e.args[2] > 32) s += "...";
    } else if (const Blob* l = e.find_blob(BlobTag::kStringList, i)) {
      s += "[";
      size_t start = 0;
      bool first = true;
      while (start <= l->data.size()) {
        size_t end = l->data.find('\0', start);
        if (end == std::string::npos) end = l->data.size();
        if (!first) s += ", ";
        s += "\"" + escape_bytes(l->data.substr(start, end - start), 64) + "\"";
        first = false;
        start = end + 1;
      }
      s += "]";
    } else if (e.nr == SYS_execve && i == 2) {
      s += "envp";
    } else if (i == 0 && path_at_1 && as_int32(e.args[0]) == -100) {
      s += "AT_FDCWD";
    } else {
      s += format_arg(e.args[i]);
    }
  }
  s += ")";
  if (!e.returned) return s + " = ?";
  if (e.ret < 0 && e.ret > -4096) {
    return s + " = -1 " + errno_name(static_cast<int>(-e.ret));
  }
  if (syscall_returns_address(e.nr)) {
    return s + strprintf(" = 0x%llx", static_cast<unsigned long long>(e.ret));
  }
  return s + " = " + std::to_string(e.ret);
}

std::string format_event(const Event& e) {
  switch (e.kind) {
    case EventKind::kExec:
      return "exec " + e.path;
    case EventKind::kSyscall:
      return format_syscall(e);
    case EventKind::kRdtsc:
      if (e.rdtscp) {
        return strprintf("rdtscp = 0x%016llx, aux %u  at 0x%llx",
                         static_cast<unsigned long long>(e.tsc), e.tsc_aux,
                         static_cast<unsigned long long>(e.rip));
      }
      return strprintf("rdtsc = 0x%016llx  at 0x%llx", static_cast<unsigned long long>(e.tsc),
                       static_cast<unsigned long long>(e.rip));
    case EventKind::kSignal:
      return strprintf("signal %s (code %d)  at 0x%llx", signal_name(e.signo).c_str(), e.si_code,
                       static_cast<unsigned long long>(e.rip));
    case EventKind::kThreadStart:
      return strprintf("new %s %u (from %u)", e.new_process ? "process" : "thread", e.tid,
                       e.parent_tid);
    case EventKind::kExit:
      if (WIFSIGNALED(e.wait_status)) {
        return "killed by " + signal_name(WTERMSIG(e.wait_status));
      }
      return strprintf("exited with code %d", WEXITSTATUS(e.wait_status));
  }
  return "?";
}

}  // namespace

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
    std::sort(rows.begin(), rows.end(), [](auto& a, auto& b) {
      return a.second != b.second ? a.second > b.second : a.first < b.first;
    });
    printf("  %8s  %s\n", "count", "event");
    for (auto& [name, n] : rows) printf("  %8llu  %s\n", static_cast<unsigned long long>(n), name.c_str());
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
