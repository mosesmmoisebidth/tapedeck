// tapedeck script: drive the replay engine from the command line, without a
// UI, and print where each command stops. Used for tests and for debugging
// the engine itself.
//
//   tapedeck script TRACE_DIR CMD [CMD...]
//   commands: cont rcont step rstep restart event=N bp=HEXADDR unbp=HEXADDR
//             watch=HEXADDR:LEN unwatch=HEXADDR read=HEXADDR:LEN
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "commands.hpp"
#include "format.hpp"
#include "session.hpp"
#include "util.hpp"

namespace td {
namespace {

const char* kind_name(Stop::Kind k) {
  switch (k) {
    case Stop::kStep: return "step";
    case Stop::kBreakpoint: return "breakpoint";
    case Stop::kWatchpoint: return "watchpoint";
    case Stop::kEvent: return "event";
    case Stop::kSignal: return "signal";
    case Stop::kStart: return "start";
    case Stop::kEnd: return "end";
    case Stop::kDiverged: return "DIVERGED";
  }
  return "?";
}

}  // namespace

int cmd_script(int argc, char** argv) {
  if (argc < 1) {
    fprintf(stderr, "usage: tapedeck script TRACE_DIR CMD [CMD...]\n");
    return 2;
  }
  ReplaySession s;
  SessionOptions so;
  so.trace_dir = argv[0];
  std::string error;
  if (!s.open(so, &error)) {
    fprintf(stderr, "tapedeck script: %s\n", error.c_str());
    return 2;
  }
  int bad = 0;
  for (int i = 1; i < argc; ++i) {
    std::string c = argv[i], arg;
    size_t eq = c.find('=');
    if (eq != std::string::npos) {
      arg = c.substr(eq + 1);
      c = c.substr(0, eq);
    }
    unsigned long long addr = strtoull(arg.c_str(), nullptr, 16);
    int len = 8;
    if (size_t colon = arg.find(':'); colon != std::string::npos) len = atoi(arg.c_str() + colon + 1);
    Stop st;
    bool moved = true;
    double t0 = now_seconds();
    if (c == "cont") st = s.cont();
    else if (c == "rcont") st = s.reverse_cont();
    else if (c == "step") st = s.step();
    else if (c == "rstep") st = s.reverse_step();
    else if (c == "restart") st = s.restart();
    else if (c == "event") st = s.run_to_event(strtoull(arg.c_str(), nullptr, 10));
    else {
      moved = false;
      if (c == "bp") s.set_breakpoint(addr, true);
      else if (c == "unbp") s.set_breakpoint(addr, false);
      else if (c == "watch") printf("watch %s\n", s.set_watchpoint(addr, len, true) ? "set" : "REFUSED");
      else if (c == "unwatch") s.set_watchpoint(addr, len, false);
      else if (c == "read") {
        unsigned long long v = 0;
        bool ok = s.read_memory(addr, &v, static_cast<size_t>(std::min(len, 8)));
        printf("  [0x%llx] = %s0x%llx (%lld)\n", addr, ok ? "" : "unreadable ", v, static_cast<long long>(v));
      } else {
        fprintf(stderr, "unknown command %s\n", c.c_str());
        return 2;
      }
    }
    if (!moved) continue;
    double ms = (now_seconds() - t0) * 1000;
    Moment m = s.moment();
    printf("%-10s -> %-10s event %zu  ticks %llu  rip 0x%llx%s%s  (%.1f ms)\n", argv[i], kind_name(st.kind), m.event,
           static_cast<unsigned long long>(m.ticks), static_cast<unsigned long long>(m.regs.rip),
           m.at_event ? "  (at event)" : "", m.at_end ? "  (end)" : "", ms);
    if (st.kind == Stop::kDiverged) {
      printf("  %s\n", st.message.c_str());
      ++bad;
    }
  }
  return bad ? 1 : 0;
}

}  // namespace td
