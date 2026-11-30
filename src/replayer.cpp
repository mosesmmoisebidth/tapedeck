// tapedeck replay: run a recording once, start to end, through the replay
// engine (see session.cpp), and report whether it matched.
#include "replayer.hpp"

#include <unistd.h>

#include "session.hpp"
#include "util.hpp"

namespace td {

ReplayResult replay(const ReplayOptions& opt) {
  ReplayResult res;
  SessionOptions so;
  so.trace_dir = opt.trace_dir;
  so.checkpoint_every = 0;  // straight through: no going back, no checkpoints
  if (opt.echo_output) {
    so.on_output = [](size_t, int fd, const char* data, size_t len) {
      if (::write(fd, data, len) < 0) return;
    };
  }
  double t0 = now_seconds();
  ReplaySession s;
  if (!s.open(so, &res.error)) {
    if (s.diverged()) {  // the program started differently than recorded
      res.divergence = s.divergence();
      res.error.clear();
      res.total_events = s.events().size();
      res.matched = s.next_event();
    }
    return res;
  }
  res.total_events = s.events().size();
  res.ticks_checked = s.ticks_checked();
  Stop stop = s.cont();
  res.seconds = now_seconds() - t0;
  res.matched = s.next_event();
  res.exit_code = s.exit_code();
  res.emulated = s.stats().emulated;
  res.executed = s.stats().executed;
  res.clock_reads = s.stats().clock_reads;
  res.signals = s.stats().signals;
  if (stop.kind == Stop::kEnd && !s.diverged() && res.matched == res.total_events) {
    res.ok = true;
  } else if (s.diverged()) {
    res.divergence = s.divergence();
  } else {
    res.divergence = strprintf("the replay ended with %zu recorded events left", res.total_events - res.matched);
  }
  return res;
}

}  // namespace td
