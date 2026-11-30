// Time-travel tests for ReplaySession, on a recording of tests/programs/watch.
// Usage: td_session_test TRACE_DIR BALANCE_ADDR APPLY_ADDR   (addresses in hex)
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "session.hpp"

using td::Moment;
using td::ReplaySession;
using td::Stop;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
  printf("%s  %s\n", ok ? "PASS" : "FAIL", what.c_str());
  if (!ok) ++failures;
}

bool same(const Moment& a, const Moment& b) {
  if (a.at_end || b.at_end) return a.at_end == b.at_end;
  return a.event == b.event && a.ticks == b.ticks && a.at_event == b.at_event &&
         a.regs.rip == b.regs.rip && a.regs.rsp == b.regs.rsp && a.regs.rax == b.regs.rax &&
         a.regs.rbx == b.regs.rbx && a.regs.rcx == b.regs.rcx && a.regs.rdx == b.regs.rdx;
}

const char* kind_name(Stop::Kind k) {
  switch (k) {
    case Stop::kStep: return "step";
    case Stop::kBreakpoint: return "breakpoint";
    case Stop::kWatchpoint: return "watchpoint";
    case Stop::kEvent: return "event";
    case Stop::kSignal: return "signal";
    case Stop::kStart: return "start";
    case Stop::kEnd: return "end";
    case Stop::kDiverged: return "diverged";
  }
  return "?";
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: td_session_test TRACE_DIR BALANCE_ADDR APPLY_ADDR\n");
    return 2;
  }
  uint64_t balance = strtoull(argv[2], nullptr, 16);
  uint64_t apply = strtoull(argv[3], nullptr, 16);

  ReplaySession s;
  td::SessionOptions opt;
  opt.trace_dir = argv[1];
  opt.checkpoint_every = 3;
  std::string error;
  if (!s.open(opt, &error)) {
    printf("FAIL  open: %s\n", error.c_str());
    return 1;
  }
  check(s.can_reverse(), "checkpoints are working");
  Moment start = s.moment();

  // 1. Forwards with a watchpoint: every write to balance.
  check(s.set_watchpoint(balance, 8, true), "watchpoint set on balance");
  std::vector<long> forward;
  std::vector<Moment> forward_moments;
  for (int i = 0; i < 100; ++i) {
    Stop st = s.cont();
    if (st.kind == Stop::kEnd) break;
    if (st.kind != Stop::kWatchpoint) {
      printf("      unexpected stop: %s %s\n", kind_name(st.kind), st.message.c_str());
      break;
    }
    long v = 0;
    s.read_memory(balance, &v, sizeof v);
    forward.push_back(v);
    forward_moments.push_back(s.moment());
  }
  check(forward.size() == 20, "forwards: 20 writes to balance (got " + std::to_string(forward.size()) + ")");
  check(s.at_end(), "forwards: reached the end");

  // 2. Backwards from the end: the same writes, newest first.
  std::vector<long> backward;
  std::vector<Moment> backward_moments;
  for (int i = 0; i < 25; ++i) {
    Stop st = s.reverse_cont();
    if (st.kind == Stop::kStart) break;
    if (st.kind != Stop::kWatchpoint) {
      printf("      unexpected stop: %s %s\n", kind_name(st.kind), st.message.c_str());
      break;
    }
    long v = 0;
    s.read_memory(balance, &v, sizeof v);
    backward.push_back(v);
    backward_moments.push_back(s.moment());
  }
  // Going backwards stops just before each write (gdb's convention), so the
  // value there is the one before it: 1000, then each forward value in turn.
  size_t nw = forward.size();
  bool values_ok = backward.size() == nw;
  for (size_t i = 0; values_ok && i < nw; ++i) {
    long before_write = (i + 1 < nw) ? forward[nw - 2 - i] : 1000;
    values_ok = backward[i] == before_write;
  }
  check(values_ok, "backwards: 20 stops, each just before a write, holding the value before it");
  check(same(s.moment(), start), "backwards: ends at the start of the recording");
  bool moments_ok = backward_moments.size() == nw;
  for (size_t i = 0; moments_ok && i < nw; ++i) {
    s.seek(backward_moments[i]);
    s.step();  // execute the write
    moments_ok = same(s.moment(), forward_moments[nw - 1 - i]);
  }
  check(moments_ok, "backwards: one step from each stop is the exact forward moment (branch count and registers)");
  s.restart();
  s.set_watchpoint(balance, 8, false);

  // 3. Breakpoints both ways.
  s.set_breakpoint(apply, true);
  int fwd_hits = 0;
  for (int i = 0; i < 100; ++i) {
    Stop st = s.cont();
    if (st.kind == Stop::kBreakpoint && st.addr == apply) {
      ++fwd_hits;
      continue;
    }
    break;
  }
  check(fwd_hits == 20, "breakpoint on apply(): 20 hits forwards (got " + std::to_string(fwd_hits) + ")");
  int back_hits = 0;
  for (int i = 0; i < 100; ++i) {
    Stop st = s.reverse_cont();
    if (st.kind == Stop::kBreakpoint && st.addr == apply) {
      ++back_hits;
      continue;
    }
    break;
  }
  check(back_hits == 20, "breakpoint on apply(): 20 hits backwards (got " + std::to_string(back_hits) + ")");

  // 4. reverse-step undoes step, exactly, across system calls.
  for (int i = 0; i < 7; ++i) s.cont();  // 7th call of apply()
  s.set_breakpoint(apply, false);
  std::vector<Moment> trail{s.moment()};
  for (int i = 0; i < 300; ++i) {
    Stop st = s.step();
    if (st.kind == Stop::kDiverged || st.kind == Stop::kEnd) break;
    trail.push_back(s.moment());
  }
  bool undone = trail.size() == 301;
  for (size_t i = trail.size() - 1; undone && i-- > 0;) {
    Stop st = s.reverse_step();
    if (st.kind == Stop::kDiverged || !same(s.moment(), trail[i])) {
      printf("      reverse-step %zu did not return to the recorded moment (%s %s)\n", trail.size() - 1 - i,
             kind_name(st.kind), st.message.c_str());
      undone = false;
    }
  }
  check(undone, "300 steps forward, then 300 reverse-steps visit the same moments");

  // 5. Jumping to events, both directions, lands on the same moment every time.
  size_t n = s.events().size();
  size_t a = n / 3, b = (2 * n) / 3;
  s.run_to_event(b);
  Moment mb = s.moment();
  s.run_to_event(a);
  Moment ma = s.moment();
  s.run_to_event(b);
  bool jump_b = same(s.moment(), mb);
  s.run_to_event(a);
  bool jump_a = same(s.moment(), ma);
  check(jump_a && jump_b && ma.event == a && mb.event == b, "jumping between two events lands on identical moments");

  printf("\n%d failures\n", failures);
  return failures == 0 ? 0 : 1;
}
