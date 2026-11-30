#include "engine.hpp"

#include <sys/syscall.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <sstream>

#include "disasm.hpp"
#include "format.hpp"
#include "util.hpp"

namespace studio {
namespace {

struct SessionReader : MemoryReader {
  td::ReplaySession& s;
  explicit SessionReader(td::ReplaySession& session) : s(session) {}
  bool read(uint64_t addr, void* buf, size_t len) override { return s.read_memory(addr, buf, len); }
};

std::string format_value(const VarInfo& v, const uint8_t* b, size_t n) {
  auto u = [&]() {
    uint64_t x = 0;
    memcpy(&x, b, std::min<size_t>(n, 8));
    return x;
  };
  switch (v.kind) {
    case VarInfo::kSigned: {
      uint64_t x = u();
      int64_t s = 0;
      if (n == 1) s = static_cast<int8_t>(x);
      else if (n == 2) s = static_cast<int16_t>(x);
      else if (n == 4) s = static_cast<int32_t>(x);
      else s = static_cast<int64_t>(x);
      return std::to_string(s);
    }
    case VarInfo::kUnsigned: return std::to_string(u());
    case VarInfo::kBool: return u() ? "true" : "false";
    case VarInfo::kChar: {
      int c = static_cast<int>(b[0]);
      if (c >= 32 && c < 127) return td::strprintf("%d '%c'", c, c);
      return std::to_string(c);
    }
    case VarInfo::kFloat:
      if (n == 4) {
        float f;
        memcpy(&f, b, 4);
        return td::strprintf("%.7g", f);
      }
      if (n == 8) {
        double d;
        memcpy(&d, b, 8);
        return td::strprintf("%.15g", d);
      }
      break;
    case VarInfo::kPointer:
      return td::strprintf("0x%llx", static_cast<unsigned long long>(u()));
    default:
      break;
  }
  std::string s = "{";
  for (size_t i = 0; i < n && i < 16; ++i) s += td::strprintf(" %02x", b[i]);
  if (n > 16) s += " ...";
  return s + " }";
}

}  // namespace

Engine::~Engine() {
  post({Cmd::kQuit, 0, 0, ""});
  if (thread_.joinable()) thread_.join();
}

void Engine::start(const std::string& trace_dir) {
  trace_dir_ = trace_dir;
  thread_ = std::thread([this] { run(); });
}

void Engine::post(Command c) {
  {
    std::lock_guard<std::mutex> lock(mu_);
    // Navigation commands replace queued navigation: the newest click wins.
    queue_.push_back(std::move(c));
  }
  cv_.notify_one();
}

uint64_t Engine::serial() const {
  std::lock_guard<std::mutex> lock(mu_);
  return snap_.serial;
}

Snapshot Engine::snapshot() const {
  std::lock_guard<std::mutex> lock(mu_);
  return snap_;
}

void Engine::publish(bool busy, const std::string& what) {
  if (busy) {
    std::lock_guard<std::mutex> lock(mu_);
    snap_.busy = true;
    snap_.busy_what = what;
    snap_.serial++;
    return;
  }
  Snapshot s;
  {
    std::lock_guard<std::mutex> lock(mu_);
    s = snap_;
  }
  fill(s);
  s.busy = false;
  s.busy_what.clear();
  std::lock_guard<std::mutex> lock(mu_);
  s.serial = snap_.serial + 1;
  snap_ = std::move(s);
}

void Engine::run() {
  publish(true, "Opening the recording");
  session_ = std::make_unique<td::ReplaySession>();
  td::SessionOptions o;
  o.trace_dir = trace_dir_;
  o.checkpoint_every = 8;
  o.on_output = [this](size_t ev, int, const char* d, size_t n) {
    if (ev != out_event_) {
      outputs_[ev].clear();
      out_event_ = ev;
    }
    outputs_[ev].append(d, n);
  };
  std::string err;
  if (!session_->open(o, &err)) {
    std::lock_guard<std::mutex> lock(mu_);
    snap_.error = err;
    snap_.busy = false;
    snap_.serial++;
    return;
  }
  events_ = session_->events();
  meta_ = session_->meta();
  load_debug_info();
  status_ = "Start of the recording. Press F5 to run, Shift+F5 to run backwards.";
  {
    std::lock_guard<std::mutex> lock(mu_);
    snap_.ready = true;
  }
  publish(false, "");

  for (;;) {
    Command c;
    {
      std::unique_lock<std::mutex> lock(mu_);
      cv_.wait(lock, [this] { return !queue_.empty(); });
      c = queue_.front();
      queue_.pop_front();
    }
    if (c.cmd == Cmd::kQuit) break;
    static const char* labels[] = {"Running",          "Running backwards", "Stepping",     "Stepping back",
                                   "Next line",        "Previous line",     "Jumping",      "Restarting",
                                   "Running to the end", "",                "",             "Searching backwards for the write",
                                   "",                 "",                  ""};
    publish(true, labels[static_cast<int>(c.cmd)]);
    auto t0 = std::chrono::steady_clock::now();
    execute(c);
    double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    {
      std::lock_guard<std::mutex> lock(mu_);
      snap_.op_ms = ms;
    }
    publish(false, "");
  }
  session_.reset();
}

void Engine::load_debug_info() {
  std::string exe = meta_.count("exe") ? meta_.at("exe") : "";
  pid_t pid = session_->pid();
  uint64_t start = 0;
  std::istringstream maps(td::read_text_file(td::strprintf("/proc/%d/maps", pid)));
  std::string line;
  while (std::getline(maps, line)) {
    unsigned long long lo = 0, hi = 0, off = 0;
    char path[4096] = {};
    if (sscanf(line.c_str(), "%llx-%llx %*s %llx %*s %*s %4095[^\n]", &lo, &hi, &off, path) >= 3 &&
        exe == path && start == 0) {
      start = lo - off;
    }
  }
  std::string err;
  if (!exe.empty() && start) debug_.load_program(exe, start, &err);

  // Shared libraries: replay maps them from copies saved in the trace.
  std::set<std::string> seen;
  for (size_t i = 0; i < events_.size(); ++i) {
    const td::Event& e = events_[i];
    if (e.kind != td::EventKind::kSyscall || e.nr != SYS_mmap || e.ret < 0) continue;
    const td::Blob* b = e.find_blob(td::BlobTag::kMappedFile);
    if (!b || b->key != 0 || seen.count(b->data)) continue;
    seen.insert(b->data);
    std::string name = b->data;
    for (size_t j = i; j-- > 0;) {  // the openat that produced this fd
      const td::Event& o = events_[j];
      if (o.kind == td::EventKind::kSyscall && (o.nr == SYS_openat || o.nr == SYS_open) &&
          o.ret == static_cast<int64_t>(e.args[4])) {
        if (const td::Blob* p = o.find_blob(td::BlobTag::kStringArg)) name = p->data.substr(p->data.find_last_of('/') + 1);
        break;
      }
    }
    debug_.add_library(trace_dir_ + "/files/" + b->data, name, static_cast<uint64_t>(e.ret));
  }
}

uint64_t Engine::frame_cfa(const user_regs_struct& r) {
  SessionReader reader(*session_);
  std::vector<Frame> f = debug_.unwind(r, reader, 1);
  return f.empty() ? 0 : f[0].cfa;
}

std::string Engine::describe(const td::Stop& s) {
  auto where = [&](uint64_t addr) {
    std::string w = debug_.symbolize(addr);
    SourceLoc loc;
    if (debug_.lookup(addr, &loc)) {
      w += td::strprintf("  (%s:%d)", loc.file.substr(loc.file.find_last_of('/') + 1).c_str(), loc.line);
    }
    return w.empty() ? td::strprintf("0x%llx", static_cast<unsigned long long>(addr)) : w;
  };
  user_regs_struct r{};
  bool have = session_->regs(&r);
  status_error_ = false;
  switch (s.kind) {
    case td::Stop::kStep:
      return have ? "Stopped at " + where(r.rip) : "Stopped";
    case td::Stop::kBreakpoint:
      return "Breakpoint at " + where(s.addr);
    case td::Stop::kWatchpoint:
      return td::strprintf("Watched memory at 0x%llx was written, just before ", static_cast<unsigned long long>(s.addr)) +
             (have ? where(r.rip) : std::string("here"));
    case td::Stop::kEvent: {
      size_t i = session_->next_event();
      if (i < events_.size()) return td::strprintf("At event %zu: ", i) + td::format_event(events_[i]);
      return "At an event";
    }
    case td::Stop::kSignal:
      return "About to deliver " + td::signal_name(s.signo) + (have ? " at " + where(r.rip) : "");
    case td::Stop::kStart:
      return "Start of the recording";
    case td::Stop::kEnd:
      return td::strprintf("End of the recording: the program exited with code %d", session_->exit_code());
    case td::Stop::kDiverged:
      status_error_ = true;
      return "Replay diverged " + s.message;
  }
  return "";
}

td::Stop Engine::next_line() {
  td::ReplaySession& s = *session_;
  user_regs_struct r{};
  SourceLoc start;
  if (!s.regs(&r) || !debug_.lookup(r.rip, &start)) return s.step();
  uint64_t start_cfa = frame_cfa(r);
  td::Stop st;
  for (int i = 0; i < 1000000; ++i) {
    uint8_t buf[16] = {};
    Insn insn;
    if (s.read_memory(r.rip, buf, sizeof buf) && decode_one(buf, sizeof buf, r.rip, &insn) && insn.is_call) {
      // Step over the call: run to the instruction after it, in this frame.
      uint64_t ret = r.rip + insn.len;
      bool had = s.breakpoints().count(ret) != 0;
      s.set_breakpoint(ret, true);
      for (;;) {
        st = s.cont();
        if (st.kind != td::Stop::kBreakpoint || st.addr != ret) break;
        user_regs_struct now{};
        s.regs(&now);
        if (now.rsp >= r.rsp) break;  // back in our frame, not a deeper recursion
      }
      if (!had) s.set_breakpoint(ret, false);
      if (st.kind != td::Stop::kBreakpoint || st.addr != ret) return st;
    } else {
      st = s.step();
      if (st.kind != td::Stop::kStep && st.kind != td::Stop::kEvent) return st;
    }
    if (!s.regs(&r)) return st;
    SourceLoc now;
    if (!debug_.lookup(r.rip, &now)) {
      if (start_cfa && r.rsp >= start_cfa) return st;  // returned into code without line info
      continue;
    }
    if (now.line != start.line || now.file != start.file) return st;
  }
  return st;
}

td::Stop Engine::prev_line() {
  td::ReplaySession& s = *session_;
  user_regs_struct r{};
  SourceLoc start;
  uint64_t lo = 0, hi = 0;
  std::string fname;
  if (!s.regs(&r) || !debug_.lookup(r.rip, &start) || !debug_.function_range(r.rip, &lo, &hi, &fname)) {
    return s.reverse_step();
  }
  uint64_t my_cfa = frame_cfa(r);
  // Temporary breakpoints on every statement of this function not on the
  // current line, plus the entry as a fence for this invocation.
  std::vector<uint64_t> temps;
  for (uint64_t a : debug_.function_statements(r.rip)) {
    SourceLoc l;
    bool same_line = debug_.lookup(a, &l) && l.line == start.line && l.file == start.file;
    if (same_line && a != lo) continue;
    if (!s.breakpoints().count(a)) {
      s.set_breakpoint(a, true);
      temps.push_back(a);
    }
  }
  auto is_temp = [&](uint64_t a) { return std::find(temps.begin(), temps.end(), a) != temps.end(); };
  td::Stop st;
  bool to_caller = false;
  for (int i = 0; i < 100000; ++i) {
    st = s.reverse_cont();
    if (st.kind != td::Stop::kBreakpoint || !is_temp(st.addr)) break;
    user_regs_struct now{};
    s.regs(&now);
    if (frame_cfa(now) != my_cfa) continue;  // another invocation
    if (st.addr == lo && !(start.line == 0)) {
      SourceLoc entry;
      debug_.lookup(lo, &entry);
      if (entry.line != start.line) break;  // the entry line is the previous line
      to_caller = true;                     // already on the first line: back into the caller
    }
    break;
  }
  for (uint64_t a : temps) s.set_breakpoint(a, false);
  if (to_caller) return s.reverse_step();
  return st;
}

void Engine::execute(const Command& c) {
  td::ReplaySession& s = *session_;
  out_event_ = SIZE_MAX;
  td::Stop st;
  bool moved = true;
  if (c.cmd != Cmd::kToggleBreakpoint && c.cmd != Cmd::kToggleWatch && c.cmd != Cmd::kMemoryView &&
      c.cmd != Cmd::kSelectFrame) {
    wrote_at_ = 0;
  }
  switch (c.cmd) {
    case Cmd::kCont: st = s.cont(); break;
    case Cmd::kReverseCont: st = s.reverse_cont(); break;
    case Cmd::kStep: st = s.step(); break;
    case Cmd::kReverseStep: st = s.reverse_step(); break;
    case Cmd::kNextLine: st = next_line(); break;
    case Cmd::kPrevLine: st = prev_line(); break;
    case Cmd::kRunToEvent: st = s.run_to_event(static_cast<size_t>(c.a)); break;
    case Cmd::kRestart: st = s.restart(); break;
    case Cmd::kToEnd: st = s.run_to_event(events_.empty() ? 0 : events_.size() - 1); break;
    case Cmd::kToggleBreakpoint: {
      bool on = !s.breakpoints().count(c.a);
      s.set_breakpoint(c.a, on);
      status_ = td::strprintf("Breakpoint %s at %s", on ? "set" : "removed", debug_.symbolize(c.a).c_str());
      status_error_ = false;
      moved = false;
      break;
    }
    case Cmd::kToggleWatch: {
      bool on = true;
      for (const auto& w : s.watchpoints()) {
        if (w.first == c.a) on = false;
      }
      if (!s.set_watchpoint(c.a, static_cast<int>(c.b), on)) {
        status_ = "Cannot watch that: up to 4 watchpoints, each 1, 2, 4 or 8 bytes and aligned";
        status_error_ = true;
      } else {
        status_ = (on ? "Watching " : "Stopped watching ") + c.label;
        status_error_ = false;
      }
      moved = false;
      break;
    }
    case Cmd::kWhoWrote: {
      bool had = false;
      for (const auto& w : s.watchpoints()) {
        if (w.first == c.a) had = true;
      }
      if (!had && !s.set_watchpoint(c.a, static_cast<int>(c.b), true)) {
        status_ = "Cannot watch that: up to 4 watchpoints, each 1, 2, 4 or 8 bytes and aligned";
        status_error_ = true;
        moved = false;
        break;
      }
      st = s.reverse_cont();
      if (!had) s.set_watchpoint(c.a, static_cast<int>(c.b), false);
      if (st.kind == td::Stop::kWatchpoint) {
        user_regs_struct r{};
        s.regs(&r);
        std::string where = debug_.symbolize(r.rip);
        SourceLoc loc;
        if (debug_.lookup(r.rip, &loc)) {
          where += td::strprintf(" (%s:%d)", loc.file.substr(loc.file.find_last_of('/') + 1).c_str(), loc.line);
        }
        // We stop on the writing instruction: memory still holds the old value.
        uint8_t before[8] = {}, after[8] = {};
        size_t n = static_cast<size_t>(std::clamp<int64_t>(c.b, 1, 8));
        s.read_memory(c.a, before, n);
        memcpy(after, &st.new_value, n);
        VarInfo vi;
        vi.kind = c.var_kind >= 0 ? static_cast<VarInfo::Kind>(c.var_kind) : VarInfo::kSigned;
        vi.size = static_cast<int>(n);
        status_ = c.label + " is last written here: this instruction changes it from " + format_value(vi, before, n) +
                  " to " + format_value(vi, after, n) + ", in " + where;
        status_error_ = false;
        selected_frame_ = 0;
        moved = false;  // keep the message
        wrote_at_ = r.rip;
        break;
      }
      status_ = st.kind == td::Stop::kStart ? "Nothing wrote " + c.label + " between the start and here"
                                            : describe(st);
      break;
    }
    case Cmd::kMemoryView:
      mem_addr_ = c.a;
      moved = false;
      break;
    case Cmd::kSelectFrame:
      selected_frame_ = static_cast<int>(c.a);
      moved = false;
      break;
    case Cmd::kQuit:
      moved = false;
      break;
  }
  if (moved) {
    selected_frame_ = 0;
    status_ = describe(st);
  }
}

void Engine::fill(Snapshot& s) {
  td::ReplaySession& ses = *session_;
  SessionReader reader(ses);
  s.ready = true;
  s.status = status_;
  s.status_is_error = status_error_;
  s.wrote_at = wrote_at_;
  s.moment = ses.moment();
  s.at_end = ses.at_end();
  s.diverged = ses.diverged();
  s.divergence = ses.divergence();
  s.checkpoints = ses.checkpoint_count();
  s.can_reverse = ses.can_reverse();
  s.breakpoints = ses.breakpoints();
  s.watches = ses.watchpoints();
  s.selected_frame = selected_frame_;

  user_regs_struct regs{};
  s.have_regs = ses.regs(&regs);
  if (s.have_regs) {
    bool changed_place = !have_last_ || memcmp(&regs, &last_regs_, sizeof regs) != 0;
    if (changed_place) {
      s.prev_regs = last_regs_;
      s.have_prev = have_last_;
      last_regs_ = regs;
      have_last_ = true;
    }
    s.regs = regs;

    // Code: the whole function if we know it, else a window from pc.
    uint64_t lo = 0, hi = 0;
    std::string name;
    uint64_t pc = regs.rip;
    uint64_t start = pc, end = pc + 512;
    if (debug_.function_range(pc, &lo, &hi, &name) && hi > lo && hi - lo <= 32768) {
      start = lo;
      end = hi;
    }
    s.code.assign(static_cast<size_t>(end - start), 0);
    if (!ses.read_memory(start, s.code.data(), s.code.size())) {
      start = pc;
      s.code.assign(256, 0);
      if (!ses.read_memory(start, s.code.data(), s.code.size())) s.code.clear();
    }
    s.code_addr = start;

    s.frames = debug_.unwind(regs, reader);
    if (s.selected_frame >= static_cast<int>(s.frames.size())) s.selected_frame = 0;

    // Variables of the selected frame.
    s.locals.clear();
    if (!s.frames.empty()) {
      const Frame& f = s.frames[static_cast<size_t>(s.selected_frame)];
      uint64_t at = s.selected_frame == 0 ? f.pc : f.pc - 1;
      uint64_t base = 0;
      bool have_base = debug_.frame_base(at, regs, f.cfa, &base);
      for (const VarInfo& v : debug_.variables_at(at)) {
        VarValue vv;
        vv.info = v;
        if (v.where == VarInfo::kFrame && have_base) vv.addr = base + static_cast<uint64_t>(v.frame_offset);
        if (v.where == VarInfo::kGlobal) vv.addr = v.addr;
        size_t n = static_cast<size_t>(std::max(v.size, 1));
        std::vector<uint8_t> b(std::min<size_t>(n, 64));
        if (vv.addr && ses.read_memory(vv.addr, b.data(), b.size())) {
          vv.readable = true;
          vv.value = format_value(v, b.data(), n);
        } else {
          vv.value = vv.addr ? "<unreadable>" : "<optimised out>";
        }
        s.locals.push_back(vv);
      }
    }
    s.globals.clear();
    for (const VarInfo& v : debug_.globals()) {
      VarValue vv;
      vv.info = v;
      vv.addr = v.addr;
      size_t n = static_cast<size_t>(std::max(v.size, 1));
      std::vector<uint8_t> b(std::min<size_t>(n, 64));
      if (ses.read_memory(vv.addr, b.data(), b.size())) {
        vv.readable = true;
        vv.value = format_value(v, b.data(), n);
      } else {
        vv.value = "<unreadable>";
      }
      s.globals.push_back(vv);
    }

    s.mem_addr = mem_addr_ ? mem_addr_ : (regs.rsp & ~0xfull);
    s.mem.assign(256, 0);
    if (!ses.read_memory(s.mem_addr, s.mem.data(), s.mem.size())) s.mem.clear();
  } else {
    s.code.clear();
    s.frames.clear();
    s.locals.clear();
  }

  s.output.clear();
  for (const auto& [ev, text] : outputs_) {
    if (ev < s.moment.event || s.at_end) s.output += text;
  }
}

}  // namespace studio
