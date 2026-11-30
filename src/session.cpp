// tapedeck: the replay engine.
//
// Replay itself (see also docs/PLAN.md):
//   - At each system call entry, the call must be the next recorded event:
//     same number, same arguments, same instruction pointer and the same
//     number of retired conditional branches. Anything else is a divergence.
//   - Most calls are emulated: the kernel skips them (orig_rax = -1) and at
//     the exit stop we write back the recorded result and memory.
//   - Calls that shape the process (mmap, brk, mprotect, signal state) are
//     really performed; file mappings are refilled from the trace.
//   - Every rdtsc faults and gets the recorded value.
//   - Signals the program causes itself happen again on their own; all other
//     signals are delivered by us at exactly the recorded moment.
//
// Time travel on top:
//   - Checkpoints: every few events, the program is made to fork (we point it
//     at a `syscall` instruction in our vDSO stub with rax = SYS_fork). The
//     child stays stopped as a frozen copy of that moment.
//   - Going to an earlier moment: fork a fresh copy of the nearest checkpoint
//     before it and run forward to the exact moment (branch count + registers).
//   - reverse-continue: from a checkpoint, run forward to "now" collecting
//     breakpoint and watchpoint hits; the last one is where we stop.
#include "session.hpp"

#include <elf.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <map>
#include <set>

#include "format.hpp"
#include "launch.hpp"
#include "perf_ticks.hpp"
#include "ptrace_abi.hpp"
#include "syscall_model.hpp"
#include "syscalls.hpp"
#include "tracee.hpp"
#include "util.hpp"

namespace td {
namespace {

constexpr size_t kNoEvent = SIZE_MAX;
// How far before a target the counter interrupt is set. The interrupt lands
// a little late ("skid": a steady +20 branches on an i7-1165G7 under WSL2);
// the rest of the way uses a breakpoint or single steps, so a smaller margin
// is faster. TAPEDECK_SKID_MARGIN overrides it for machines that skid more.
uint64_t skid_margin() {
  static const uint64_t m = [] {
    const char* e = getenv("TAPEDECK_SKID_MARGIN");
    long v = e ? atol(e) : 0;
    return v > 0 ? static_cast<uint64_t>(v) : 100ull;
  }();
  return m;
}
#define kSkidMargin skid_margin()
constexpr size_t kMaxCheckpoints = 128;

enum class StopKind { kNone, kSyscallEntry, kSyscallExit, kSignal, kEvent };
enum class BpMode { kIgnore, kCollect, kStop };

struct ReplayState {
  size_t pos = 0;  // next event to replay
  size_t pending = kNoEvent;  // syscall event waiting for its exit stop
  ReplayMode pending_mode = ReplayMode::kEmulate;
  bool pending_emulated = false;
  int inject_pending = 0;  // signal queued at a syscall exit, arriving at the next stop
  bool launched = false;
};

struct Hit {
  Moment moment;
  Stop::Kind kind;
  uint64_t addr;
};

bool regs_match(const user_regs_struct& a, const user_regs_struct& b) {
  constexpr unsigned long long kFlagsMask = ~0x10100ull;  // ignore TF and RF
  return a.rip == b.rip && a.rsp == b.rsp && a.rbp == b.rbp && a.rax == b.rax && a.rbx == b.rbx &&
         a.rcx == b.rcx && a.rdx == b.rdx && a.rsi == b.rsi && a.rdi == b.rdi && a.r8 == b.r8 &&
         a.r9 == b.r9 && a.r10 == b.r10 && a.r11 == b.r11 && a.r12 == b.r12 && a.r13 == b.r13 &&
         a.r14 == b.r14 && a.r15 == b.r15 && (a.eflags & kFlagsMask) == (b.eflags & kFlagsMask);
}

bool is_self_signal_call(const Event& e, uint32_t pid, int signo) {
  if (e.kind != EventKind::kSyscall) return false;
  auto lo = [](uint64_t v) { return static_cast<uint32_t>(v); };
  if (e.nr == SYS_tgkill) return lo(e.args[0]) == pid && static_cast<int>(e.args[2]) == signo;
  if (e.nr == SYS_kill || e.nr == SYS_tkill) return lo(e.args[0]) == pid && static_cast<int>(e.args[1]) == signo;
  return false;
}

// Per-thread kernel state a checkpoint must recreate for a thread that fork
// does not copy: where the kernel writes 0 and wakes waiters when the thread
// ends (set_tid_address / CLONE_CHILD_CLEARTID; pthread_join waits on it), and
// its robust futex list.
struct ThreadKernelState {
  uint64_t clear_tid = 0;
  uint64_t robust_head = 0;
  uint64_t robust_len = 0;
};

bool same_moment(const Moment& a, const Moment& b) {
  if (a.at_end || b.at_end) return a.at_end == b.at_end;
  return a.event == b.event && a.tid == b.tid && a.ticks == b.ticks && a.at_event == b.at_event &&
         regs_match(a.regs, b.regs);
}

// True if `a` is certainly earlier than `b`. Within one stretch of code with
// the same branch count the order is unknown, except that the event ending
// the stretch comes last.
bool before(const Moment& a, const Moment& b) {
  if (a.at_end) return false;
  if (b.at_end) return true;
  if (a.event != b.event) return a.event < b.event;
  if (a.ticks != b.ticks) return a.ticks < b.ticks;
  return !a.at_event && b.at_event;
}

bool is_syscall_insn(const unsigned char* p) {
  return (p[0] == 0x0f && p[1] == 0x05) || (p[0] == 0xcd && p[1] == 0x80);
}

}  // namespace

struct ReplaySession::Impl {
  SessionOptions opt;
  std::vector<Event> ev;
  std::vector<bool> natural;  // signal events the replay causes by itself
  std::vector<uint64_t> flush_at;  // event -> preload buffer emptied there (0: none)

  // Feeding buffered calls (td_replay_stub in preload/gadget.S): their
  // recorded answers are written into the thread's buffer, and its untraced
  // `syscall` becomes a jump to the stub, so the program takes them with no
  // ptrace stop. Done only while the thread runs freely; at its next stop the
  // engine counts the answers taken and the `syscall` comes back.
  std::vector<uint64_t> feed_buf;   // buffered call -> its thread's buffer
  std::vector<uint64_t> feed_stub;  // buffered call -> its preload's td_replay_stub
  struct Feed {
    bool active = false;
    uint64_t buf = 0, insn = 0, stop = 0;
    size_t first = 0;                  // the event of the first answer
    std::map<uint64_t, size_t> index;  // answer record -> answers taken before it
  } feed;
  bool use_feed = !env_flag("TAPEDECK_NO_FEED");
  size_t feed_limit = kNoEvent;  // feed no answer for this event or later (a target)
  static constexpr uint64_t kFeedArea = 1u << 20;  // after the preload's records (TD_BUF_SIZE)
  static constexpr uint64_t kFeedSize = 1u << 20;
  std::map<std::string, std::string> meta;
  std::vector<std::string> env;
  uint32_t rec_pid = 0;
  uint64_t ticks_config = 0;
  bool ticks_checked = false;
  LaunchSpec spec;

  // The process at the current moment.
  pid_t pid = -1;
  TraceeMem mem;
  TicksCounter counter;
  uint64_t ticks_base = 0;
  ReplayState st;
  StopKind stop = StopKind::kNone;
  SyscallInfo info{};
  int stop_sig = 0;
  int stop_event = 0;
  bool handled = true;  // the current stop has been processed by the replay logic
  int deliver = 0;      // signal to deliver when resuming

  // Threads. The fields above always describe the current thread (the one
  // that runs next). The others wait here, each stopped where the recording
  // switched away from it; switch_to() swaps their state in and out.
  struct Parked {
    pid_t pid = -1;
    TicksCounter counter;
    uint64_t ticks_base = 0;
    StopKind stop = StopKind::kNone;
    SyscallInfo info{};
    int stop_sig = 0;
    int stop_event = 0;
    bool handled = true;
    int deliver = 0;
    size_t pending = kNoEvent;
    ReplayMode pending_mode = ReplayMode::kEmulate;
    bool pending_emulated = false;
    int inject_pending = 0;
    bool emu_entry = false;
    pid_t proc = -1;  // the process it belongs to (its first thread's id)
    ThreadKernelState ks;
  };
  std::map<uint32_t, Parked> parked;  // keyed by the recorded thread id
  pid_t cur_proc = -1;  // the process of the current thread
  pid_t mem_proc = -1;  // the process `mem` is open on
  ThreadKernelState cur_ks;           // the current thread's
  std::map<pid_t, uint64_t> proc_gadget;  // each process's `syscall` gadget (vDSO stub), if not `gadget`
  std::set<pid_t> vm_shared;          // child processes still sharing memory with their parent (vfork)

  uint64_t gadget_of(pid_t proc) const {
    auto it = proc_gadget.find(proc);
    return it == proc_gadget.end() ? gadget : it->second;
  }

  // One stop per emulated call (see resume_raw): the program runs under
  // PTRACE_SYSEMU, so the kernel stops at each call's entry and never makes
  // the call. We answer it right there; there is no exit stop. Calls that must
  // really happen are rewound and made again under PTRACE_SYSCALL.
  bool use_sysemu = !env_flag("TAPEDECK_NO_SYSEMU");
  bool emu_entry = false;        // the current stop is a PTRACE_SYSEMU entry: the call will not run
  bool last_resume_emu = false;  // the last resume asked for PTRACE_SYSEMU(_SINGLESTEP)
  uint32_t cur_tid = 0;               // recorded id of the current thread
  pid_t leader = -1;                  // the replayed process (its first thread)
  bool group_exiting = false;         // exit_group was called: every thread is about to end
  bool exited = false;
  bool diverged = false;
  std::string divergence;
  int exit_code = 0;
  uint64_t end_ticks = 0;
  uint64_t gadget = 0;  // a `syscall` instruction in the program (our vDSO stub)
  Stats stats;

  // A checkpoint is a frozen copy (made with fork) of each process of the
  // program. fork copies only the thread that calls it, so for every other
  // thread the checkpoint keeps what it takes to recreate it in a copy: its
  // registers (TLS base included), signal mask, kernel state and branch count.
  struct CpThread {
    uint32_t rec = 0;    // recorded thread id
    int proc = -1;       // index into Checkpoint::procs; -1: the current thread's process
    user_regs_struct regs{};  // where it resumes (a call it was about to make is made again)
    uint64_t sigmask = 0;
    ThreadKernelState ks;
    uint64_t ticks = 0;
    bool at_entry = false;  // it was parked at the entry of a call it had yet to make
    bool emu = false;       // ... a PTRACE_SYSEMU entry
  };
  struct CpProc {
    pid_t frozen = -1;   // the copy; its one thread is the carrier
    uint32_t carrier = 0;
    user_regs_struct carrier_regs{};
    uint64_t gadget = 0;
    bool leader = false;
  };
  struct Checkpoint {
    pid_t pid;  // the copy of the current thread's process
    ReplayState state;
    Moment moment;
    std::vector<CpProc> procs;      // the program's other processes
    std::vector<CpThread> threads;  // every thread but the current one
    bool cur_is_leader = true;
    uint64_t cur_gadget = 0;
    ThreadKernelState cur_ks;
  };
  std::vector<Checkpoint> checkpoints;
  size_t last_cp_event = 0;
  bool reverse_ok = false;
  bool cp_frozen = false;  // no new checkpoints while we re-run old ground

  struct Freeze {
    bool& flag;
    bool old;
    explicit Freeze(bool& f) : flag(f), old(f) { flag = true; }
    ~Freeze() { flag = old; }
  };

  std::set<uint64_t> bps;
  std::map<uint64_t, unsigned char> inserted;  // breakpoints in memory -> original byte
  std::vector<std::pair<uint64_t, int>> watches;

  ~Impl() { shutdown(); }

  // ------------------------------------------------------------------ basics

  const Event* peek() const { return st.pos < ev.size() ? &ev[st.pos] : nullptr; }

  uint64_t ticks() const {
    if (exited) return end_ticks;
    return ticks_base + (counter.valid() ? counter.read() : 0);
  }

  bool consumes_event() const {
    return stop == StopKind::kSyscallEntry || stop == StopKind::kEvent || stop == StopKind::kSignal;
  }

  // The current stop is the one of the next recorded event: a call's entry
  // for a call, a signal stop for a signal or clock read. (A thread can stop
  // for a signal the replay drops, such as the kernel's SIGCHLD, on its way to
  // a call's entry.)
  bool at_next_event_stop() const {
    if (handled || !consumes_event()) return false;
    const Event* e = peek();
    if (!e) return false;
    switch (e->kind) {
      case EventKind::kSyscall: return stop == StopKind::kSyscallEntry;
      case EventKind::kSignal:
      case EventKind::kRdtsc: return stop == StopKind::kSignal;
      case EventKind::kExec:
      case EventKind::kThreadStart: return stop == StopKind::kEvent;
      default: return true;
    }
  }

  void save_current(Parked& p) {
    p.pid = pid;
    p.counter = std::move(counter);
    p.ticks_base = ticks_base;
    p.stop = stop;
    p.info = info;
    p.stop_sig = stop_sig;
    p.stop_event = stop_event;
    p.handled = handled;
    p.deliver = deliver;
    p.pending = st.pending;
    p.pending_mode = st.pending_mode;
    p.pending_emulated = st.pending_emulated;
    p.inject_pending = st.inject_pending;
    p.emu_entry = emu_entry;
    p.proc = cur_proc;
    p.ks = cur_ks;
  }

  void load_current(Parked& p) {
    pid = p.pid;
    counter = std::move(p.counter);
    ticks_base = p.ticks_base;
    stop = p.stop;
    info = p.info;
    stop_sig = p.stop_sig;
    stop_event = p.stop_event;
    handled = p.handled;
    deliver = p.deliver;
    st.pending = p.pending;
    st.pending_mode = p.pending_mode;
    st.pending_emulated = p.pending_emulated;
    st.inject_pending = p.inject_pending;
    emu_entry = p.emu_entry;
    cur_proc = p.proc;
    cur_ks = p.ks;
    // Another process: its own memory.
    if (cur_proc != mem_proc && pid > 0) {
      if (mem.open(pid)) {
        mem_proc = cur_proc;
      } else {
        diverge("cannot open the memory of the next process");
      }
    }
  }

  // Makes the thread recorded as `rec` the current one; the old one is parked.
  bool switch_to(uint32_t rec) {
    if (rec == cur_tid) return true;
    auto it = parked.find(rec);
    if (it == parked.end()) {
      diverge(strprintf("the recording continues in thread %u, which does not exist in the replay", rec));
      return false;
    }
    Parked incoming = std::move(it->second);
    parked.erase(it);
    save_current(parked[cur_tid]);
    load_current(incoming);
    cur_tid = rec;
    return true;
  }

  // Hands the CPU to the thread of the next event. Exits of parked threads
  // that were killed meanwhile (by a SIGKILL the replay sent for real) come
  // first: those threads are reaped, not run.
  bool switch_to_next() {
    for (;;) {
      const Event* next = peek();
      if (!next) return true;
      if (next->kind == EventKind::kExit && next->tid != cur_tid && parked.count(next->tid)) {
        if (!reap_parked(next->tid)) return false;
        st.pos++;
        continue;
      }
      return switch_to(next->tid);
    }
  }

  // The current thread has ended: the thread of the next event takes over.
  bool drop_current_and_switch() {
    counter = TicksCounter();
    for (;;) {
      const Event* k = peek();
      if (!k || k->kind != EventKind::kExit || !parked.count(k->tid)) break;
      if (!reap_parked(k->tid)) return false;
      st.pos++;
    }
    const Event* e = peek();
    if (!e || parked.empty()) return true;
    auto it = parked.find(e->tid);
    if (it == parked.end()) {
      diverge(strprintf("the recording continues in thread %u, which does not exist in the replay", e->tid));
      return false;
    }
    Parked incoming = std::move(it->second);
    parked.erase(it);
    load_current(incoming);
    cur_tid = e->tid;
    return true;
  }

  // The replay's id for the thread recorded as `rec`, or 0.
  pid_t replay_tid(uint32_t rec) const {
    if (rec == cur_tid) return pid;
    auto it = parked.find(rec);
    return it == parked.end() ? 0 : it->second.pid;
  }

  // Where a signal the program sends (kill, tgkill, tkill) goes in the
  // replay: recorded process and thread ids become the replay's. A process's
  // id is its first thread's. False if the target is not one of the
  // program's own (the call is then answered from the trace).
  bool signal_target(const Event& e, uint64_t* a0, uint64_t* a1) const {
    auto r0 = static_cast<uint32_t>(e.args[0]);
    auto r1 = static_cast<uint32_t>(e.args[1]);
    auto proc = [&](uint32_t rec) -> pid_t { return rec == rec_pid ? leader : replay_tid(rec); };
    if (e.nr == SYS_kill) {
      if (static_cast<int32_t>(r0) <= 0 || !proc(r0)) return false;
      *a0 = static_cast<uint64_t>(proc(r0));
      return true;
    }
    if (e.nr == SYS_tgkill) {
      if (!proc(r0) || !replay_tid(r1)) return false;
      *a0 = static_cast<uint64_t>(proc(r0));
      *a1 = static_cast<uint64_t>(replay_tid(r1));
      return true;
    }
    if (e.nr == SYS_tkill && replay_tid(r0)) {
      *a0 = static_cast<uint64_t>(replay_tid(r0));
      return true;
    }
    return false;
  }

  Moment moment() const {
    Moment m;
    m.event = st.pos;
    m.tid = cur_tid;
    if (exited) {
      m.at_end = true;
      m.ticks = end_ticks;
      return m;
    }
    m.ticks = ticks();
    get_regs(pid, &m.regs);
    m.at_event = !handled && consumes_event();
    return m;
  }

  void diverge(const std::string& what) {
    if (diverged) return;
    diverged = true;
    divergence = strprintf("at event %zu of %zu: ", st.pos, ev.size()) + what;
  }

  Stop finish() const {
    Stop s;
    if (diverged) {
      s.kind = Stop::kDiverged;
      s.message = divergence;
    } else {
      s.kind = Stop::kEnd;
    }
    return s;
  }

  bool check_position(const Event& e, uint64_t rip, const char* what) {
    if (e.rip != rip) {
      diverge(strprintf("%s happened at address 0x%llx, the recording has it at 0x%llx", what,
                        static_cast<unsigned long long>(rip), static_cast<unsigned long long>(e.rip)));
      return false;
    }
    if (ticks_checked && e.ticks != kNoTicks && ticks() != e.ticks) {
      diverge(strprintf("%s came after %llu conditional branches, the recording has %llu", what,
                        static_cast<unsigned long long>(ticks()),
                        static_cast<unsigned long long>(e.ticks)));
      return false;
    }
    return true;
  }

  static std::string describe_stop(int s) {
    if (WIFEXITED(s)) return strprintf("the program exited with code %d", WEXITSTATUS(s));
    if (WIFSIGNALED(s)) return "the program was killed by " + signal_name(WTERMSIG(s));
    if (WIFSTOPPED(s)) {
      if (WSTOPSIG(s) == kSyscallStopSig) return "the program made a system call";
      return "the program stopped with " + signal_name(WSTOPSIG(s));
    }
    return "unexpected wait status";
  }

  // ------------------------------------------------------------ setting up

  bool load(const std::string& dir, std::string* error) {
    std::string warning;
    if (!read_trace_events(dir + "/events", &ev, error, &warning)) return false;
    meta = read_meta(dir + "/meta");
    if (meta.empty()) {
      *error = "no meta file in " + dir;
      return false;
    }
    if (!meta.count("exit_code")) {
      *error = "this recording did not finish (the recorder was stopped)";
      return false;
    }
    std::string e = read_text_file(dir + "/env");
    for (size_t start = 0; start < e.size();) {
      size_t end = e.find('\0', start);
      if (end == std::string::npos) end = e.size();
      env.push_back(e.substr(start, end - start));
      start = end + 1;
    }
    if (ev.empty() || ev[0].kind != EventKind::kSyscall || ev[0].nr != SYS_execve ||
        !ev[0].find_blob(BlobTag::kStringArg, 0)) {
      *error = "the recording does not start with the program's execve";
      return false;
    }
    rec_pid = ev[0].tid;
    cur_tid = rec_pid;
    // The recorder empties a thread's preload buffer (zeroes its header) at
    // the first stop of that thread after calls were buffered, and writes
    // the buffered calls just before the event of that stop. The program
    // reads the header, so replay zeroes it at the same events.
    flush_at.assign(ev.size(), 0);
    feed_buf.assign(ev.size(), 0);
    feed_stub.assign(ev.size(), 0);
    {
      std::map<uint32_t, uint64_t> buf;   // recorded thread -> its buffer
      std::map<uint32_t, uint64_t> stub;  // recorded thread -> its preload's replay stub
      std::set<uint32_t> dirty;           // threads with buffered calls since the last flush
      for (size_t i = 0; i < ev.size(); ++i) {
        const Event& x = ev[i];
        bool stop_of_its_own = x.kind == EventKind::kSyscall || x.kind == EventKind::kSwitch ||
                               x.kind == EventKind::kSignal || x.kind == EventKind::kRdtsc;
        if (x.kind == EventKind::kSyscall && x.buffered) {
          dirty.insert(x.tid);
          feed_buf[i] = buf.count(x.tid) ? buf[x.tid] : 0;
          feed_stub[i] = stub.count(x.tid) ? stub[x.tid] : 0;
          continue;
        }
        if (stop_of_its_own && dirty.erase(x.tid)) flush_at[i] = buf[x.tid];
        if (x.kind == EventKind::kSyscall && x.nr == 1000) {
          buf[x.tid] = x.args[0];
          stub[x.tid] = x.args[5];
        }
        if (x.kind == EventKind::kExec) {
          buf.erase(x.tid);
          stub.erase(x.tid);
        }
        // A child process starts with a copy of its parent's buffer.
        if (x.kind == EventKind::kThreadStart && x.new_process && buf.count(x.parent_tid)) {
          buf[x.tid] = buf[x.parent_tid];
          stub[x.tid] = stub[x.parent_tid];
        }
      }
    }
    // The recorded process of every recorded thread (a process's id is its
    // first thread's).
    std::map<uint32_t, uint32_t> rec_proc{{rec_pid, rec_pid}};
    for (const Event& x : ev) {
      if (x.kind == EventKind::kThreadStart) {
        rec_proc[x.tid] = x.new_process ? x.tid : (rec_proc.count(x.parent_tid) ? rec_proc[x.parent_tid] : x.parent_tid);
      }
    }
    // Signals the replay causes by itself: faults, and signals some thread of
    // the program sent with kill/tgkill/tkill (replayed for real, so the
    // target gets them from the kernel, as in the recording).
    auto sent_to = [&](const Event& k, uint32_t tid, int signo) {
      if (k.kind != EventKind::kSyscall || k.buffered) return false;
      auto lo = [](uint64_t v) { return static_cast<uint32_t>(v); };
      if (k.nr == SYS_tgkill) return lo(k.args[1]) == tid && static_cast<int>(k.args[2]) == signo;
      if (k.nr == SYS_tkill) return lo(k.args[0]) == tid && static_cast<int>(k.args[1]) == signo;
      if (k.nr == SYS_kill) {
        uint32_t proc = rec_proc.count(tid) ? rec_proc[tid] : tid;
        return lo(k.args[0]) == proc && static_cast<int>(k.args[1]) == signo;
      }
      return false;
    };
    natural.assign(ev.size(), false);
    for (size_t i = 0; i < ev.size(); ++i) {
      const Event& x = ev[i];
      if (x.kind != EventKind::kSignal) continue;
      int s = x.signo;
      bool fault = (s == SIGSEGV || s == SIGBUS || s == SIGILL || s == SIGFPE || s == SIGTRAP) &&
                   (x.si_code > 0 || x.si_code == SI_KERNEL);
      bool self = false;
      for (size_t j = i; j-- > 0;) {
        if (ev[j].tid != x.tid) continue;
        self = is_self_signal_call(ev[j], rec_pid, s);
        break;
      }
      // Sent by another thread or process: the latest such kill since this
      // thread last received that signal.
      bool sent = false;
      if (x.si_code <= 0) {
        for (size_t j = i, n = 0; j-- > 0 && n < 100000; ++n) {
          const Event& k = ev[j];
          if (k.kind == EventKind::kSignal && k.tid == x.tid && k.signo == s) break;
          if (sent_to(k, x.tid, s)) {
            sent = k.tid != x.tid;
            break;
          }
        }
      }
      natural[i] = fault || self || sent;
    }

    int argc = atoi(meta["argc"].c_str());
    for (int i = 0; i < argc; ++i) spec.argv.push_back(meta["arg" + std::to_string(i)]);
    spec.exec_path = ev[0].find_blob(BlobTag::kStringArg, 0)->data;
    spec.env = env;
    spec.cwd = meta["cwd"];
    if (meta.count("stack_limit_cur")) {
      spec.set_stack_limit = true;
      spec.stack_cur = strtoull(meta["stack_limit_cur"].c_str(), nullptr, 10);
      spec.stack_max = strtoull(meta["stack_limit_max"].c_str(), nullptr, 10);
    }
    spec.output_to_null = true;  // all output comes from the trace
    spec.new_process_group = true;

    if (meta["ticks_event"] != "none") {
      ticks_config = strtoull(meta["ticks_event"].c_str(), nullptr, 16);
      Calibration cal = calibrate_ticks();
      if (cal.chosen && cal.chosen->raw_config == ticks_config) {
        ticks_checked = true;
      } else {
        warn("this recording used branch counter 0x%llx, which is not exact here; ticks will not be checked",
             static_cast<unsigned long long>(ticks_config));
      }
    }
    return true;
  }

  // Launches the program and runs it until its execve has returned.
  bool start(std::string* error) {
    pid = launch_traced(spec);
    leader = pid;
    cur_proc = pid;
    if (pid < 0) {
      *error = strprintf("fork failed: %s", strerror(errno));
      return false;
    }
    int s = 0;
    if (waitpid(pid, &s, 0) != pid || !WIFSTOPPED(s)) {
      *error = "the program did not start under ptrace";
      return false;
    }
    long options = PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEFORK |
                   PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;
    if (ptrace(PTRACE_SETOPTIONS, pid, nullptr, reinterpret_cast<void*>(options)) != 0) {
      *error = strprintf("PTRACE_SETOPTIONS failed: %s", strerror(errno));
      return false;
    }
    if (ticks_checked && !counter.open(pid, ticks_config, /*enable_on_exec=*/true)) ticks_checked = false;
    stop = StopKind::kNone;
    handled = true;
    for (;;) {
      if (!step_stop(BpMode::kIgnore, nullptr)) {
        *error = diverged ? divergence : "the program ended before it started";
        return false;
      }
      if (stop == StopKind::kSyscallExit && st.launched) {
        handle();
        break;
      }
    }
    if (diverged) {
      *error = divergence;
      return false;
    }
    reverse_ok = ticks_checked && gadget != 0 && opt.checkpoint_every > 0;
    if (reverse_ok) take_checkpoint();
    return true;
  }

  void kill_process(pid_t p) {
    if (p <= 0) return;
    kill(p, SIGKILL);
    int s = 0;
    while (waitpid(p, &s, __WALL) == p && !(WIFEXITED(s) || WIFSIGNALED(s))) {
    }
  }

  bool is_checkpoint(pid_t p) const {
    for (const Checkpoint& c : checkpoints) {
      if (c.pid == p) return true;
      for (const CpProc& q : c.procs) {
        if (q.frozen == p) return true;
      }
    }
    return false;
  }

  void kill_active() {
    // The program's child processes first (they outlive their parent).
    std::set<pid_t> children;
    for (const auto& [rec, p] : parked) {
      if (p.proc > 0 && p.proc != leader) children.insert(p.proc);
    }
    if (cur_proc > 0 && cur_proc != leader && pid > 0) children.insert(cur_proc);
    for (pid_t c : children) kill(c, SIGKILL);
    bool main_alive = !exited && leader > 0 && !is_checkpoint(leader);
    if (main_alive) kill(leader, SIGKILL);
    if (main_alive || !children.empty()) {
      // Reap every thread; the first thread of a process is reported last.
      std::vector<pid_t> tids;
      if (pid > 0 && pid != leader && (main_alive || cur_proc != leader)) tids.push_back(pid);
      for (const auto& [rec, p] : parked) {
        if (p.pid > 0 && p.pid != leader && (main_alive || p.proc != leader)) tids.push_back(p.pid);
      }
      if (main_alive) tids.push_back(leader);
      for (pid_t t : tids) {
        int s = 0;
        while (waitpid(t, &s, __WALL) == t && !(WIFEXITED(s) || WIFSIGNALED(s))) {
        }
      }
    }
    parked.clear();
    pid = -1;
    leader = -1;
    cur_proc = -1;
    mem_proc = -1;
    cur_ks = ThreadKernelState{};
    proc_gadget.clear();
    vm_shared.clear();
    feed.active = false;
    mem.close();
  }

  void shutdown() {
    kill_active();
    for (const Checkpoint& c : checkpoints) kill_checkpoint(c);
    checkpoints.clear();
  }

  // ------------------------------------------------------ stops and resumes

  bool wait_stop(int* s) {
    if (group_exiting && !parked.empty()) {
      // exit_group ends every thread. Reap the others first; the process's
      // first thread is reported last, so it is waited for last.
      // (Only the threads of the first process: child processes go on.)
      std::vector<pid_t> tids;
      for (const auto& [rec, p] : parked) {
        if (p.pid != leader && p.proc == leader) tids.push_back(p.pid);
      }
      if (pid != leader) tids.push_back(pid);
      for (pid_t t : tids) {
        int ts = 0;
        while (waitpid(t, &ts, __WALL) == t && !(WIFEXITED(ts) || WIFSIGNALED(ts))) {
          ptrace(PTRACE_CONT, t, nullptr, nullptr);
        }
      }
      for (auto it = parked.begin(); it != parked.end();) {
        it = it->second.proc == leader ? parked.erase(it) : std::next(it);
      }
      pid = leader;
    }
    while (waitpid(pid, s, __WALL) < 0) {
      if (errno != EINTR) {
        diverge("waitpid failed");
        return false;
      }
    }
    if (WIFSTOPPED(*s)) feed_sync(s);
    if (WIFEXITED(*s) || WIFSIGNALED(*s)) {
      feed.active = false;
      on_exit(*s);
      return false;
    }
    return true;
  }

  void note_stop(int s) {
    int sig = WSTOPSIG(s);
    int event = (s >> 16) & 0xffff;
    handled = false;
    if (sig == kSyscallStopSig) {
      if (!get_syscall_info(pid, &info)) {
        diverge("PTRACE_GET_SYSCALL_INFO failed");
        return;
      }
      stop = info.op == kSyscallInfoEntry ? StopKind::kSyscallEntry : StopKind::kSyscallExit;
      emu_entry = stop == StopKind::kSyscallEntry && last_resume_emu;
    } else if (sig == SIGTRAP && event != 0) {
      stop = StopKind::kEvent;
      stop_event = event;
    } else {
      stop = StopKind::kSignal;
      stop_sig = sig;
    }
  }

  // A stop of our own making (breakpoint, single step, interrupt): nothing to replay.
  void mark_trap_stop() {
    stop = StopKind::kSignal;
    handled = true;
    deliver = 0;
  }

  // Runs the replay logic for the current stop, once. The stop of the event
  // a run_to_event() is heading for is left as it is, even when it arrives
  // with a thread switch (a thread parked at that call's entry).
  void handle() {
    if (handled) return;
    if (st.pos == stop_at_event && at_next_event_stop()) return;
    // At the entry of a system call where the recording switched threads
    // (the call may block): this thread waits here, with the call not yet
    // made, and the thread of the next event runs. The call itself is
    // replayed later, at the point where the recording has it return.
    if (stop == StopKind::kSyscallEntry) {
      const Event* e = peek();
      if (e && e->kind == EventKind::kSwitch && e->tid == cur_tid && e->switch_reason == kSwitchBlocked) {
        if (info.entry.nr != e->nr) {
          diverge("the thread entered " + syscall_name(info.entry.nr) + "(), the recording has it waiting in " +
                  syscall_name(e->nr) + "()");
          handled = true;
          return;
        }
        preload_flush(st.pos);
        st.pos++;
        // The next thread's own stop (if it has one to process) is left for
        // the caller: a step lands there, a run goes on through handle_all().
        // That may be this same thread again, at this call's entry, if the
        // others were killed meanwhile.
        switch_to_next();
        return;
      }
    }
    handled = true;
    deliver = 0;
    switch (stop) {
      case StopKind::kSyscallEntry:
        on_syscall_entry();
        if (emu_entry && !diverged && st.pending != kNoEvent && st.pending_emulated) {
          // Answered from the trace and never made: finish it here. There is
          // no exit stop; this stop stands in for it.
          stop = StopKind::kSyscallExit;
          on_syscall_exit();
        }
        break;
      case StopKind::kSyscallExit: on_syscall_exit(); break;
      case StopKind::kSignal: deliver = on_signal(stop_sig); break;
      case StopKind::kEvent:
        if (stop_event == PTRACE_EVENT_EXEC) on_exec();
        if (stop_event == PTRACE_EVENT_CLONE || stop_event == PTRACE_EVENT_FORK || stop_event == PTRACE_EVENT_VFORK) {
          on_clone();
        }
        break;
      case StopKind::kNone: break;
    }
    if (!diverged && !exited && stop == StopKind::kSyscallExit && st.pending == kNoEvent) maybe_checkpoint();
  }

  // Inside the replayed clone call: the new thread exists. Give it the
  // recorded thread id and park it at its first stop until the recording
  // says it runs.
  void on_clone() {
    unsigned long child = 0;
    ptrace(PTRACE_GETEVENTMSG, pid, nullptr, &child);
    const Event* e = peek();
    if (!e || e->kind != EventKind::kThreadStart) {
      diverge("the program started a thread, but the recording has " +
              (e ? format_event(*e) : std::string("nothing more")) + " here");
      return;
    }
    // (The ptrace event does not tell: child processes are made with exit
    // signal 0, which the kernel reports as a clone.)
    bool new_process = stop_event != PTRACE_EVENT_CLONE;
    if (st.pending != kNoEvent) {
      const Event& call = ev[st.pending];
      new_process = !(call.nr == SYS_clone && (call.args[0] & CLONE_THREAD));
    }
    if (e->new_process != new_process) {
      diverge(std::string("the program started a ") + (new_process ? "process" : "thread") + ", the recording has " +
              format_event(*e) + " here");
      return;
    }
    st.pos++;
    pid_t c = static_cast<pid_t>(child);
    int s = 0;
    if (waitpid(c, &s, __WALL) != c || !WIFSTOPPED(s)) {
      diverge("the new thread did not start");
      return;
    }
    // A child process: the kernel stored its id where CLONE_CHILD_SETTID
    // points, in the child's own memory (glibc's fork keeps it in the thread
    // descriptor). Give it the recorded id there. (For threads the memory is
    // shared and the parent's exit does this.)
    if (new_process && st.pending != kNoEvent) {
      const Event& call = ev[st.pending];
      uint64_t flags = call.nr == SYS_clone ? call.args[0] : 0;
      {
        // The call was made with other flags (exit signal 0, no CLONE_VFORK):
        // the child starts with the argument registers of that clone. Give it
        // the recorded ones.
        user_regs_struct cr{};
        if (get_regs(c, &cr)) {
          cr.rdi = call.args[0];
          cr.rsi = call.args[1];
          cr.rdx = call.args[2];
          cr.r10 = call.args[3];
          cr.r8 = call.args[4];
          cr.r9 = call.args[5];
          set_regs(c, cr);
        }
      }
      if ((flags & CLONE_CHILD_SETTID) && !(flags & CLONE_VM)) {
        TraceeMem cm;
        uint32_t rec_child = e->tid;
        if (!cm.open(c) || !cm.write(call.args[3], &rec_child, sizeof rec_child)) {
          diverge("cannot give the child process its recorded id");
          return;
        }
      }
    }
    Parked p;
    p.pid = c;
    p.proc = new_process ? c : cur_proc;
    p.stop = StopKind::kSignal;  // its first SIGSTOP; resuming discards it
    p.handled = true;
    if (st.pending != kNoEvent) {
      const Event& call = ev[st.pending];
      uint64_t flags = call.nr == SYS_clone ? call.args[0] : 0;
      if (flags & CLONE_CHILD_CLEARTID) p.ks.clear_tid = call.args[3];
      if (new_process) {
        proc_gadget[c] = gadget_of(cur_proc);  // the same program until it execs
        if (call.nr == SYS_vfork || (flags & CLONE_VM)) vm_shared.insert(c);
      }
    }
    if (ticks_checked) p.counter.open(c, ticks_config, /*enable_on_exec=*/false);
    parked[e->tid] = std::move(p);
  }

  // Everything that must happen before the program may run on: replay logic
  // for the current stop, and an asynchronous signal that is due. May move
  // the program forward (to a due signal). Returns false if the replay is
  // over, or if a user breakpoint stopped it on the way (`*bp_stop` set).
  // Processes stops until the current thread has nothing left to process.
  // (Processing one can switch threads, and the new current thread may be
  // parked at a stop of its own, such as the entry of a blocking call.)
  void handle_all() {
    for (int guard = 0; guard < 100000 && !handled && !diverged && !exited; ++guard) {
      if (st.pos == stop_at_event && at_next_event_stop()) break;
      handle();
    }
  }

  size_t stop_at_event = kNoEvent;  // see handle()
  bool reached_stop_event = false;
  size_t moment_event = kNoEvent;  // the event of the moment run_to_moment() is heading for (see prepare())

  bool prepare(BpMode mode, std::vector<Hit>* hits, Stop* bp_stop) {
    for (int guard = 0; guard < 1000000; ++guard) {
      handle_all();
      if (diverged || exited) return false;
      if (st.pos == stop_at_event && at_next_event_stop()) {
        reached_stop_event = true;  // arrived with a switch: do not run on
        return false;
      }
      const Event* e = peek();
      // A run to a moment does not process events at or after the moment's
      // own: the moment lies before that event (it may be the very point where
      // the recording switched threads), and run_to_moment() lands on it.
      if (moment_event != kNoEvent && st.pos >= moment_event) break;
      // Another thread or process ends here: killed while parked (SIGKILL
      // from the current thread, made for real; once that call has run).
      if (e && e->kind == EventKind::kExit && e->tid != cur_tid && parked.count(e->tid) && st.pending == kNoEvent) {
        if (!reap_parked(e->tid)) return false;
        st.pos++;
        continue;
      }
      // This thread's vfork returned its child; in the recording it waited
      // here until the child exec'd or exited. The child runs next.
      if (e && e->kind == EventKind::kSwitch && e->tid == cur_tid && e->switch_reason == kSwitchVfork &&
          stop == StopKind::kSyscallExit && st.pending == kNoEvent) {
        st.pos++;
        if (!switch_to_next()) return false;
        continue;
      }
      // The recording preempted this thread somewhere ahead: run it to exactly
      // that moment, then hand the CPU to the thread of the next event.
      if (e && e->kind == EventKind::kSwitch && e->tid == cur_tid && e->switch_reason == kSwitchPreempted &&
          stop != StopKind::kSyscallEntry && deliver == 0) {
        user_regs_struct want{};
        if (!signal_regs(*e, &want)) {
          diverge("the recording has no registers for a thread switch");
          return false;
        }
        Moment m = moment();
        if (!(m.ticks == e->ticks && regs_match(m.regs, want))) {
          bool interrupted = false;
          if (!land_in_code(e->ticks, want, mode, hits, &interrupted, bp_stop)) return false;
          if (interrupted) return false;
        }
        preload_flush(st.pos);
        st.pos++;
        if (!switch_to_next()) return false;
        continue;
      }
      break;
    }
    if (deliver == 0 && st.inject_pending == 0 && st.launched && !(moment_event != kNoEvent && st.pos >= moment_event) &&
        (stop == StopKind::kSyscallExit || stop == StopKind::kSignal || stop == StopKind::kNone)) {
      bool interrupted = false;
      uint32_t was = cur_tid;
      deliver = async_signal_now(mode, hits, &interrupted, bp_stop);
      if (interrupted) return false;
      // The signal ended a child process: the next thread may have stops of
      // its own to process first.
      if (cur_tid != was && !diverged && !exited) return prepare(mode, hits, bp_stop);
    }
    return !diverged && !exited;
  }

  // Resumes the current thread. PTRACE_SYSCALL ("to the next system call
  // stop") becomes PTRACE_SYSEMU, and PTRACE_SINGLESTEP becomes
  // PTRACE_SYSEMU_SINGLESTEP, whenever no real call is in progress: the next
  // call then stops at its entry without being made, and its exit stop never
  // comes. While a real call is in progress we need its exit stop, so the
  // request stays as it is; likewise for tapedeck's own launcher.
  bool resume_raw(int request, int sig) {
    int req = request;
    if (use_sysemu && st.launched && st.pending == kNoEvent) {
      if (request == PTRACE_SYSCALL) req = PTRACE_SYSEMU;
      if (request == PTRACE_SINGLESTEP) req = PTRACE_SYSEMU_SINGLESTEP;
    }
    last_resume_emu = req == PTRACE_SYSEMU || req == PTRACE_SYSEMU_SINGLESTEP;
    emu_entry = false;
    if (ptrace(static_cast<__ptrace_request>(req), pid, nullptr, reinterpret_cast<void*>(static_cast<long>(sig))) !=
        0) {
      diverge(strprintf("cannot resume the program: %s", strerror(errno)));
      return false;
    }
    return true;
  }

  // At a PTRACE_SYSEMU entry the call will not be made. For a call that must
  // really happen, rewind to the `syscall` instruction and run it again under
  // PTRACE_SYSCALL: the kernel first reports the exit of the skipped call,
  // then the new entry. Leaves the thread at that (real) entry stop.
  bool reenter_for_real() {
    user_regs_struct r{};
    if (!get_regs(pid, &r)) {
      diverge("cannot read the registers");
      return false;
    }
    uint64_t after = r.rip;
    r.rip -= 2;
    r.rax = r.orig_rax;
    if (!set_regs(pid, r)) {
      diverge("cannot set the registers");
      return false;
    }
    emu_entry = false;
    last_resume_emu = false;
    for (int i = 0; i < 4; ++i) {
      if (ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr) != 0) {
        diverge(strprintf("cannot resume the program: %s", strerror(errno)));
        return false;
      }
      int s = 0;
      if (!wait_stop(&s)) return false;
      SyscallInfo si{};
      if (WSTOPSIG(s) != kSyscallStopSig || !get_syscall_info(pid, &si)) {
        diverge(describe_stop(s) + " while making a system call for real");
        return false;
      }
      if (si.op == kSyscallInfoEntry) {
        if (si.instruction_pointer != after) {
          diverge("a system call made for real entered at a different address");
          return false;
        }
        info = si;
        return true;
      }
    }
    diverge("could not make a system call for real");
    return false;
  }

  // At a PTRACE_SYSEMU entry whose call we already answered: let the kernel
  // finish it, so the thread sits at a real exit stop (same registers). Needed
  // before anything that makes the program run a call of our own.
  bool settle() {
    if (!emu_entry) return true;
    emu_entry = false;
    last_resume_emu = false;
    if (ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr) != 0) {
      diverge(strprintf("cannot resume the program: %s", strerror(errno)));
      return false;
    }
    int s = 0;
    if (!wait_stop(&s)) return false;
    if (WSTOPSIG(s) != kSyscallStopSig) {
      diverge(describe_stop(s) + " while finishing an emulated system call");
      return false;
    }
    return true;
  }

  // Lets the program run to its next stop (no breakpoints) and notes it.
  bool step_stop(BpMode mode, std::vector<Hit>* hits) {
    Stop bp;
    if (!prepare(mode, hits, &bp)) return false;
    int sig = deliver;
    deliver = 0;
    if (sig == 0) {
      feed_limit = stop_at_event;  // a run to an event stops at its own stop
      feed_start();
      feed_limit = kNoEvent;
    }
    if (!resume_raw(PTRACE_SYSCALL, sig)) return false;
    int s = 0;
    if (!wait_stop(&s)) return false;
    note_stop(s);
    return !diverged;
  }

  // ------------------------------------------------------ breakpoints

  void insert_bps(const std::set<uint64_t>& addrs) {
    const unsigned char int3 = 0xcc;
    for (uint64_t a : addrs) {
      if (inserted.count(a)) continue;
      unsigned char orig = 0;
      if (mem.read(a, &orig, 1) && mem.write(a, &int3, 1)) inserted[a] = orig;
    }
  }

  std::set<uint64_t> remove_bps() {
    std::set<uint64_t> was;
    for (const auto& [a, orig] : inserted) {
      if (!exited) mem.write(a, &orig, 1);
      was.insert(a);
    }
    inserted.clear();
    return was;
  }

  void arm_watches() {
    if (watches.empty() || exited) return;
    uint64_t dr7 = 0;
    for (size_t i = 0; i < watches.size() && i < 4; ++i) {
      set_debugreg(pid, static_cast<int>(i), watches[i].first);
      uint64_t len_bits = watches[i].second == 1 ? 0 : watches[i].second == 2 ? 1 : watches[i].second == 8 ? 2 : 3;
      dr7 |= (1ull << (2 * i)) | (1ull << (16 + 4 * i)) | (len_bits << (18 + 4 * i));  // local enable, write
    }
    set_debugreg(pid, 7, dr7);
  }

  void disarm_watches() {
    if (watches.empty() || exited) return;
    set_debugreg(pid, 7, 0);
  }

  // After a SIGTRAP stop with breakpoints `was` in memory: was it one of ours?
  bool user_trap(int s, const std::set<uint64_t>& was, const std::set<uint64_t>& user, Stop* out) {
    if (!WIFSTOPPED(s) || WSTOPSIG(s) != SIGTRAP || ((s >> 16) & 0xffff) != 0) return false;
    user_regs_struct r{};
    if (!get_regs(pid, &r)) return false;
    if (was.count(r.rip - 1)) {
      r.rip -= 1;
      set_regs(pid, r);
      mark_trap_stop();
      out->kind = user.count(r.rip) ? Stop::kBreakpoint : Stop::kStep;
      out->addr = r.rip;
      return true;
    }
    if (!watches.empty()) {
      uint64_t dr6 = get_debugreg(pid, 6);
      if (dr6 & 0xf) {
        set_debugreg(pid, 6, 0);
        mark_trap_stop();
        int i = __builtin_ctzll(dr6 & 0xf);
        out->kind = Stop::kWatchpoint;
        out->addr = static_cast<size_t>(i) < watches.size() ? watches[static_cast<size_t>(i)].first : 0;
        return true;
      }
    }
    return false;
  }

  // ------------------------------------------------------ exact positioning

  // Executes exactly one instruction of plain code (no system call). With
  // `watch` set, the watchpoints stay armed for it, and `*watch_addr` gets
  // the address of any watched location the instruction wrote (else 0).
  bool raw_step(bool watch = false, uint64_t* watch_addr = nullptr) {
    if (watch_addr) *watch_addr = 0;
    user_regs_struct r{};
    unsigned char insn[2] = {};
    if (get_regs(pid, &r) && mem.read(r.rip, insn, 2) && is_syscall_insn(insn)) {
      diverge("the program is about to make a system call where the recording has none");
      return false;
    }
    if (watch) arm_watches();
    if (!resume_raw(PTRACE_SINGLESTEP, 0)) return false;
    int s = 0;
    if (!wait_stop(&s)) return false;
    if (watch) disarm_watches();
    if (WSTOPSIG(s) != SIGTRAP) {
      diverge(describe_stop(s) + " while stepping");
      return false;
    }
    if (!watches.empty()) {
      uint64_t dr6 = get_debugreg(pid, 6);
      set_debugreg(pid, 6, 0);
      if (watch && watch_addr && (dr6 & 0xf)) {
        size_t i = static_cast<size_t>(__builtin_ctzll(dr6 & 0xf));
        if (i < watches.size()) *watch_addr = watches[i].first;
      }
    }
    mark_trap_stop();
    return true;
  }

  // Moves the program forward through plain code, to branch count `T` with
  // registers `want`. The program must be in the stretch of code before the
  // next event, with nothing pending.
  //   1. Far away: arm the counter to interrupt kSkidMargin branches early
  //      and let the program run at full speed.
  //   2. Close: put an int3 on the target address and run to it until the
  //      branch count matches too.
  //   3. Same address and count but different registers (a rep instruction
  //      part way through): single-step until the registers match.
  // User breakpoints met on the way are ignored, collected, or stop us.
  bool land_in_code(uint64_t T, const user_regs_struct& want, BpMode mode, std::vector<Hit>* hits,
                    bool* interrupted, Stop* bp_stop) {
    if (interrupted) *interrupted = false;
    if (!ticks_checked) {
      diverge("finding an exact moment needs the hardware branch counter");
      return false;
    }
    for (int guard = 0; guard < 2000000; ++guard) {
      user_regs_struct r{};
      if (!get_regs(pid, &r)) {
        diverge("cannot read the registers");
        return false;
      }
      uint64_t now = ticks();
      if (now > T) {
        diverge(strprintf("ran past the target moment: %llu branches, the target is at %llu (if this machine's "
                          "counter interrupt lands late, raise TAPEDECK_SKID_MARGIN above %llu)",
                          static_cast<unsigned long long>(now), static_cast<unsigned long long>(T),
                          static_cast<unsigned long long>(kSkidMargin)));
        return false;
      }
      if (now == T && regs_match(r, want)) return true;
      bool far = T - now > kSkidMargin;
      bool on_user_bp = mode != BpMode::kIgnore && bps.count(r.rip);
      if ((now == T && r.rip == want.rip) || (!far && r.rip == want.rip) || on_user_bp) {
        // Step off the address before breaking on it. The instruction may be
        // a watched write: keep the watchpoints armed and count its hit.
        uint64_t waddr = 0;
        if (!raw_step(mode != BpMode::kIgnore, &waddr)) return false;
        if (waddr) {
          Moment m = moment();
          // A write that completes exactly at the target still counts: going
          // backwards from just after a write, the first stop is before it.
          if (mode == BpMode::kCollect && hits) hits->push_back({m, Stop::kWatchpoint, waddr});
          if (m.ticks == T && regs_match(m.regs, want)) return true;  // the target itself
          if (mode == BpMode::kStop) {
            if (interrupted) *interrupted = true;
            if (bp_stop) *bp_stop = Stop{Stop::kWatchpoint, waddr, 0, "", 0};
            return true;
          }
        }
        continue;
      }
      TicksInterrupt irq;
      if (far && !irq.arm(pid, ticks_config, T - now - kSkidMargin)) {
        diverge("cannot arm the branch counter interrupt");
        return false;
      }
      std::set<uint64_t> addrs;
      if (mode != BpMode::kIgnore) addrs = bps;
      if (!far) addrs.insert(want.rip);
      insert_bps(addrs);
      if (mode != BpMode::kIgnore) arm_watches();
      bool ok = resume_raw(PTRACE_SYSCALL, 0);
      int s = 0;
      bool alive = ok && wait_stop(&s);
      std::set<uint64_t> was = remove_bps();
      if (mode != BpMode::kIgnore) disarm_watches();
      if (!alive) return false;
      if (far && WSTOPSIG(s) == kTicksInterruptSignal) {
        mark_trap_stop();
        if (env_flag("TAPEDECK_DEBUG_SKID")) {
          fprintf(stderr, "skid: asked for %llu, landed at %llu (%+lld)\n",
                  static_cast<unsigned long long>(T - kSkidMargin), static_cast<unsigned long long>(ticks()),
                  static_cast<long long>(ticks()) - static_cast<long long>(T - kSkidMargin));
        }
        continue;
      }
      Stop hit;
      if (user_trap(s, was, bps, &hit)) {
        if (hit.kind == Stop::kStep) continue;  // our own target breakpoint
        Moment m = moment();
        bool at_target = m.ticks == T && regs_match(m.regs, want);
        // Breakpoint hits count only strictly before the target; a write that
        // completes exactly at it counts too (see above).
        if (mode == BpMode::kCollect && hits && (!at_target || hit.kind == Stop::kWatchpoint)) {
          hits->push_back({m, hit.kind, hit.addr});
        }
        if (at_target) return true;
        if (mode == BpMode::kStop) {
          if (interrupted) *interrupted = true;
          if (bp_stop) *bp_stop = hit;
          return true;
        }
        continue;
      }
      diverge(describe_stop(s) + " while moving to an exact moment");
      return false;
    }
    diverge("could not reach the target moment");
    return false;
  }

  void set_siginfo(const Event& e) {
    const Blob* b = e.find_blob(BlobTag::kSigInfo);
    if (!b || b->data.size() != sizeof(siginfo_t)) return;
    siginfo_t si;
    memcpy(&si, b->data.data(), sizeof si);
    ptrace(PTRACE_SETSIGINFO, pid, nullptr, &si);
  }

  bool signal_regs(const Event& e, user_regs_struct* out) const {
    const Blob* b = e.find_blob(BlobTag::kRegs);
    if (!b || b->data.size() != sizeof *out) return false;
    memcpy(out, b->data.data(), sizeof *out);
    return true;
  }

  // If the next recorded event is a signal the replay will not cause by
  // itself, delivers it at exactly its recorded moment. Returns the signal to
  // resume with, or 0.
  int async_signal_now(BpMode mode, std::vector<Hit>* hits, bool* interrupted, Stop* bp_stop) {
    const Event* e = peek();
    if (!e || e->kind != EventKind::kSignal || natural[st.pos]) return 0;
    user_regs_struct want{};
    bool have_want = signal_regs(*e, &want);
    Moment m = moment();
    bool here = m.regs.rip == e->rip && (!ticks_checked || m.ticks == e->ticks) &&
                (!have_want || regs_match(m.regs, want));
    if (here && stop == StopKind::kSyscallExit) {
      // Resuming from a syscall-exit-stop with a signal queues it. The kernel
      // then delivers it exactly as when recording, restart rules and all.
      st.inject_pending = e->signo;
      return e->signo;
    }
    if (!here) {
      if (!have_want) {
        diverge("the recording has no registers for " + signal_name(e->signo));
        return 0;
      }
      if (!land_in_code(e->ticks, want, mode, hits, interrupted, bp_stop)) return 0;
      if (interrupted && *interrupted) return 0;
    }
    set_siginfo(*e);
    preload_flush(st.pos);
    st.pos++;
    stats.signals++;
    return deliver_or_die(e->signo);
  }

  // ------------------------------------------------------ replay logic

  void on_syscall_entry() {
    if (!st.launched) {
      // The launcher's own execve of the program: the first recorded event.
      if (info.entry.nr != SYS_execve) {
        diverge("the launcher made an unexpected system call");
        return;
      }
      st.pending = st.pos++;
      st.pending_mode = ReplayMode::kExec;
      st.pending_emulated = false;
      return;
    }
    Event got;
    got.kind = EventKind::kSyscall;
    got.nr = info.entry.nr;
    for (int i = 0; i < 6; ++i) got.args[i] = info.entry.args[i];
    const Event* e = peek();
    if (!e) {
      diverge("the program made a system call after the end of the recording: " + format_call(got));
      return;
    }
    bool same = e->kind == EventKind::kSyscall && e->nr == got.nr;
    for (int i = 0; same && i < 6; ++i) same = e->args[i] == got.args[i];
    if (!same) {
      diverge("the program made a different system call\n  recorded  " + format_event(*e) +
              "\n  replay    " + format_call(got));
      return;
    }
    if (!check_position(*e, info.instruction_pointer, syscall_name(e->nr).c_str())) return;

    size_t idx = st.pos++;
    preload_flush(idx);
    ReplayMode mode = record_blocks(e->nr) ? ReplayMode::kEmulate : replay_mode(e->nr);
    bool makes_child = e->nr == SYS_clone || e->nr == SYS_fork || e->nr == SYS_vfork;
    uint64_t sig_a0 = 0, sig_a1 = 0;
    bool sig_ours = mode == ReplayMode::kSignalSelf && signal_target(*e, &sig_a0, &sig_a1);
    if (mode == ReplayMode::kSignalSelf && env_flag("TAPEDECK_DEBUG_SIGNALS")) {
      fprintf(stderr, "signal call at event %zu: %s -> %s (target %llu), emu entry %d\n", st.pos - 1,
              format_call(*e).c_str(), sig_ours ? "made for real" : "answered from the trace",
              static_cast<unsigned long long>(sig_a0), emu_entry ? 1 : 0);
    }
    if (emu_entry) {
      // Stopped under PTRACE_SYSEMU, so the call will not be made. Most are
      // answered from the trace anyway; the rest must be made for real.
      bool real = true;
      switch (mode) {
        case ReplayMode::kEmulate: real = false; break;
        case ReplayMode::kMmap: real = e->ret >= 0; break;
        case ReplayMode::kSignalSelf: real = sig_ours; break;
        case ReplayMode::kUnsupported: real = makes_child; break;
        default: break;
      }
      if (real && !reenter_for_real()) return;
    }
    user_regs_struct r{};
    if (!get_regs(pid, &r)) {
      diverge("cannot read the registers");
      return;
    }
    bool emulate = false;
    bool changed = false;
    switch (mode) {
      case ReplayMode::kEmulate:
        emulate = true;
        break;
      case ReplayMode::kMmap:
        if (e->ret < 0) {
          emulate = true;
        } else {
          // Same address and protection, but anonymous: the bytes come from the trace.
          uint64_t flags = e->args[3];
          flags &= ~static_cast<uint64_t>(0x0f);  // MAP_TYPE
          flags &= ~static_cast<uint64_t>(MAP_FIXED_NOREPLACE | MAP_HUGETLB | (0x3full << 26));
          flags |= MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
          r.rdi = static_cast<uint64_t>(e->ret);
          r.r10 = flags;
          r.r8 = ~0ull;
          r.r9 = 0;
          changed = true;
        }
        break;
      case ReplayMode::kMremap:
        if (e->ret >= 0 && static_cast<uint64_t>(e->ret) != e->args[0]) {
          r.r10 = e->args[3] | MREMAP_MAYMOVE | MREMAP_FIXED;
          r.r8 = static_cast<uint64_t>(e->ret);
          changed = true;
        }
        break;
      case ReplayMode::kSignalSelf:
        // Signals the program sends to itself, its threads or its child
        // processes must reach their replayed counterparts, whose ids differ
        // from the recorded ones.
        if (sig_ours) {
          r.rdi = sig_a0;
          if (e->nr == SYS_tgkill) r.rsi = sig_a1;
          changed = true;
        } else {
          emulate = true;
        }
        break;
      case ReplayMode::kUnsupported:
        if (!makes_child) {
          diverge("the program made " + syscall_name(e->nr) + "(), which tapedeck cannot replay");
          return;
        }
        mode = ReplayMode::kCloneThread;  // performed for real; see on_clone()
        if (!(e->nr == SYS_clone && (e->args[0] & CLONE_THREAD))) {
          // A child process. Made with exit signal 0, so the kernel never
          // sends the program a SIGCHLD of its own (the recorded one is
          // delivered at its moment, and waiting for children is answered from
          // the trace); a restored checkpoint, whose copies are not the
          // program's children, then runs exactly the same way.
          // A vfork is made without CLONE_VFORK, so the call returns at once.
          // The parent then stays parked, as in the recording, until the child
          // has exec'd or exited, so sharing memory in between is as safe as it
          // was. (Registers get their recorded values back afterwards.)
          uint64_t flags = e->nr == SYS_clone ? e->args[0] : (e->nr == SYS_vfork ? CLONE_VM : 0);
          flags &= ~static_cast<uint64_t>(CLONE_VFORK | 0xff);
          if (e->nr != SYS_clone) {
            r.orig_rax = SYS_clone;
            r.rsi = r.rdx = r.r10 = r.r8 = 0;
          }
          r.rdi = flags;
          changed = true;
        }
        break;
      default:
        break;
    }
    if (emulate) {
      r.orig_rax = ~0ull;
      changed = true;
    }
    if (changed && !set_regs(pid, r)) {
      diverge("cannot set the registers");
      return;
    }
    bool siblings = false;  // other threads of this process are parked
    for (const auto& [rec, p] : parked) siblings = siblings || p.proc == cur_proc;
    if (e->nr == SYS_exit_group && cur_proc == leader && siblings) group_exiting = true;
    bool child_ends = cur_proc != leader && (e->nr == SYS_exit_group || (e->nr == SYS_exit && !siblings));
    if (child_ends || (e->nr == SYS_exit && !parked.empty())) {
      // This thread, or this child process, ends here while the others go on.
      std::vector<std::pair<uint32_t, pid_t>> dying{{cur_tid, pid}};
      if (e->nr == SYS_exit_group) {
        for (const auto& [rec, p] : parked) {
          if (p.proc == cur_proc) dying.push_back({rec, p.pid});
        }
      }
      if (ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr) != 0) {
        diverge("cannot resume an exiting thread");
        return;
      }
      for (const auto& [rec, t] : dying) {
        int s = 0;
        while (waitpid(t, &s, __WALL) == t && !(WIFEXITED(s) || WIFSIGNALED(s))) {
          ptrace(t == pid ? PTRACE_SYSCALL : PTRACE_CONT, t, nullptr, nullptr);
        }
      }
      // The recording lists their exits in the order it saw them.
      std::set<uint32_t> recs;
      for (const auto& d : dying) recs.insert(d.first);
      size_t first = st.pos;
      while (const Event* x = peek()) {
        if (x->kind != EventKind::kExit || !recs.count(x->tid)) break;
        st.pos++;
      }
      if (st.pos == first) {
        const Event* x = peek();
        diverge("a thread ended, but the recording has " + (x ? format_event(*x) : std::string("nothing more")) +
                " here");
        return;
      }
      for (const auto& d : dying) {
        if (d.first != cur_tid) parked.erase(d.first);
      }
      if (child_ends) forget_process(cur_proc);
      drop_current_and_switch();
      return;
    }
    if (syscall_never_returns(e->nr)) return;
    // The recorder rerouted this libc call site into the preload after the
    // call: do the same, now that the call has been made (or rewound and made
    // for real, which needs the original syscall instruction).
    for (const Blob& b : e->blobs) {
      if (b.tag == BlobTag::kPatch && !mem.write(b.key, b.data.data(), b.data.size())) {
        diverge("cannot patch a libc system call site");
        return;
      }
    }
    // Kernel state a checkpoint has to recreate for this thread.
    if (e->nr == SYS_set_tid_address) cur_ks.clear_tid = e->args[0];
    if (e->nr == SYS_set_robust_list && e->ret == 0) {
      cur_ks.robust_head = e->args[0];
      cur_ks.robust_len = e->args[1];
    }
    st.pending = idx;
    st.pending_mode = mode;
    st.pending_emulated = emulate;
  }

  void on_syscall_exit() {
    if (st.pending == kNoEvent) return;
    size_t idx = st.pending;
    const Event& e = ev[idx];
    st.pending = kNoEvent;
    user_regs_struct r{};
    if (!get_regs(pid, &r)) {
      diverge("cannot read the registers");
      return;
    }
    if (st.pending_emulated) {
      r.rax = static_cast<uint64_t>(e.ret);
      if (!set_regs(pid, r)) diverge("cannot set the registers");
      apply_mem_writes(e);
      echo_output(idx, e);
      stats.emulated++;
      return;
    }
    stats.executed++;
    int64_t got = static_cast<int64_t>(r.rax);
    auto restore_args = [&]() {
      r.rdi = e.args[0];
      r.rsi = e.args[1];
      r.rdx = e.args[2];
      r.r10 = e.args[3];
      r.r8 = e.args[4];
      r.r9 = e.args[5];
    };
    switch (st.pending_mode) {
      case ReplayMode::kExecuteThenSetResult:
      case ReplayMode::kSignalSelf:
        if (st.pending_mode == ReplayMode::kSignalSelf && env_flag("TAPEDECK_DEBUG_SIGNALS")) {
          fprintf(stderr, "signal call at event %zu returned %lld (rdi %llu rsi %llu)\n", idx, static_cast<long long>(got),
                  static_cast<unsigned long long>(r.rdi), static_cast<unsigned long long>(r.rsi));
        }
        restore_args();
        r.rax = static_cast<uint64_t>(e.ret);
        if (!set_regs(pid, r)) diverge("cannot set the registers");
        return;
      case ReplayMode::kCloneThread: {
        // The program must see the recorded thread id: as clone's result, and
        // where clone wrote the id into memory (glibc keeps it in the thread
        // descriptor and uses it in locks).
        if (got <= 0) {
          diverge(strprintf("clone returned %lld, the recording had %lld", static_cast<long long>(got),
                            static_cast<long long>(e.ret)));
          return;
        }
        // fork and vfork take no flags; a child process's CLONE_CHILD_SETTID
        // points into its own memory and was handled in on_clone().
        uint64_t flags = e.nr == SYS_clone ? e.args[0] : 0;
        uint32_t rec_child = static_cast<uint32_t>(e.ret);
        if (flags & CLONE_PARENT_SETTID) mem.write(e.args[2], &rec_child, sizeof rec_child);
        if ((flags & CLONE_CHILD_SETTID) && (flags & CLONE_VM)) mem.write(e.args[3], &rec_child, sizeof rec_child);
        restore_args();  // a vfork was made as a plain clone
        r.rax = static_cast<uint64_t>(e.ret);
        if (!set_regs(pid, r)) diverge("cannot set the registers");
        return;
      }
      case ReplayMode::kMmap:
      case ReplayMode::kMremap:
        if (got != e.ret) {
          diverge(strprintf("%s returned 0x%llx, the recording had 0x%llx", syscall_name(e.nr).c_str(),
                            static_cast<unsigned long long>(got), static_cast<unsigned long long>(e.ret)));
          return;
        }
        restore_args();
        if (!set_regs(pid, r)) diverge("cannot set the registers");
        if (st.pending_mode == ReplayMode::kMmap) fill_mapping(e);
        return;
      default:
        if (e.nr == SYS_rt_sigreturn) return;
        if (got != e.ret) {
          diverge(strprintf("%s returned %lld, the recording had %lld", syscall_name(e.nr).c_str(),
                            static_cast<long long>(got), static_cast<long long>(e.ret)));
        }
        return;
    }
  }

  void on_exec() {
    st.launched = true;
    mem_proc = cur_proc;
    if (!mem.open(pid)) {
      diverge("cannot open the program's memory");
      return;
    }
    const Event* e = peek();
    if (!e || e->kind != EventKind::kExec) {
      diverge("the program exec'd, but the recording has no exec here");
      return;
    }
    st.pos++;
    std::string err;
    uint64_t child_gadget = 0;
    if (patch_vdso(pid, mem, &err, cur_proc == leader ? &gadget : &child_gadget) < 0) {
      diverge("cannot patch the vDSO: " + err);
      return;
    }
    if (cur_proc != leader) proc_gadget[cur_proc] = child_gadget;
    vm_shared.erase(cur_proc);  // a vfork child has its own memory now
    cur_ks = ThreadKernelState{};  // exec clears both
    if (const Blob* b = e->find_blob(BlobTag::kAtRandom)) {
      auto auxv = read_auxv(pid);
      auto it = auxv.find(AT_RANDOM);
      if (it == auxv.end() || it->second != b->key) {
        diverge("the program's startup stack is laid out differently than in the recording");
        return;
      }
      mem.write(b->key, b->data.data(), b->data.size());
    }
  }

  int on_signal(int sig) {
    siginfo_t si{};
    if (ptrace(PTRACE_GETSIGINFO, pid, nullptr, &si) != 0) return 0;  // group-stop
    if (st.inject_pending && sig == st.inject_pending) {
      st.inject_pending = 0;
      if (const Event* e = peek()) set_siginfo(*e);
      preload_flush(st.pos);
      st.pos++;
      stats.signals++;
      return deliver_or_die(sig);
    }
    if (sig == kTicksInterruptSignal && si.si_code > 0 && si.si_code <= 6) return 0;  // stray interrupt
    user_regs_struct r{};
    if (!get_regs(pid, &r)) {
      diverge("cannot read the registers");
      return 0;
    }
    if (sig == SIGSEGV && si.si_code == SI_KERNEL) {
      unsigned char insn[3] = {};
      if (mem.read(r.rip, insn, 2)) {
        bool is_rdtsc = insn[0] == 0x0f && insn[1] == 0x31;
        bool is_rdtscp = insn[0] == 0x0f && insn[1] == 0x01 && mem.read(r.rip + 2, insn + 2, 1) &&
                         insn[2] == 0xf9;
        if (is_rdtsc || is_rdtscp) {
          const Event* e = peek();
          if (!e || e->kind != EventKind::kRdtsc) {
            diverge("the program read the clock (rdtsc), the recording has " +
                    (e ? format_event(*e) : std::string("nothing more")) + " here");
            return 0;
          }
          if (!check_position(*e, r.rip, "this clock read")) return 0;
          preload_flush(st.pos);
          st.pos++;
          r.rax = e->tsc & 0xffffffffu;
          r.rdx = e->tsc >> 32;
          if (is_rdtscp) r.rcx = e->tsc_aux;
          r.rip += is_rdtscp ? 3 : 2;
          if (!set_regs(pid, r)) diverge("cannot set the registers");
          stats.clock_reads++;
          return 0;
        }
      }
    }
    const Event* e = peek();
    // The kernel's own SIGCHLD (a child process of the program changed state,
    // or one of our checkpoints did) arrives whenever the replay's child does
    // something, not when the recording had it. The recorded one is delivered
    // by us at its recorded moment, so the kernel's is dropped.
    if (sig == SIGCHLD && si.si_code >= CLD_EXITED && si.si_code <= CLD_CONTINUED) return 0;
    if (sig == SIGCHLD && (!e || e->kind != EventKind::kSignal || e->signo != SIGCHLD)) return 0;
    if (!e || e->kind != EventKind::kSignal || e->signo != sig) {
      diverge("the program received " + signal_name(sig) + ", the recording has " +
              (e ? format_event(*e) : std::string("nothing more")) + " here");
      return 0;
    }
    if (!check_position(*e, r.rip, signal_name(sig).c_str())) return 0;
    preload_flush(st.pos);
    st.pos++;
    stats.signals++;
    return deliver_or_die(sig);
  }

  void on_exit(int status) {
    end_ticks = ticks_base + (counter.valid() ? counter.read() : 0);
    exited = true;
    exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    mem.close();
    if (group_exiting) {
      // Every thread ended together; the recording lists their exits in the
      // order it saw them, which need not match ours. The process's own
      // status is the last one.
      size_t first = st.pos;
      while (st.pos < ev.size() && ev[st.pos].kind == EventKind::kExit) st.pos++;
      if (st.pos == first) diverge("the program ended, but the recording continues");
      return;
    }
    const Event* e = peek();
    if (!e || e->kind != EventKind::kExit) {
      diverge("the program ended, but the recording continues with " +
              (e ? format_event(*e) : std::string("nothing")));
      return;
    }
    st.pos++;
    if (e->wait_status != status) {
      Event got;
      got.kind = EventKind::kExit;
      got.wait_status = status;
      diverge("the program " + format_event(got) + ", the recording " + format_event(*e));
    }
  }

  // Just after consuming a signal for the current thread: if the recording
  // has this thread's child process die of it right here, deliver it, reap
  // the process's threads, consume their exits and hand over to the thread of
  // the next event (the replay goes on: only the first process's end ends
  // it). Returns the signal to deliver when resuming: `sig`, or after a hand
  // over, the next thread's own.
  int deliver_or_die(int sig) {
    if (cur_proc == leader) return sig;
    const Event* x = peek();
    if (!x || x->kind != EventKind::kExit || !WIFSIGNALED(x->wait_status) || WTERMSIG(x->wait_status) != sig) {
      return sig;
    }
    std::vector<std::pair<uint32_t, pid_t>> dying{{cur_tid, pid}};
    for (const auto& [rec, p] : parked) {
      if (p.proc == cur_proc) dying.push_back({rec, p.pid});
    }
    std::set<uint32_t> recs;
    for (const auto& d : dying) recs.insert(d.first);
    if (!recs.count(x->tid)) return sig;
    if (ptrace(PTRACE_CONT, pid, nullptr, reinterpret_cast<void*>(static_cast<long>(sig))) != 0) {
      diverge(strprintf("cannot deliver %s: %s", signal_name(sig).c_str(), strerror(errno)));
      return 0;
    }
    for (const auto& [rec, t] : dying) {
      int s = 0;
      while (waitpid(t, &s, __WALL) == t && !(WIFEXITED(s) || WIFSIGNALED(s))) {
        ptrace(PTRACE_CONT, t, nullptr, nullptr);
      }
    }
    while (const Event* y = peek()) {
      if (y->kind != EventKind::kExit || !recs.count(y->tid)) break;
      st.pos++;
    }
    for (const auto& d : dying) {
      if (d.first != cur_tid) parked.erase(d.first);
    }
    forget_process(cur_proc);
    drop_current_and_switch();
    return deliver;
  }

  void forget_process(pid_t proc) {
    vm_shared.erase(proc);
    proc_gadget.erase(proc);
  }

  // The recording has a parked thread end here (killed by another thread or
  // process, which the replay did for real): it must be dead or dying.
  bool reap_parked(uint32_t rec) {
    auto it = parked.find(rec);
    if (it == parked.end()) return false;
    pid_t t = it->second.pid;
    for (int i = 0; i < 2000; ++i) {
      int s = 0;
      pid_t w = waitpid(t, &s, __WALL | WNOHANG);
      if (w == t && (WIFEXITED(s) || WIFSIGNALED(s))) {
        pid_t proc = it->second.proc;
        parked.erase(it);
        bool others = proc == cur_proc;
        for (const auto& [r, p] : parked) others = others || p.proc == proc;
        if (!others) forget_process(proc);
        return true;
      }
      if (w == t && WIFSTOPPED(s)) ptrace(PTRACE_CONT, t, nullptr, nullptr);
      if (w < 0 && errno == ECHILD) {  // already reaped: it is gone
        pid_t proc = it->second.proc;
        parked.erase(it);
        bool others = proc == cur_proc;
        for (const auto& [r, p] : parked) others = others || p.proc == proc;
        if (!others) forget_process(proc);
        return true;
      }
      if (w < 0) break;
      usleep(1000);
    }
    std::string state;
    {
      std::ifstream f(strprintf("/proc/%d/status", t));
      std::string line;
      while (std::getline(f, line)) {
        if (line.rfind("State:", 0) == 0 || line.rfind("SigPnd:", 0) == 0 || line.rfind("ShdPnd:", 0) == 0) {
          state += " " + line;
        }
      }
    }
    diverge(strprintf("the recording has thread %u ending here, but it is still running (%d:%s)", rec, t,
                      state.c_str()));
    return false;
  }

  // About to let the current thread run freely: if its next events are
  // buffered calls, write their answers into its buffer and point its
  // untraced `syscall` at the replay stub. The last call fed is the one
  // before the event the run must stop for: `feed_limit` (a target), or an
  // asynchronous signal or time-slice switch right after the calls (they are
  // landed on from the last call's stop).
  void feed_start() {
    if (!use_feed || feed.active || !watches.empty() || exited || diverged) return;
    const Event* e = peek();
    if (!e || e->kind != EventKind::kSyscall || !e->buffered || e->tid != cur_tid) return;
    size_t first = st.pos;
    uint64_t buf = feed_buf[first], stub = feed_stub[first];
    if (!buf || !stub) return;
    uint64_t insn = e->rip - 2;
    int64_t rel = static_cast<int64_t>(stub) - static_cast<int64_t>(insn + 2);
    if (rel < -128 || rel > 127) return;
    size_t end = first;
    while (end < ev.size() && ev[end].kind == EventKind::kSyscall && ev[end].buffered && ev[end].tid == cur_tid) ++end;
    size_t limit = end;
    if (end < ev.size()) {
      const Event& after = ev[end];
      bool landed = (after.kind == EventKind::kSignal && !natural[end]) ||
                    (after.kind == EventKind::kSwitch && after.switch_reason == kSwitchPreempted);
      if (landed) limit = end - 1;
    }
    if (feed_limit != kNoEvent) limit = std::min(limit, std::max(feed_limit, first));
    // Answer records, then one that sends the next call to the stop pad.
    std::string area;
    std::vector<uint64_t> at;
    uint64_t base = buf + kFeedArea;
    auto put = [&](uint64_t v) { area.append(reinterpret_cast<const char*>(&v), 8); };
    size_t n = 0;
    for (size_t i = first; i < limit; ++i, ++n) {
      const Event& x = ev[i];
      const Blob* w[2] = {nullptr, nullptr};
      int k = 0;
      bool fits = true;
      for (const Blob& b : x.blobs) {
        if (b.tag != BlobTag::kMemWrite) continue;
        if (k == 2) fits = false;
        if (k < 2) w[k++] = &b;
      }
      uint64_t len1 = w[0] ? w[0]->data.size() : 0, len2 = w[1] ? w[1]->data.size() : 0;
      uint64_t size = 56 + len1 + len2;
      if (!fits || area.size() + size + 56 > kFeedSize) break;
      at.push_back(base + area.size());
      put(static_cast<uint64_t>(x.ret));
      put(w[0] ? w[0]->key : 0);
      put(len1);
      put(w[1] ? w[1]->key : 0);
      put(len2);
      put(base + area.size() + 16 + len1 + len2);  // next: right after this record's bytes
      put(x.rip);                                  // back to td_raw_syscall_ret
      if (w[0]) area += w[0]->data;
      if (w[1]) area += w[1]->data;
    }
    if (n < 2) return;  // not worth it
    size_t stop_at = first + n;
    uint64_t sentinel = base + area.size();
    at.push_back(sentinel);
    uint64_t next_nr = stop_at < ev.size() && ev[stop_at].kind == EventKind::kSyscall ? ev[stop_at].nr : ~0ull;
    put(next_nr);  // rax for the call made for real
    put(0);
    put(0);
    put(0);
    put(0);
    put(sentinel);
    put(stub - 1);  // td_replay_stop
    const unsigned char jmp[2] = {0xeb, static_cast<unsigned char>(static_cast<int8_t>(rel))};
    if (!mem.write(base, area.data(), area.size()) || !mem.write(buf + 16, &base, sizeof base) ||
        !mem.write(insn, jmp, sizeof jmp)) {
      mem.write(insn, "\x0f\x05", 2);
      return;
    }
    feed.active = true;
    feed.buf = buf;
    feed.insn = insn;
    feed.stop = stub - 1;
    feed.first = first;
    feed.index.clear();
    for (size_t i = 0; i < at.size(); ++i) feed.index[at[i]] = i;
  }

  // The fed thread stopped: count the answers it took (they are its events),
  // and put the `syscall` back. If it reached the stop pad, the call after the
  // fed ones is made the ordinary way: the thread goes back before the
  // `syscall` and runs to that call's entry, which becomes the stop `*s`.
  void feed_sync(int* s) {
    if (!feed.active) return;
    feed.active = false;
    uint64_t cur = 0;
    mem.read(feed.buf + 16, &cur, sizeof cur);
    mem.write(feed.insn, "\x0f\x05", 2);
    auto it = feed.index.find(cur);
    if (it == feed.index.end()) {
      diverge("the program took in-process answers in a way the recording does not have");
      return;
    }
    st.pos = feed.first + it->second;
    stats.emulated += it->second;
    if (!WIFSTOPPED(*s) || WSTOPSIG(*s) != SIGTRAP) return;
    user_regs_struct r{};
    if (!get_regs(pid, &r) || r.rip != feed.stop + 1) return;
    r.rip = feed.insn;  // rax holds the call's number (the stop record's result)
    if (!set_regs(pid, r) || !resume_raw(PTRACE_SYSCALL, 0)) return;
    while (waitpid(pid, s, __WALL) < 0 && errno == EINTR) {
    }
  }

  // Event `idx` is where the recorder emptied a preload buffer: do the same.
  void preload_flush(size_t idx) {
    if (idx >= flush_at.size() || !flush_at[idx]) return;
    uint64_t zero = 0;  // count and used
    if (!mem.write(flush_at[idx], &zero, sizeof zero)) diverge("cannot empty the preload's buffer");
  }

  void apply_mem_writes(const Event& e) {
    for (const Blob& b : e.blobs) {
      if (b.tag != BlobTag::kMemWrite) continue;
      if (!mem.write(b.key, b.data.data(), b.data.size())) {
        diverge(strprintf("cannot write %zu recorded bytes at 0x%llx", b.data.size(),
                          static_cast<unsigned long long>(b.key)));
        return;
      }
    }
  }

  void fill_mapping(const Event& e) {
    const Blob* b = e.find_blob(BlobTag::kMappedFile);
    if (!b) return;
    std::string path = opt.trace_dir + "/files/" + b->data;
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      diverge("the saved copy of a mapped file is missing: " + path);
      return;
    }
    struct stat sb {};
    fstat(fd, &sb);
    uint64_t file_size = static_cast<uint64_t>(sb.st_size);
    uint64_t offset = b->key;
    uint64_t len = offset < file_size ? std::min<uint64_t>(e.args[1], file_size - offset) : 0;
    std::vector<char> buf(1 << 20);
    for (uint64_t done = 0; done < len;) {
      size_t chunk = static_cast<size_t>(std::min<uint64_t>(buf.size(), len - done));
      ssize_t n = pread64(fd, buf.data(), chunk, static_cast<off64_t>(offset + done));
      if (n <= 0 || !mem.write(static_cast<uint64_t>(e.ret) + done, buf.data(), static_cast<size_t>(n))) {
        diverge("cannot fill a file mapping from " + path);
        break;
      }
      done += static_cast<uint64_t>(n);
    }
    ::close(fd);
  }

  // Shows what the recorded program wrote to its terminal (its original
  // stdout or stderr: the recorder marks those writes, whatever the fd; a
  // child's fd 1 may be a pipe).
  void echo_output(size_t idx, const Event& e) {
    if (!opt.on_output || e.ret <= 0) return;
    const Blob* to = e.find_blob(BlobTag::kEcho);
    if (!to) return;
    int fd = static_cast<int>(to->key);
    auto out = [&](uint64_t addr, uint64_t len) {
      std::vector<char> buf(static_cast<size_t>(std::min<uint64_t>(len, 1 << 20)));
      while (len > 0) {
        size_t chunk = static_cast<size_t>(std::min<uint64_t>(len, buf.size()));
        if (!mem.read(addr, buf.data(), chunk)) return;
        opt.on_output(idx, fd, buf.data(), chunk);
        addr += chunk;
        len -= chunk;
      }
    };
    uint64_t total = static_cast<uint64_t>(e.ret);
    if (e.nr == SYS_write || e.nr == SYS_pwrite64) {
      out(e.args[1], total);
    } else if (e.nr == SYS_writev || e.nr == SYS_pwritev) {
      uint64_t count = std::min<uint64_t>(e.args[2], 1024);
      std::vector<iovec> iov(static_cast<size_t>(count));
      if (!count || !mem.read(e.args[1], iov.data(), iov.size() * sizeof(iovec))) return;
      for (const iovec& v : iov) {
        if (!total) break;
        uint64_t n = std::min<uint64_t>(total, v.iov_len);
        out(reinterpret_cast<uint64_t>(v.iov_base), n);
        total -= n;
      }
    }
  }

  // ------------------------------------------------------ checkpoints

  // Makes the stopped process `p` fork, by pointing it at a `syscall`
  // instruction with rax = SYS_clone, flags CLONE_PARENT | SIGCHLD. That is a
  // fork whose child belongs to tapedeck rather than to `p`, so nothing in
  // the program ever gets a SIGCHLD from our copies. Afterwards `p` gets
  // `p_regs` back and the child, stopped at its first SIGSTOP, gets
  // `child_regs`.
  std::string inject_error;

  pid_t inject_fork(pid_t p, const user_regs_struct& p_regs, const user_regs_struct& child_regs, uint64_t via = 0) {
    return inject_clone(p, p_regs, child_regs, CLONE_PARENT | SIGCHLD, 0, via ? via : gadget);
  }

  // A new thread in the stopped thread `p`'s process (CLONE_THREAD), with
  // registers `child_regs` and, if `ctid`, the address the kernel clears and
  // wakes when the thread ends (what pthread_join waits on).
  pid_t inject_thread(pid_t p, const user_regs_struct& p_regs, const user_regs_struct& child_regs, uint64_t ctid,
                      uint64_t via) {
    uint64_t flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
    if (ctid) flags |= CLONE_CHILD_CLEARTID;
    return inject_clone(p, p_regs, child_regs, flags, ctid, via);
  }

  // Makes the stopped thread `p` run one system call at the `syscall`
  // instruction `via` and returns its result; `p` then gets `back` as its
  // registers. `p` must not be at a system call entry.
  bool inject_syscall(pid_t p, const user_regs_struct& back, uint64_t via, long nr, uint64_t a0, uint64_t a1,
                      int64_t* result = nullptr) {
    user_regs_struct r = back;
    r.rip = via;
    r.rax = static_cast<uint64_t>(nr);
    r.rdi = a0;
    r.rsi = a1;
    r.orig_rax = ~0ull;
    int s = 0;
    if (!set_regs(p, r)) return false;
    for (int stops = 0; stops < 2;) {  // its entry, then its exit
      if (ptrace(PTRACE_SYSCALL, p, nullptr, nullptr) != 0 || waitpid(p, &s, __WALL) != p || !WIFSTOPPED(s)) {
        return false;
      }
      if (WSTOPSIG(s) == kSyscallStopSig) ++stops;
    }
    user_regs_struct out{};
    get_regs(p, &out);
    if (result) *result = static_cast<int64_t>(out.rax);
    return set_regs(p, back);
  }

  pid_t inject_clone(pid_t p, const user_regs_struct& p_regs, const user_regs_struct& child_regs, uint64_t flags,
                     uint64_t ctid, uint64_t via) {
    const int want_event = (flags & CLONE_THREAD) ? PTRACE_EVENT_CLONE : PTRACE_EVENT_FORK;
    user_regs_struct r = p_regs;
    r.rip = via;
    r.rax = SYS_clone;
    r.rdi = flags;
    r.rsi = 0;     // same stack (a new thread gets its own registers before it runs)
    r.rdx = 0;     // parent_tid
    r.r10 = ctid;  // child_tid
    r.r8 = 0;      // tls (a new thread gets fs_base with its registers)
    r.orig_rax = ~0ull;  // not inside a system call: no restart logic
    int s = 0;
    unsigned long child = 0;
    auto fail = [&](const char* step) {
      inject_error = strprintf("%s (pid %d, status 0x%x: %s)", step, p, s, describe_stop(s).c_str());
      return -1;
    };
    // Waits for `p`'s next stop, letting any stray signal (a SIGCHLD from an
    // older copy) pass without delivering it.
    auto wait_p = [&]() {
      for (int i = 0; i < 16; ++i) {
        if (waitpid(p, &s, __WALL) != p || !WIFSTOPPED(s)) return false;
        int sig = WSTOPSIG(s);
        if (sig == kSyscallStopSig || (sig == SIGTRAP && (s >> 16) != 0)) return true;
        if (ptrace(PTRACE_SYSCALL, p, nullptr, nullptr) != 0) return false;
      }
      return false;
    };
    if (!set_regs(p, r)) return fail("setting registers");
    if (ptrace(PTRACE_SYSCALL, p, nullptr, nullptr) != 0 || !wait_p() || WSTOPSIG(s) != kSyscallStopSig) {
      return fail("waiting for the fork's entry");
    }
    if (ptrace(PTRACE_SYSCALL, p, nullptr, nullptr) != 0 || !wait_p() || (s >> 8) != (SIGTRAP | (want_event << 8))) {
      return fail("waiting for the fork event");
    }
    ptrace(PTRACE_GETEVENTMSG, p, nullptr, &child);
    if (ptrace(PTRACE_SYSCALL, p, nullptr, nullptr) != 0 || !wait_p() || WSTOPSIG(s) != kSyscallStopSig) {
      return fail("waiting for the fork's exit");
    }
    set_regs(p, p_regs);
    pid_t c = static_cast<pid_t>(child);
    if (waitpid(c, &s, __WALL) != c || !WIFSTOPPED(s)) return fail("waiting for the child");
    set_regs(c, child_regs);
    return c;
  }

  void maybe_checkpoint() {
    if (!reverse_ok || cp_frozen || exited || diverged) return;
    if (!checkpoints.empty() && st.pos < last_cp_event + opt.checkpoint_every) return;
    if (const Event* e = peek(); e && e->kind == EventKind::kSignal) return;
    // Every other thread must be somewhere its registers fully describe: at a
    // stop already dealt with, or at the entry of a call it has yet to make
    // (it is recreated to make the call again). A vfork child still shares
    // its parent's memory, which separate copies cannot.
    if (!vm_shared.empty()) return;
    static const bool single_only = env_flag("TAPEDECK_SINGLE_THREAD_CHECKPOINTS");
    if (single_only && !parked.empty()) return;
    for (const auto& [rec, p] : parked) {
      if (p.pending != kNoEvent || p.deliver != 0 || p.inject_pending != 0) return;
      if (!p.handled && p.stop != StopKind::kSyscallEntry) return;
      if (signals_pending(p.pid)) return;
    }
    if (!parked.empty() && signals_pending(pid)) return;
    take_checkpoint();
  }

  void kill_checkpoint(const Checkpoint& c) {
    kill_process(c.pid);
    for (const CpProc& q : c.procs) kill_process(q.frozen);
  }

  // Makes a frozen copy of the process of a parked thread stopped at the
  // entry of a call it has yet to make (the injected fork needs a thread that
  // is not inside a call). The thread steps back out of the call, the copy is
  // made set to make the call again, and the thread then makes it again
  // itself: it ends at an identical entry stop, so the replay cannot tell.
  // Signals are blocked for that moment, so one pending cannot slip in before
  // the call. Returns the copy, or -1.
  pid_t fork_at_entry(Parked& p, const user_regs_struct& again, uint64_t via) {
    user_regs_struct r{};
    if (!get_regs(p.pid, &r)) return -1;
    r.orig_rax = ~0ull;  // skip the call (a PTRACE_SYSEMU entry is skipped anyway)
    int s = 0;
    if (!set_regs(p.pid, r) || ptrace(PTRACE_SYSCALL, p.pid, nullptr, nullptr) != 0 ||
        waitpid(p.pid, &s, __WALL) != p.pid || !WIFSTOPPED(s) || WSTOPSIG(s) != kSyscallStopSig) {
      return -1;
    }
    pid_t copy = inject_fork(p.pid, again, again, via);
    uint64_t mask = 0;
    if (ptrace(PTRACE_GETSIGMASK, p.pid, reinterpret_cast<void*>(sizeof mask), &mask) != 0 ||
        !set_regs(p.pid, again) || !reenter(p.pid, p.emu_entry, mask, &p.info)) {
      diverge("cannot put a thread back at its system call after a checkpoint");
      if (copy > 0) kill_process(copy);
      return -1;
    }
    return copy;
  }

  // The stopped thread `t`, its registers set to make a call again (on the
  // `syscall` instruction, rax = its number), makes it: it ends at the call's
  // entry stop, under PTRACE_SYSEMU if `emu`. Signals are blocked meanwhile,
  // so one pending cannot come first; `mask` is its signal mask afterwards.
  bool reenter(pid_t t, bool emu, uint64_t mask, SyscallInfo* out) {
    uint64_t all = ~0ull;
    int s = 0;
    if (ptrace(PTRACE_SETSIGMASK, t, reinterpret_cast<void*>(sizeof all), &all) != 0 ||
        ptrace(emu ? PTRACE_SYSEMU : PTRACE_SYSCALL, t, nullptr, nullptr) != 0 || waitpid(t, &s, __WALL) != t ||
        !WIFSTOPPED(s) || WSTOPSIG(s) != kSyscallStopSig ||
        ptrace(PTRACE_SETSIGMASK, t, reinterpret_cast<void*>(sizeof mask), &mask) != 0) {
      return false;
    }
    return get_syscall_info(t, out);
  }

  // Signals pending for any thread of the program, other than the kernel's
  // SIGCHLD (which the replay drops). A fork does not copy them. Also true if
  // the thread is not sitting in a ptrace stop (killed meanwhile, say): it
  // cannot be copied, and probing it would collect its exit status.
  bool signals_pending(pid_t tid) const {
    std::ifstream f(strprintf("/proc/%d/status", tid));
    std::string line;
    bool traced_stop = false;
    while (std::getline(f, line)) {
      if (line.rfind("State:", 0) == 0) traced_stop = line.find("t (tracing stop)") != std::string::npos;
      if (line.rfind("SigPnd:", 0) == 0 || line.rfind("ShdPnd:", 0) == 0) {
        uint64_t bits = strtoull(line.c_str() + 7, nullptr, 16);
        bits &= ~(1ull << (SIGCHLD - 1));
        if (bits) return true;
      }
    }
    return !traced_stop;
  }

  void take_checkpoint() {
    if (!settle()) return;
    user_regs_struct r{};
    if (!get_regs(pid, &r)) return;
    Moment m = moment();
    pid_t c = inject_fork(pid, r, r, gadget_of(cur_proc));
    if (c < 0) {
      warn("could not take a checkpoint; going backwards is off");
      reverse_ok = false;
      return;
    }
    Checkpoint cp{c, st, m, {}, {}, true, 0, {}};
    cp.cur_is_leader = cur_proc == leader;
    cp.cur_gadget = gadget_of(cur_proc);
    cp.cur_ks = cur_ks;
    std::map<pid_t, int> proc_index;  // live process -> index in cp.procs
    bool ok = true;
    static const bool debug = env_flag("TAPEDECK_DEBUG_CHECKPOINTS");
    if (debug) {
      fprintf(stderr, "checkpoint at event %zu (thread %u, process %d), %zu parked:", st.pos, cur_tid, cur_proc,
              parked.size());
      for (const auto& [rec, p] : parked) {
        fprintf(stderr, " %u[proc %d stop %d handled %d]", rec, p.proc, static_cast<int>(p.stop), p.handled ? 1 : 0);
      }
      fprintf(stderr, "\n");
    }
    for (auto& [rec, p] : parked) {
      CpThread t;
      t.rec = rec;
      t.ks = p.ks;
      t.ticks = p.ticks_base + (p.counter.valid() ? p.counter.read() : 0);
      if (p.proc != cur_proc && !proc_index.count(p.proc)) {
        // The first thread seen of another process carries its copy.
        CpProc q;
        q.carrier = rec;
        q.gadget = gadget_of(p.proc);
        q.leader = p.proc == leader;
        if (!get_regs(p.pid, &q.carrier_regs)) {
          ok = false;
          break;
        }
        if (!p.handled) {  // at the entry of a call it has yet to make
          q.carrier_regs.rip -= 2;
          q.carrier_regs.rax = q.carrier_regs.orig_rax;
          q.carrier_regs.orig_rax = ~0ull;
          q.frozen = fork_at_entry(p, q.carrier_regs, q.gadget);
        } else {
          q.frozen = inject_fork(p.pid, q.carrier_regs, q.carrier_regs, q.gadget);
        }
        if (q.frozen < 0) {
          ok = false;
          break;
        }
        proc_index[p.proc] = static_cast<int>(cp.procs.size());
        cp.procs.push_back(q);
      }
      t.proc = p.proc == cur_proc ? -1 : proc_index[p.proc];
      if (!get_regs(p.pid, &t.regs)) {
        ok = false;
        break;
      }
      if (!p.handled && p.stop == StopKind::kSyscallEntry) {
        t.regs.rip -= 2;  // recreated to make the call again
        t.regs.rax = t.regs.orig_rax;
        t.at_entry = true;
        t.emu = p.emu_entry;
      }
      t.regs.orig_rax = ~0ull;
      if (ptrace(PTRACE_GETSIGMASK, p.pid, reinterpret_cast<void*>(sizeof t.sigmask), &t.sigmask) != 0) {
        ok = false;
        break;
      }
      cp.threads.push_back(t);
    }
    if (!ok) {
      kill_checkpoint(cp);  // try again at a later event
      return;
    }
    checkpoints.push_back(cp);
    last_cp_event = st.pos;
    if (checkpoints.size() > kMaxCheckpoints) {
      // Keep the first and the newest, drop every second one in between.
      std::vector<Checkpoint> kept;
      for (size_t i = 0; i < checkpoints.size(); ++i) {
        if (i == 0 || i + 1 == checkpoints.size() || i % 2 == 0) {
          kept.push_back(checkpoints[i]);
        } else {
          kill_checkpoint(checkpoints[i]);
        }
      }
      checkpoints.swap(kept);
    }
  }

  // Puts a thread's kernel state back (fork and the injected clone do not
  // carry it): its robust futex list and the address cleared when it ends.
  bool restore_kernel_state(pid_t t, const user_regs_struct& regs, uint64_t via, const ThreadKernelState& ks,
                            bool clear_tid_too) {
    if (ks.robust_head && !inject_syscall(t, regs, via, SYS_set_robust_list, ks.robust_head, ks.robust_len)) {
      return false;
    }
    if (clear_tid_too && ks.clear_tid && !inject_syscall(t, regs, via, SYS_set_tid_address, ks.clear_tid, 0)) {
      return false;
    }
    return true;
  }

  // Makes fresh copies of checkpoint `ci` the program: a copy of each frozen
  // process, every other thread recreated inside its process's copy.
  bool restore(size_t ci) {
    const Checkpoint cp = checkpoints[ci];
    pid_t c = inject_fork(cp.pid, cp.moment.regs, cp.moment.regs, cp.cur_gadget);
    if (c < 0) {
      diverge("cannot restore a checkpoint: " + inject_error);
      return false;
    }
    kill_active();
    std::vector<pid_t> copies;
    for (const CpProc& q : cp.procs) {
      pid_t n = inject_fork(q.frozen, q.carrier_regs, q.carrier_regs, q.gadget);
      if (n < 0) {
        diverge("cannot restore a checkpoint: " + inject_error);
        return false;
      }
      copies.push_back(n);
    }
    counter = TicksCounter();
    pid = c;
    cur_proc = c;
    mem_proc = c;
    cur_tid = cp.moment.tid;
    cur_ks = cp.cur_ks;
    leader = c;
    proc_gadget[c] = cp.cur_gadget;
    for (size_t i = 0; i < cp.procs.size(); ++i) {
      if (cp.procs[i].leader) leader = copies[i];
      proc_gadget[copies[i]] = cp.procs[i].gadget;
    }
    group_exiting = false;
    exited = false;
    diverged = false;
    divergence.clear();
    if (!mem.open(pid)) {
      diverge("cannot open the program's memory");
      return false;
    }
    if (!restore_kernel_state(c, cp.moment.regs, cp.cur_gadget, cp.cur_ks, true)) {
      diverge("cannot restore a thread's kernel state");
      return false;
    }
    for (const CpThread& t : cp.threads) {
      bool in_cur = t.proc < 0;
      pid_t host = in_cur ? c : copies[static_cast<size_t>(t.proc)];
      const user_regs_struct& host_regs = in_cur ? cp.moment.regs : cp.procs[static_cast<size_t>(t.proc)].carrier_regs;
      uint64_t via = in_cur ? cp.cur_gadget : cp.procs[static_cast<size_t>(t.proc)].gadget;
      bool carrier = !in_cur && cp.procs[static_cast<size_t>(t.proc)].carrier == t.rec;
      pid_t tid = carrier ? host : inject_thread(host, host_regs, t.regs, t.ks.clear_tid, via);
      if (tid < 0) {
        diverge("cannot recreate a thread: " + inject_error);
        return false;
      }
      uint64_t mask = t.sigmask;
      if (ptrace(PTRACE_SETSIGMASK, tid, reinterpret_cast<void*>(sizeof mask), &mask) != 0 ||
          !restore_kernel_state(tid, t.regs, via, t.ks, carrier)) {
        diverge("cannot restore a thread's kernel state");
        return false;
      }
      Parked p;
      p.pid = tid;
      p.proc = host;
      p.stop = StopKind::kSignal;
      p.handled = true;
      p.ks = t.ks;
      if (t.at_entry) {
        // Back at the call's entry stop, exactly as the thread was parked.
        if (!reenter(tid, t.emu, t.sigmask, &p.info)) {
          diverge("cannot put a recreated thread back at its system call");
          return false;
        }
        p.stop = StopKind::kSyscallEntry;
        p.handled = false;
        p.emu_entry = t.emu;
      }
      p.ticks_base = t.ticks;
      if (ticks_checked) p.counter.open(tid, ticks_config, /*enable_on_exec=*/false);
      parked[t.rec] = std::move(p);
    }
    ticks_base = cp.moment.ticks;
    if (ticks_checked) counter.open(pid, ticks_config, /*enable_on_exec=*/false);
    st = cp.state;
    mark_trap_stop();
    emu_entry = false;
    last_resume_emu = false;
    return true;
  }

  int checkpoint_before(const Moment& m, bool or_equal) const {
    for (size_t i = checkpoints.size(); i-- > 0;) {
      if (before(checkpoints[i].moment, m) || (or_equal && same_moment(checkpoints[i].moment, m))) {
        return static_cast<int>(i);
      }
    }
    return -1;
  }

  // ------------------------------------------------------ moving

  // Runs forward to exactly moment `m`. With `hits`, user breakpoints and
  // watchpoints met before `m` are recorded in order.
  bool run_to_moment(const Moment& m, std::vector<Hit>* hits) {
    BpMode mode = hits ? BpMode::kCollect : BpMode::kIgnore;
    struct Target {
      size_t& at;
      Target(size_t& a, size_t i) : at(a) { at = i; }
      ~Target() { at = kNoEvent; }
    } target(moment_event, m.at_end ? kNoEvent : m.event);
    for (int guard = 0; guard < 100000000; ++guard) {
      if (diverged) return false;
      if (exited) return m.at_end;
      if (!handled && !consumes_event()) {
        handle();  // finish an exit stop first
        continue;
      }
      Moment cur = moment();
      if (same_moment(cur, m)) return true;
      if (before(m, cur)) {
        diverge("went past the target moment");
        return false;
      }
      if (!handled) {
        // An event stop that is not the target (a clock read, a signal, a
        // system call entry): replay it, then look again before running on,
        // because the target may lie in the code right after it.
        handle();
        continue;
      }
      if (!m.at_end && !m.at_event && st.pos == m.event && cur_tid == m.tid && st.pending == kNoEvent &&
          stop != StopKind::kSyscallEntry && stop != StopKind::kEvent) {
        if (deliver != 0) {  // a signal about to enter its handler: the target lies beyond
          if (!step_once_into_handler()) return false;
          continue;
        }
        return land_in_code(m.ticks, m.regs, mode, hits, nullptr, nullptr);
      }
      if (mode != BpMode::kIgnore && handled && bps.count(cur.regs.rip)) {
        Stop s = step_unit();  // step off a breakpoint we are sitting on
        if (s.kind == Stop::kDiverged) return false;
        if (s.kind == Stop::kWatchpoint && hits) hits->push_back({moment(), Stop::kWatchpoint, s.addr});
        continue;
      }
      Stop bp;
      uint32_t tid_before = cur_tid;
      size_t pos_before = st.pos;
      if (!prepare(mode, hits, &bp)) {
        if (diverged) return false;
        if (exited) return m.at_end;
        continue;
      }
      // prepare() handed the CPU to another thread (a vfork wait, a time
      // slice ending): the target may lie right in that thread's stretch, so
      // look again before running on.
      if (cur_tid != tid_before || st.pos != pos_before) continue;
      int sig = deliver;
      deliver = 0;
      if (sig == 0) {
        // Feed no answer at or after the call just before the target's
        // stretch: the run must stop there for the landing to start.
        feed_limit = m.at_end ? kNoEvent : (m.event > 0 ? m.event - 1 : 0);
        feed_start();
        feed_limit = kNoEvent;
      }
      if (mode != BpMode::kIgnore) {
        insert_bps(bps);
        arm_watches();
      }
      bool ok = resume_raw(PTRACE_SYSCALL, sig);
      int s = 0;
      bool alive = ok && wait_stop(&s);
      std::set<uint64_t> was = remove_bps();
      if (mode != BpMode::kIgnore) disarm_watches();
      if (!alive) {
        if (diverged) return false;
        return exited && m.at_end;
      }
      Stop hit;
      if (mode != BpMode::kIgnore && user_trap(s, was, bps, &hit)) {
        Moment hm = moment();
        if (hits && (!same_moment(hm, m) || hit.kind == Stop::kWatchpoint)) hits->push_back({hm, hit.kind, hit.addr});
        continue;
      }
      note_stop(s);
    }
    diverge("could not reach the target moment");
    return false;
  }

  bool step_once_into_handler() {
    int sig = deliver;
    deliver = 0;
    if (!resume_raw(PTRACE_SINGLESTEP, sig)) return false;
    int s = 0;
    if (!wait_stop(&s)) return false;
    if (WSTOPSIG(s) == SIGTRAP && ((s >> 16) & 0xffff) == 0) {
      mark_trap_stop();
      return true;
    }
    note_stop(s);
    return !diverged;
  }

  // One step forward: an instruction, or the system call or event the
  // program is at. A `syscall` instruction first stops at its entry (the
  // event), and the next step completes it.
  // Runs the current thread through the rest of a system call it is in, past
  // any fork, clone or exec event stops, to the call's exit stop.
  bool complete_call() {
    for (int i = 0; i < 8; ++i) {
      if (!resume_raw(PTRACE_SYSCALL, 0)) return false;
      int s = 0;
      if (!wait_stop(&s)) return false;
      note_stop(s);
      handle();
      if (diverged || exited) return false;
      if (stop != StopKind::kEvent || st.pending == kNoEvent) return true;
    }
    return true;
  }

  Stop step_unit() {
    if (exited || diverged) return finish();
    Stop done;
    done.kind = Stop::kStep;
    if (!handled) {
      StopKind k = stop;
      uint32_t was = cur_tid;
      size_t pos0 = st.pos;
      handle();
      if (diverged || exited) return finish();
      // The recording switched threads here: that is the step. It lands at the
      // next thread's stop as it is (a run to that thread's event stops there
      // too), so stepping forwards and backwards visit the same moments.
      if (cur_tid != was) return done;
      // A hand-over that came back to this thread (the others had ended): the
      // step lands at its call's entry, still to be made.
      if (!handled && stop == StopKind::kSyscallEntry && st.pos != pos0) return done;
      if (k == StopKind::kSyscallEntry || k == StopKind::kEvent) {
        // Complete the system call (or exec): run to its exit stop. An
        // emulated call under PTRACE_SYSEMU is complete already; the step
        // ends there either way (a signal due next is the next step).
        if (stop != StopKind::kSyscallExit) return complete_call() ? done : finish();
        return done;
      }
      // A clock read, emulated, is a step. A signal the replay drops (the
      // kernel's SIGCHLD) is not: it shows up on some paths and not others.
      if (k == StopKind::kSignal && deliver == 0 && st.pos != pos0) return done;
    }
    // Inside a call made for real (stopped at its fork or exec event): the step
    // completes it.
    if (handled && st.pending != kNoEvent && !st.pending_emulated) return complete_call() ? done : finish();
    // The recording hands the CPU to another thread right here: that is the
    // step (as when running, see prepare()).
    if (const Event* e = peek(); e && handled && deliver == 0 && e->kind == EventKind::kSwitch && e->tid == cur_tid) {
      bool due = false;
      if (e->switch_reason == kSwitchVfork) {
        due = stop == StopKind::kSyscallExit && st.pending == kNoEvent;
      } else if (e->switch_reason == kSwitchPreempted) {
        user_regs_struct want{};
        Moment m = moment();
        due = signal_regs(*e, &want) && m.ticks == e->ticks && regs_match(m.regs, want);
      }
      if (due) {
        if (e->switch_reason == kSwitchPreempted) preload_flush(st.pos);
        st.pos++;
        if (!switch_to_next()) return finish();
        return diverged || exited ? finish() : done;
      }
    }
    // An asynchronous signal due right here goes in with this step.
    if (deliver == 0 && st.inject_pending == 0) {
      const Event* e = peek();
      if (e && e->kind == EventKind::kSignal && !natural[st.pos]) {
        user_regs_struct want{};
        Moment m = moment();
        if (signal_regs(*e, &want) && m.ticks == e->ticks && regs_match(m.regs, want)) {
          if (stop == StopKind::kSyscallExit) {
            // Queue it from the exit stop; it arrives as a delivery stop before any instruction runs.
            st.inject_pending = e->signo;
            if (!resume_raw(PTRACE_CONT, e->signo)) return finish();
            int s = 0;
            if (!wait_stop(&s)) return finish();
            note_stop(s);
            handle();  // the queued signal arrives: deliver it
            if (diverged) return finish();
          } else {
            set_siginfo(*e);
            st.pos++;
            stats.signals++;
            uint32_t was_tid = cur_tid;
            deliver = deliver_or_die(e->signo);
            if (cur_tid != was_tid) {  // it ended a child process: that is the step
              return diverged || exited ? finish() : done;
            }
          }
        }
      }
    }
    if (deliver != 0) {
      if (!step_once_into_handler()) return finish();
      return done;
    }
    user_regs_struct r{};
    unsigned char insn[2] = {};
    if (!get_regs(pid, &r)) return finish();
    if (mem.read(r.rip, insn, 2) && is_syscall_insn(insn)) {
      if (!resume_raw(PTRACE_SYSCALL, 0)) return finish();
      int s = 0;
      if (!wait_stop(&s)) return finish();
      note_stop(s);  // the syscall's entry: an event moment
      done.kind = Stop::kEvent;
      return diverged ? finish() : done;
    }
    if (!watches.empty()) arm_watches();
    if (!resume_raw(PTRACE_SINGLESTEP, 0)) return finish();
    int s = 0;
    bool alive = wait_stop(&s);
    if (!watches.empty() && alive) disarm_watches();
    if (!alive) return finish();
    if (WSTOPSIG(s) == SIGTRAP && ((s >> 16) & 0xffff) == 0) {
      if (!watches.empty()) {
        uint64_t dr6 = get_debugreg(pid, 6);
        set_debugreg(pid, 6, 0);
        if (dr6 & 0xf) {
          int i = __builtin_ctzll(dr6 & 0xf);
          done.kind = Stop::kWatchpoint;
          done.addr = static_cast<size_t>(i) < watches.size() ? watches[static_cast<size_t>(i)].first : 0;
        }
      }
      mark_trap_stop();
      return done;
    }
    note_stop(s);  // a clock read or a fault: an event moment
    if (stop == StopKind::kSignal) {
      siginfo_t si{};
      ptrace(PTRACE_GETSIGINFO, pid, nullptr, &si);
      bool rdtsc_fault = stop_sig == SIGSEGV && si.si_code == SI_KERNEL;
      if (!rdtsc_fault) {
        done.kind = Stop::kSignal;
        done.signo = stop_sig;
      } else {
        done.kind = Stop::kEvent;
      }
    }
    return diverged ? finish() : done;
  }

  Stop cont() {
    if (exited || diverged) return finish();
    user_regs_struct r{};
    if (handled && get_regs(pid, &r) && bps.count(r.rip)) {
      Stop s = step_unit();
      if (s.kind == Stop::kDiverged || s.kind == Stop::kEnd) return s;
      if (handled && get_regs(pid, &r) && bps.count(r.rip)) return {Stop::kBreakpoint, r.rip, 0, ""};
    }
    for (;;) {
      Stop bp;
      bp.kind = Stop::kStep;
      if (!prepare(BpMode::kStop, nullptr, &bp)) {
        if (bp.kind == Stop::kBreakpoint || bp.kind == Stop::kWatchpoint) return bp;
        return finish();
      }
      int sig = deliver;
      deliver = 0;
      if (sig == 0) feed_start();
      insert_bps(bps);
      arm_watches();
      bool ok = resume_raw(PTRACE_SYSCALL, sig);
      int s = 0;
      bool alive = ok && wait_stop(&s);
      std::set<uint64_t> was = remove_bps();
      if (alive) disarm_watches();
      if (!alive) return finish();
      Stop hit;
      if (user_trap(s, was, bps, &hit)) return hit;
      note_stop(s);
      if (diverged) return finish();
    }
  }

  Stop seek(const Moment& m) {
    if (!reverse_ok) {
      Stop s;
      s.kind = Stop::kDiverged;
      s.message = "going to another moment needs checkpoints and the hardware branch counter";
      return s;
    }
    Moment cur = moment();
    if (same_moment(cur, m)) return {Stop::kStep, 0, 0, ""};
    // No freeze here: a seek forward into new ground should leave checkpoints
    // behind. Callers that hold checkpoint indices (reverse_cont and friends)
    // freeze around their own work.
    if (before(m, cur) || !before(cur, m)) {
      int ci = checkpoint_before(m, /*or_equal=*/true);
      if (ci < 0) ci = 0;
      if (!restore(static_cast<size_t>(ci))) return finish();
    }
    if (!run_to_moment(m, nullptr)) return finish();
    return {m.at_end ? Stop::kEnd : Stop::kStep, 0, 0, ""};
  }

  Stop restart() {
    if (!reverse_ok || checkpoints.empty()) return finish();
    if (!restore(0)) return finish();
    return {Stop::kStart, 0, 0, ""};
  }

  Stop reverse_cont() {
    if (!reverse_ok) return {Stop::kDiverged, 0, 0, "going backwards needs checkpoints and the hardware branch counter"};
    if (diverged) return finish();  // from a diverged replay there is no "now" to go back from
    Moment target = moment();
    int ci = checkpoint_before(target, /*or_equal=*/false);
    if (ci < 0) return restart();
    Freeze freeze(cp_frozen);
    for (;;) {
      std::vector<Hit> hits;
      if (!restore(static_cast<size_t>(ci))) return finish();
      if (!run_to_moment(target, &hits)) return finish();
      if (!hits.empty()) {
        Hit h = hits.back();
        Stop s = seek(h.moment);
        if (s.kind == Stop::kDiverged) return s;
        Stop out{h.kind, h.addr, 0, "", 0};
        if (h.kind == Stop::kWatchpoint) {
          // The hit is reported after the writing instruction. Going
          // backwards, stop before it instead: on the instruction that writes,
          // with the old value still in memory.
          int len = 8;
          for (const auto& w : watches) {
            if (w.first == h.addr) len = w.second;
          }
          mem.read(h.addr, &out.new_value, static_cast<size_t>(len));
          Stop back = reverse_step();
          if (back.kind == Stop::kDiverged) return back;
        }
        return out;
      }
      if (ci == 0) return restart();
      target = checkpoints[static_cast<size_t>(ci)].moment;
      ci -= 1;
    }
  }

  Stop reverse_step() {
    if (!reverse_ok) return {Stop::kDiverged, 0, 0, "going backwards needs checkpoints and the hardware branch counter"};
    if (diverged) return finish();
    Moment target = moment();
    if (same_moment(checkpoints[0].moment, target)) return {Stop::kStart, 0, 0, ""};
    int ci = checkpoint_before(target, /*or_equal=*/false);
    if (ci < 0) return restart();
    Freeze freeze(cp_frozen);
    if (!restore(static_cast<size_t>(ci))) return finish();

    // Fast part: replay whole events, at full speed, up to the stop of the
    // event just before the target's stretch of code. The moment before the
    // target cannot be earlier than that stop. (An asynchronous signal has no
    // stop of its own to wait at, so in that case we step all the way.)
    if (!target.at_end && target.event >= 1) {
      size_t k = target.event - 1;
      // The last event before that with a stop of its own: thread starts and
      // exits happen inside calls, and vfork waits and time-slice switches
      // happen at points in the code.
      auto no_stop = [&](const Event& x) {
        return x.kind == EventKind::kThreadStart || x.kind == EventKind::kExit ||
               (x.kind == EventKind::kSwitch && x.switch_reason != kSwitchBlocked);
      };
      while (k > 0 && no_stop(ev[k])) --k;
      const Event& ek = ev[k];
      bool async_k = ek.kind == EventKind::kSignal && !natural[k];
      if (!async_k && ek.kind != EventKind::kExec && st.pos <= k) {
        struct Target {
          size_t& at;
          Target(size_t& a, size_t i) : at(a) { at = i; }
          ~Target() { at = kNoEvent; }
        } stop_at(stop_at_event, k);
        reached_stop_event = false;
        while (!(st.pos == k && at_next_event_stop())) {
          if (diverged || exited || st.pos > k) return finish();
          if (!step_stop(BpMode::kIgnore, nullptr)) {
            if (reached_stop_event && !diverged && !exited) {
              reached_stop_event = false;  // at the event's stop now
              continue;
            }
            return finish();
          }
        }
      }
    }

    // Then one step at a time (skipping ahead with the counter when far),
    // remembering the moment before each step, until we reach the target.
    Moment prev = moment();
    for (int guard = 0; guard < 100000000; ++guard) {
      if (diverged) return finish();
      if (!handled && !consumes_event()) {
        handle();
        continue;
      }
      Moment cur = moment();
      if (same_moment(cur, target)) {
        Stop s = seek(prev);
        return s.kind == Stop::kDiverged ? s : Stop{Stop::kStep, 0, 0, ""};
      }
      if (before(target, cur)) {
        diverge("went past the target moment while stepping back");
        return finish();
      }
      // Far from the target in its own stretch: skip ahead at full speed.
      if (!target.at_end && st.pos == target.event && handled && deliver == 0 &&
          st.inject_pending == 0 && cur.ticks + kSkidMargin + kSkidMargin / 2 < target.ticks) {
        bool async_due = false;
        if (const Event* e = peek(); e && e->kind == EventKind::kSignal && !natural[st.pos]) async_due = true;
        if (!async_due) {
          TicksInterrupt irq;
          if (!irq.arm(pid, ticks_config, target.ticks - cur.ticks - kSkidMargin)) {
            diverge("cannot arm the branch counter interrupt");
            return finish();
          }
          if (!resume_raw(PTRACE_SYSCALL, 0)) return finish();
          int s = 0;
          if (!wait_stop(&s)) return finish();
          if (WSTOPSIG(s) != kTicksInterruptSignal) {
            note_stop(s);
            continue;
          }
          mark_trap_stop();
          prev = moment();
          continue;
        }
      }
      prev = cur;
      Stop s = step_unit();
      if (s.kind == Stop::kDiverged) return s;
      if (s.kind == Stop::kEnd && !target.at_end) {
        diverge("reached the end while stepping back");
        return finish();
      }
    }
    return finish();
  }

  Stop run_to_event(size_t index) {
    if (ev.empty()) return finish();
    index = std::min(index, ev.size() - 1);
    const Event& e = ev[index];
    size_t first = checkpoints.empty() ? 0 : checkpoints[0].moment.event;
    if (reverse_ok && index < first) return restart();
    bool trailing_exit = true;  // only exits from here on: the end of the program
    for (size_t j = index; j < ev.size() && trailing_exit; ++j) trailing_exit = ev[j].kind == EventKind::kExit;
    if (e.kind == EventKind::kExit && trailing_exit) {
      Moment end;
      end.at_end = true;
      return seek(end);
    }
    // Events with no stop of their own: a thread starting happens inside its
    // clone call, a thread ending inside its exit call, and a time-slice
    // switch at an exact point in the code.
    bool vfork_wait = e.kind == EventKind::kSwitch && e.switch_reason == kSwitchVfork;
    if ((e.kind == EventKind::kThreadStart || e.kind == EventKind::kExit || vfork_wait) && index > 0) {
      return run_to_event(index - 1);
    }
    if (e.kind == EventKind::kSwitch && e.switch_reason == kSwitchPreempted) {
      Moment m;
      m.event = index;
      m.tid = e.tid;
      m.ticks = e.ticks;
      if (!signal_regs(e, &m.regs)) return finish();
      Stop s = seek(m);
      if (s.kind != Stop::kDiverged) s.kind = Stop::kEvent;
      return s;
    }
    if (e.kind == EventKind::kSignal && !natural[index]) {
      Moment m;
      m.event = index;
      m.tid = e.tid;
      m.ticks = e.ticks;
      if (!signal_regs(e, &m.regs)) return finish();
      Stop s = seek(m);
      if (s.kind != Stop::kDiverged) s.kind = Stop::kEvent;
      return s;
    }
    // Going back? Start from the newest checkpoint before the event.
    std::unique_ptr<Freeze> freeze;
    if (st.pos > index || (st.pos == index && handled && exited)) {
      if (!reverse_ok) return finish();
      freeze = std::make_unique<Freeze>(cp_frozen);
      int ci = -1;
      for (size_t i = checkpoints.size(); i-- > 0;) {
        if (checkpoints[i].moment.event <= index) {
          ci = static_cast<int>(i);
          break;
        }
      }
      if (ci < 0) ci = 0;
      if (!restore(static_cast<size_t>(ci))) return finish();
    }
    struct Target {
      size_t& at;
      Target(size_t& a, size_t i) : at(a) { at = i; }
      ~Target() { at = kNoEvent; }
    } target(stop_at_event, index);
    reached_stop_event = false;
    for (int guard = 0; guard < 100000000; ++guard) {
      if (diverged || exited) return finish();
      if (st.pos == index && at_next_event_stop()) return {Stop::kEvent, 0, 0, ""};
      if (st.pos > index) {
        diverge("passed the requested event");
        return finish();
      }
      if (!step_stop(BpMode::kIgnore, nullptr)) {
        if (reached_stop_event && !diverged && !exited) {
          reached_stop_event = false;
          continue;  // at the event's stop now (see the check above)
        }
        return finish();
      }
    }
    return finish();
  }

  bool set_watchpoint(uint64_t addr, int len, bool enabled) {
    auto it = std::find_if(watches.begin(), watches.end(), [&](const auto& w) { return w.first == addr; });
    if (!enabled) {
      if (it != watches.end()) watches.erase(it);
      return true;
    }
    if (it != watches.end()) return true;
    if (watches.size() >= 4 || (len != 1 && len != 2 && len != 4 && len != 8) || addr % static_cast<uint64_t>(len)) {
      return false;
    }
    watches.push_back({addr, len});
    return true;
  }
};

ReplaySession::ReplaySession() : impl_(std::make_unique<Impl>()) {}
ReplaySession::~ReplaySession() = default;

bool ReplaySession::open(const SessionOptions& opt, std::string* error) {
  impl_->opt = opt;
  if (!impl_->load(opt.trace_dir, error)) return false;
  return impl_->start(error);
}

const std::vector<Event>& ReplaySession::events() const { return impl_->ev; }
const std::map<std::string, std::string>& ReplaySession::meta() const { return impl_->meta; }
const std::string& ReplaySession::trace_dir() const { return impl_->opt.trace_dir; }
bool ReplaySession::ticks_checked() const { return impl_->ticks_checked; }
bool ReplaySession::can_reverse() const { return impl_->reverse_ok; }
bool ReplaySession::at_end() const { return impl_->exited; }
bool ReplaySession::diverged() const { return impl_->diverged; }
const std::string& ReplaySession::divergence() const { return impl_->divergence; }
int ReplaySession::exit_code() const { return impl_->exit_code; }
size_t ReplaySession::next_event() const { return impl_->st.pos; }
uint64_t ReplaySession::ticks() const { return impl_->ticks(); }
Moment ReplaySession::moment() const { return impl_->moment(); }
bool ReplaySession::regs(user_regs_struct* r) const {
  return !impl_->exited && get_regs(impl_->pid, r);
}
bool ReplaySession::fpregs(user_fpregs_struct* f) const {
  return !impl_->exited && ptrace(PTRACE_GETFPREGS, impl_->pid, nullptr, f) == 0;
}
bool ReplaySession::read_memory(uint64_t addr, void* buf, size_t len) const {
  return !impl_->exited && impl_->mem.is_open() && impl_->mem.read(addr, buf, len);
}
pid_t ReplaySession::pid() const { return impl_->exited ? -1 : impl_->pid; }
size_t ReplaySession::checkpoint_count() const { return impl_->checkpoints.size(); }

void ReplaySession::set_breakpoint(uint64_t addr, bool enabled) {
  if (enabled) {
    impl_->bps.insert(addr);
  } else {
    impl_->bps.erase(addr);
  }
}
const std::set<uint64_t>& ReplaySession::breakpoints() const { return impl_->bps; }
bool ReplaySession::set_watchpoint(uint64_t addr, int len, bool enabled) {
  return impl_->set_watchpoint(addr, len, enabled);
}
std::vector<std::pair<uint64_t, int>> ReplaySession::watchpoints() const { return impl_->watches; }

Stop ReplaySession::cont() { return impl_->cont(); }
Stop ReplaySession::step() { return impl_->step_unit(); }
Stop ReplaySession::reverse_cont() { return impl_->reverse_cont(); }
Stop ReplaySession::reverse_step() { return impl_->reverse_step(); }
Stop ReplaySession::run_to_event(size_t index) { return impl_->run_to_event(index); }
Stop ReplaySession::seek(const Moment& m) { return impl_->seek(m); }
Stop ReplaySession::restart() { return impl_->restart(); }
const ReplaySession::Stats& ReplaySession::stats() const { return impl_->stats; }

}  // namespace td
