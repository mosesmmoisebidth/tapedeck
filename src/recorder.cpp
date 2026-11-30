// tapedeck recorder.
//
// The program runs as a ptrace child with address randomisation off and
// rdtsc set to fault. We stop it at every system call entry and exit, and at
// every signal. Each stop becomes one event in the trace, stamped with the
// thread's tick count (retired conditional branches in user space). For every
// call that replay will emulate, we also save each byte the kernel wrote into
// the program's memory, so replay can write the same bytes back.
//
// Faster path (preload/preload.c): the most common calls are recorded inside
// the program by a preloaded library, behind a seccomp filter that lets only
// its one syscall instruction through untraced. The thread then runs freely
// (PTRACE_CONT) and stops only for the other calls, as seccomp stops, where we
// copy the library's buffer into the trace.
#include "recorder.hpp"

#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <x86intrin.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>

#include "format.hpp"
#include "launch.hpp"
#include "perf_ticks.hpp"
#include "ptrace_abi.hpp"
#include "syscall_model.hpp"
#include "syscalls.hpp"
#include "trace.hpp"
#include "tracee.hpp"
#include "util.hpp"

extern char** environ;

namespace fs = std::filesystem;

namespace td {
namespace {

// libtapedeck_preload.so: next to the tapedeck binary (a build tree), or in
// ../lib/tapedeck (an installed tree). Empty if there is none.
std::string find_preload() {
  std::error_code ec;
  fs::path dir = fs::read_symlink("/proc/self/exe", ec).parent_path();
  if (ec) return "";
  for (const fs::path& p : {dir / "libtapedeck_preload.so", dir / ".." / "lib" / "tapedeck" / "libtapedeck_preload.so"}) {
    if (fs::is_regular_file(p, ec)) return fs::canonical(p, ec).string();
  }
  return "";
}

// Sets environment variables until restore() (or destruction) puts the old
// values back.
class EnvOverride {
 public:
  ~EnvOverride() { restore(); }
  void set(const char* name, const std::string& value) {
    const char* old = getenv(name);
    saved_.push_back({name, old ? std::optional<std::string>(old) : std::nullopt});
    setenv(name, value.c_str(), 1);
  }
  void restore() {
    for (auto it = saved_.rbegin(); it != saved_.rend(); ++it) {
      if (it->second) {
        setenv(it->first.c_str(), it->second->c_str(), 1);
      } else {
        unsetenv(it->first.c_str());
      }
    }
    saved_.clear();
  }

 private:
  std::vector<std::pair<std::string, std::optional<std::string>>> saved_;
};

// With more than one thread, only one runs user code at a time (see run()).
enum class TState {
  kRunnable,   // stopped, waiting for the CPU
  kRunning,    // the one thread executing
  kInSyscall,  // inside a system call that may block; others may run meanwhile
  kExited,
};

// Branches a thread may run before another thread gets the CPU.
constexpr uint64_t kTimeSlice = 50000;

struct Thread {
  pid_t tid = 0;
  TicksCounter ticks;
  bool seen_first_stop = false;  // every new tracee starts with a SIGSTOP we swallow
  bool in_syscall = false;
  bool record_pending = false;  // false for the launcher's own calls before exec
  Event pending;                // the system call waiting for its exit stop
  bool exec_stashed = false;    // an exec event to write right after the execve call
  Event exec_event;
  // A new thread or process is announced right after the call that made it,
  // or before its own first event if it runs first (the parent of a vfork
  // waits inside the call until the child has exec'd).
  bool start_pending = false;   // this thread's start event is not written yet
  Event start_event;
  pid_t started_child = 0;      // a child whose start goes after this thread's pending call
  uint64_t gadget_ret = 0;      // its preload's untraced syscall instruction (the address after it)
  TState state = TState::kRunnable;
  bool exit_pending = false;    // stopped at a syscall exit while off the CPU; event not written yet
  int signal_pending = 0;       // stopped at a signal-delivery stop while off the CPU
  TicksInterrupt slice;
  uint64_t slice_end = 0;
  bool seccomp_mode = false;  // the preload's filter is on: only traced calls stop us
  uint64_t buf_addr = 0;      // the preload's buffer in this thread, once announced
  bool gone = false;          // ended while we were stepping it; the main loop reaps it
  bool main_process = false;  // a thread of the recorded process (not of a child process)
  uint64_t last_sp = 0;       // stack pointer at its last system call entry
};

// Patching libc's own system call sites (see Recorder::maybe_patch).
struct PatchState {
  uint64_t stub_area = 0;  // where the preload lets us write stubs, and how much room
  uint64_t stub_size = 0;
  uint64_t stub_used = 0;
  uint64_t hook = 0;       // the preload's td_hook_entry
  bool scanned = false;    // libc's code has been looked at
  uint64_t libc_lo = 0, libc_hi = 0;  // libc's executable mapping
  std::set<uint64_t> jump_targets;    // syscall instructions some jump may land on: never patched
  std::set<uint64_t> done;            // sites (address after the syscall) patched or refused
};

constexpr uint64_t kBufHeader = 16;  // the preload's struct td_header

// System calls that can wait for another thread (or the outside world). A
// thread entering one gives up the CPU, or the others could never wake it.
bool may_block(const Event& e) {
  switch (e.nr) {
    case SYS_futex: {
      int op = static_cast<int>(e.args[1]) & 0x7f;
      return op == 0 || op == 6 || op == 9 || op == 11 || op == 13;  // WAIT, LOCK_PI, WAIT_BITSET, WAIT_REQUEUE_PI, LOCK_PI2
    }
    case SYS_read: case SYS_readv: case SYS_recvfrom: case SYS_recvmsg: case SYS_recvmmsg:
    case SYS_poll: case SYS_ppoll: case SYS_select: case SYS_pselect6:
    case SYS_epoll_wait: case SYS_epoll_pwait:
    case SYS_nanosleep: case SYS_clock_nanosleep:
    case SYS_wait4: case SYS_waitid:
    case SYS_accept: case SYS_accept4: case SYS_connect:
    case SYS_pause: case SYS_rt_sigsuspend: case SYS_rt_sigtimedwait:
    case SYS_sched_yield: case SYS_flock: case SYS_msgrcv: case SYS_semop: case SYS_semtimedop:
    // A write waits when a pipe or socket is full and its reader is another
    // (stopped) thread or process; opening a FIFO waits for its other end.
    case SYS_write: case SYS_writev: case SYS_sendto: case SYS_sendmsg: case SYS_sendmmsg:
    case SYS_open: case SYS_openat: case SYS_msgsnd:
      return true;
    case SYS_fcntl:
      return e.args[1] == F_SETLKW || e.args[1] == F_OFD_SETLKW;
    default:
      return false;
  }
}

std::string utc_now() {
  char buf[32];
  time_t t = time(nullptr);
  tm tmv{};
  gmtime_r(&t, &tmv);
  strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tmv);
  return buf;
}

bool copy_file(const std::string& from, const std::string& to, uint64_t* bytes) {
  int in = ::open(from.c_str(), O_RDONLY | O_CLOEXEC);
  if (in < 0) return false;
  int out = ::open(to.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (out < 0) {
    ::close(in);
    return false;
  }
  std::vector<char> buf(1 << 20);
  bool ok = true;
  for (;;) {
    ssize_t n = ::read(in, buf.data(), buf.size());
    if (n == 0) break;
    if (n < 0 || ::write(out, buf.data(), static_cast<size_t>(n)) != n) {
      ok = false;
      break;
    }
    *bytes += static_cast<uint64_t>(n);
  }
  ::close(in);
  ::close(out);
  return ok;
}

class Recorder {
 public:
  explicit Recorder(const RecordOptions& o) : opt_(o) {}
  RecordResult run();

 private:
  Thread& thread(pid_t tid, bool enable_on_exec = false);
  void write(const Event& e);
  void on_syscall_stop(Thread& t);
  void finish_syscall(Thread& t);
  void write_start(Thread& c);
  void mark_terminal_output(Thread& t, Event& e);
  void flush_buffer(Thread& t);
  bool leave_preload(Thread& t);
  void maybe_patch(Thread& t, Event& e);
  void scan_libc(pid_t tid);
  bool multi_threaded() const;
  void resume(Thread& t, int sig);
  void schedule(Thread& t);
  void make_runnable(Thread& t);
  void switch_away(Thread& t, uint8_t reason);
  Thread* pick_next();
  void on_ptrace_event(Thread& t, int event);
  int on_signal_stop(Thread& t, int sig);
  void on_exit(pid_t tid, int status);
  bool try_emulate_rdtsc(Thread& t);
  void capture_inputs(pid_t tid, Event& e);
  void capture_mapping(pid_t tid, Event& e);
  void make_trace_dir();
  void save_meta(bool finished);
  void save_env();

  const RecordOptions& opt_;
  RecordResult res_;
  TraceWriter out_;
  std::map<pid_t, std::unique_ptr<Thread>> threads_;
  std::set<uint64_t> warned_;
  std::set<std::string> copied_files_;
  pid_t main_pid_ = -1;
  pid_t running_ = -1;          // the thread on the CPU, or -1
  std::vector<std::pair<pid_t, int>> deferred_exits_;  // threads that ended while being stepped
  PatchState patch_;
  // The program's original stdout and stderr (at its first exec), to tell
  // which writes reached them.
  bool out_ok_[2] = {false, false};
  dev_t out_dev_[2] = {0, 0};
  ino_t out_ino_[2] = {0, 0};
  uint64_t stops_ = 0;  // ptrace stops seen by the main loop (for TAPEDECK_DEBUG_PRELOAD)
  double patch_seconds_ = 0, wait_seconds_ = 0, mapping_seconds_ = 0;
  std::deque<pid_t> runq_;      // runnable threads, round robin
  bool launched_ = false;  // the main program has been exec'd
  bool default_dir_ = false;
  std::string cpu_name_;
  std::string exe_path_;
};

Thread& Recorder::thread(pid_t tid, bool enable_on_exec) {
  auto it = threads_.find(tid);
  if (it != threads_.end()) return *it->second;
  auto t = std::make_unique<Thread>();
  t->tid = tid;
  if (res_.ticks) {
    int err = 0;
    if (!t->ticks.open(tid, res_.ticks_event, enable_on_exec, &err) && !opt_.quiet) {
      warn("cannot open the branch counter for thread %d: %s", tid, strerror(err));
    }
  }
  Thread& ref = *t;
  threads_.emplace(tid, std::move(t));
  return ref;
}

void Recorder::write(const Event& e) {
  out_.write(e);
  res_.events++;
  switch (e.kind) {
    case EventKind::kSyscall:
      res_.syscalls++;
      if (e.buffered) res_.buffered++;
      break;
    case EventKind::kRdtsc: res_.clock_reads++; break;
    case EventKind::kSignal: res_.signals++; break;
    case EventKind::kThreadStart: res_.threads++; break;
    default: break;
  }
}

void Recorder::capture_inputs(pid_t tid, Event& e) {
  int idx[2];
  int n = syscall_string_args(e.nr, idx);
  for (int i = 0; i < n; ++i) {
    std::string s;
    uint64_t addr = e.args[idx[i]];
    if (addr && read_tracee_string(tid, addr, &s)) {
      e.blobs.push_back({BlobTag::kStringArg, static_cast<uint64_t>(idx[i]), s});
    }
  }
  if (e.nr == SYS_write || e.nr == SYS_pwrite64 || e.nr == SYS_sendto) {
    size_t len = static_cast<size_t>(std::min<uint64_t>(e.args[2], 64));
    std::string d(len, '\0');
    if (len && read_tracee(tid, e.args[1], d.data(), len)) {
      e.blobs.push_back({BlobTag::kDataPreview, 1, d});
    }
  }
  if (e.nr == SYS_execve && e.args[1]) {
    std::string list;
    for (int i = 0; i < 64; ++i) {
      uint64_t ptr = 0;
      if (!read_tracee(tid, e.args[1] + 8 * static_cast<uint64_t>(i), &ptr, sizeof ptr) || ptr == 0) break;
      std::string s;
      read_tracee_string(tid, ptr, &s, 256);
      if (i) list += '\0';
      list += s;
    }
    e.blobs.push_back({BlobTag::kStringList, 1, list});
  }
}

// A file mapped into memory: keep a copy of the file in the trace, so replay
// can fill the same bytes in even if the file changes or disappears.
void Recorder::capture_mapping(pid_t tid, Event& e) {
  if (e.args[3] & MAP_ANONYMOUS) return;
  std::string link = strprintf("/proc/%d/fd/%d", tid, static_cast<int>(e.args[4]));
  struct stat st {};
  if (stat(link.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return;
  std::string name = strprintf(
      "%llx-%llx-%llx-%llx", static_cast<unsigned long long>(st.st_dev),
      static_cast<unsigned long long>(st.st_ino), static_cast<unsigned long long>(st.st_size),
      static_cast<unsigned long long>(st.st_mtim.tv_sec) * 1000000000ull +
          static_cast<unsigned long long>(st.st_mtim.tv_nsec));
  if (!copied_files_.count(name)) {
    std::error_code ec;
    fs::create_directories(res_.trace_dir + "/files", ec);
    if (!copy_file(link, res_.trace_dir + "/files/" + name, &res_.file_bytes)) {
      if (!opt_.quiet) warn("cannot save a copy of mapped file %s", link.c_str());
      return;
    }
    copied_files_.insert(name);
  }
  e.blobs.push_back({BlobTag::kMappedFile, e.args[5], name});
}

void Recorder::on_syscall_stop(Thread& t) {
  SyscallInfo info{};
  if (!get_syscall_info(t.tid, &info)) {
    if (!opt_.quiet) warn("PTRACE_GET_SYSCALL_INFO failed for thread %d", t.tid);
    return;
  }
  // A seccomp stop (the preload's filter is on) is the entry of a traced
  // call; its nr and arguments sit where an entry stop's do.
  constexpr uint8_t kSyscallInfoSeccomp = 3;
  if (info.op == kSyscallInfoEntry || info.op == kSyscallInfoSeccomp) {
    // A thread resumed to stop at every call (not yet running freely) shows
    // both an entry stop and a seccomp stop for the same call: keep the first.
    if (info.op == kSyscallInfoSeccomp && (t.in_syscall || !t.seccomp_mode)) return;
    if (t.gadget_ret && info.instruction_pointer == t.gadget_ret) {
      // A buffered call that stopped anyway (a filter left over from before
      // an exec): the preload records it, so we let it pass.
      t.record_pending = false;
      t.in_syscall = true;
      return;
    }
    flush_buffer(t);  // calls the preload recorded since the last stop come first
    Event& e = t.pending;
    e = Event{};
    e.kind = EventKind::kSyscall;
    e.tid = static_cast<uint32_t>(t.tid);
    e.ticks = t.ticks.read();
    e.rip = info.instruction_pointer;
    e.nr = info.entry.nr;
    for (int i = 0; i < 6; ++i) e.args[i] = info.entry.args[i];
    t.last_sp = info.stack_pointer;
    if (e.nr == 1000) {
      // The preload announces this thread's buffer, with its filter on: from
      // here on only traced calls stop the thread (and threads it starts).
      // It also says where stubs for patched libc sites may go.
      t.buf_addr = e.args[0];
      t.gadget_ret = e.args[1];
      t.seccomp_mode = true;
      if (t.main_process && !patch_.stub_area && e.args[2] && e.args[4]) {
        patch_.stub_area = e.args[2];
        patch_.stub_size = e.args[3];
        patch_.hook = e.args[4];
      }
    }
    // Before the first exec, the child is still running tapedeck's own
    // launcher code. Only its final execve belongs in the trace.
    t.record_pending = launched_ || t.tid != main_pid_ || e.nr == SYS_execve;
    if (!t.record_pending) {
      t.in_syscall = true;
      return;
    }
    capture_inputs(t.tid, e);
    if (record_blocks(e.nr)) {
      // Make the kernel skip it: the program sees ENOSYS and falls back.
      user_regs_struct r{};
      if (get_regs(t.tid, &r)) {
        r.orig_rax = ~0ull;
        set_regs(t.tid, r);
      }
    }
    if (syscall_never_returns(e.nr)) {
      e.returned = false;
      write(e);
      t.in_syscall = false;
      return;
    }
    t.in_syscall = true;
  } else if (info.op == kSyscallInfoExit) {
    if (!t.in_syscall) return;
    t.in_syscall = false;
    if (!t.record_pending) return;
    Event& e = t.pending;
    e.ret = info.exit.rval;
    e.returned = true;
    // A failed execve from the launcher (execvp searching PATH) is noise.
    bool launcher_noise = t.tid == main_pid_ && e.nr == SYS_execve && !launched_;
    if (launcher_noise) {
      t.record_pending = false;
    } else {
      // Capture what the kernel wrote now, before another thread can touch it.
      ReplayMode mode = replay_mode(e.nr);
      if (mode == ReplayMode::kEmulate) {
        if (!capture_outputs(t.tid, e) && warned_.insert(e.nr).second && !opt_.quiet) {
          warn("%s() is not modeled yet, so replaying this recording may diverge",
               syscall_name(e.nr).c_str());
        }
      } else if (mode == ReplayMode::kMmap && e.ret >= 0) {
        double m0 = now_seconds();
        capture_mapping(t.tid, e);
        mapping_seconds_ += now_seconds() - m0;
      }
      mark_terminal_output(t, e);
    }
    // The event goes into the trace when the thread runs user code again:
    // now if it holds the CPU, else when it next gets it.
    if (t.tid == running_) {
      finish_syscall(t);
    } else {
      t.exit_pending = true;
    }
  }
}

void Recorder::finish_syscall(Thread& t) {
  if (t.record_pending) {
    double p0 = now_seconds();
    maybe_patch(t, t.pending);
    patch_seconds_ += now_seconds() - p0;
    write(t.pending);
  }
  t.record_pending = false;
  if (t.exec_stashed) {
    write(t.exec_event);
    t.exec_stashed = false;
  }
  if (t.started_child) {
    auto it = threads_.find(t.started_child);
    if (it != threads_.end()) write_start(*it->second);
    t.started_child = 0;
  }
}

// A write that reached the program's original stdout or stderr is marked, so
// replay shows exactly the output the terminal got. The fd number does not
// tell: a child process's fd 1 may be a pipe, and fd 3 may be the terminal.
void Recorder::mark_terminal_output(Thread& t, Event& e) {
  if (e.ret <= 0 || !(e.nr == SYS_write || e.nr == SYS_writev || e.nr == SYS_pwrite64 || e.nr == SYS_pwritev)) return;
  struct stat sb {};
  if (stat(strprintf("/proc/%d/fd/%d", t.tid, static_cast<int>(e.args[0])).c_str(), &sb) != 0) return;
  for (int i = 0; i < 2; ++i) {
    if (out_ok_[i] && sb.st_dev == out_dev_[i] && sb.st_ino == out_ino_[i]) {
      e.blobs.push_back({BlobTag::kEcho, static_cast<uint64_t>(i + 1), ""});
      return;
    }
  }
}

void Recorder::write_start(Thread& c) {
  if (!c.start_pending) return;
  write(c.start_event);
  c.start_pending = false;
}

// Copies the calls the preload recorded in this thread into the trace, in
// order, and empties its buffer. Replay zeroes the same header at the same
// events, so the preload behaves identically there.
void Recorder::flush_buffer(Thread& t) {
  if (!t.buf_addr) return;
  uint32_t hdr[2] = {0, 0};  // count, used (then busy and padding)
  if (!read_tracee(t.tid, t.buf_addr, hdr, sizeof hdr) || hdr[0] == 0) return;
  {
    std::string data(hdr[1], '\0');
    if (hdr[1] && !read_tracee(t.tid, t.buf_addr + kBufHeader, data.data(), data.size())) return;
    size_t off = 0;
    auto get = [&](void* p, size_t n) {
      if (off + n > data.size()) return false;
      memcpy(p, data.data() + off, n);
      off += n;
      return true;
    };
    for (uint32_t i = 0; i < hdr[0]; ++i) {
      Event e;
      e.kind = EventKind::kSyscall;
      e.tid = static_cast<uint32_t>(t.tid);
      e.ticks = kNoTicks;
      e.rip = t.gadget_ret;
      e.buffered = true;
      int64_t v = 0;
      bool ok = get(&v, 8);
      e.nr = static_cast<uint64_t>(v);
      for (uint64_t& a : e.args) {
        ok = ok && get(&v, 8);
        a = static_cast<uint64_t>(v);
      }
      ok = ok && get(&v, 8);
      e.ret = v;
      uint32_t n = 0;
      ok = ok && get(&n, 4);
      for (uint32_t j = 0; ok && j < n; ++j) {
        uint64_t addr = 0;
        uint32_t len = 0;
        ok = get(&addr, 8) && get(&len, 4);
        std::string bytes(len, '\0');
        ok = ok && get(bytes.data(), len);
        if (ok) e.blobs.push_back({BlobTag::kMemWrite, addr, std::move(bytes)});
      }
      uint32_t ns = 0;
      ok = ok && get(&ns, 4);
      for (uint32_t j = 0; ok && j < ns; ++j) {  // string arguments, for display
        uint32_t arg = 0;
        uint32_t len = 0;
        ok = get(&arg, 4) && get(&len, 4);
        std::string bytes(len, '\0');
        ok = ok && get(bytes.data(), len);
        if (ok) e.blobs.push_back({BlobTag::kStringArg, arg, std::move(bytes)});
      }
      if (!ok) {
        if (!opt_.quiet) warn("the preload's buffer in thread %d is damaged", t.tid);
        break;
      }
      write(e);
    }
  }
  ptrace(PTRACE_POKEDATA, t.tid, reinterpret_cast<void*>(t.buf_addr), nullptr);  // count = used = 0
}

// The thread was stopped (a signal, a preemption) while the preload was
// between a buffered call and the end of its record. Let it finish the
// record first, with the stop's signal held back, so each buffered call lies
// wholly before the stop. A hardware watchpoint on the record's busy flag
// lets it run at full speed and stops it right after it clears the flag
// (single-stepping if the debug registers are unavailable). Returns false if
// the thread ended meanwhile (its status is handled by the main loop).
bool Recorder::leave_preload(Thread& t) {
  if (!t.buf_addr) return true;
  static const bool debug = env_flag("TAPEDECK_DEBUG_PRELOAD");
  uint64_t flag = t.buf_addr + 8;
  uint32_t busy = 0;
  if (!read_tracee(t.tid, flag, &busy, sizeof busy) || busy == 0) return true;
  // DR0 = the flag; DR7: local enable 0, break on writes (01), 4 bytes (11).
  bool watch = set_debugreg(t.tid, 0, flag) && set_debugreg(t.tid, 7, 1ull | (1ull << 16) | (3ull << 18));
  int stops = 0;
  bool ok = true;
  for (; stops < 1000000; ++stops) {
    if (ptrace(watch ? PTRACE_CONT : PTRACE_SINGLESTEP, t.tid, nullptr, nullptr) != 0) break;
    int st = 0;
    if (waitpid(t.tid, &st, __WALL) != t.tid) break;
    if (!WIFSTOPPED(st)) {
      deferred_exits_.push_back({t.tid, st});
      t.gone = true;
      ok = false;
      break;
    }
    int s = WSTOPSIG(st);
    if (s != SIGTRAP && s != kTicksInterruptSignal && warned_.insert(~0ull).second && !opt_.quiet) {
      warn("%s arrived while thread %d was finishing a buffered call and was dropped", signal_name(s).c_str(),
           t.tid);
    }
    if (!read_tracee(t.tid, flag, &busy, sizeof busy) || busy == 0) break;
  }
  if (watch && ok) {
    set_debugreg(t.tid, 7, 0);
    set_debugreg(t.tid, 6, 0);
  }
  if (debug) warn("thread %d finished a buffered call first (%d stops)", t.tid, stops + 1);
  return ok;
}

// Finds libc's code and every place in it that a direct jump or call could
// land on, among the `syscall` instructions of `mov $NR, %eax; syscall`
// sites. Bytes are not decoded as instructions, so some of those "jumps" are
// really parts of other instructions: that only makes us leave a site alone.
void Recorder::scan_libc(pid_t tid) {
  patch_.scanned = true;
  double t0 = now_seconds();
  struct Report {
    double t0;
    const PatchState& p;
    ~Report() {
      if (env_flag("TAPEDECK_DEBUG_PRELOAD")) {
        warn("scanned libc (%llu KB) in %.1f ms: %zu syscall sites some jump may land on",
             static_cast<unsigned long long>((p.libc_hi - p.libc_lo) / 1024), (now_seconds() - t0) * 1000,
             p.jump_targets.size());
      }
    }
  } report{t0, patch_};
  std::ifstream maps(strprintf("/proc/%d/maps", tid));
  std::string line, path;
  while (std::getline(maps, line)) {
    unsigned long lo = 0, hi = 0;
    char perms[8] = {};
    if (sscanf(line.c_str(), "%lx-%lx %7s", &lo, &hi, perms) != 3) continue;
    if (perms[2] != 'x') continue;
    size_t slash = line.rfind('/');
    if (slash == std::string::npos || line.compare(slash + 1, std::string::npos, "libc.so.6") != 0) continue;
    patch_.libc_lo = lo;
    patch_.libc_hi = hi;
    path = line.substr(line.find('/'));
    break;
  }
  if (!patch_.libc_lo) return;

  // The answer depends only on the libc file, so it is kept in a cache file
  // named after the file's identity; only the first recording pays.
  struct stat sb {};
  std::string cache;
  if (stat(path.c_str(), &sb) == 0) {
    cache = strprintf("%s/cache/libc-scan-%llx-%llx-%llx-%llx", default_trace_root().c_str(),
                      static_cast<unsigned long long>(sb.st_dev), static_cast<unsigned long long>(sb.st_ino),
                      static_cast<unsigned long long>(sb.st_size), static_cast<unsigned long long>(sb.st_mtime));
    std::ifstream in(cache);
    std::string magic;
    uint64_t size = 0;
    if (in >> magic >> size && magic == "tapedeck-libc-scan-1" && size == patch_.libc_hi - patch_.libc_lo) {
      uint64_t off = 0;
      while (in >> off) patch_.jump_targets.insert(patch_.libc_lo + off);
      return;
    }
  }

  std::string code(patch_.libc_hi - patch_.libc_lo, '\0');
  if (!read_tracee(tid, patch_.libc_lo, code.data(), code.size())) {
    patch_.libc_lo = patch_.libc_hi = 0;
    return;
  }
  struct SaveCache {
    const std::string& file;
    const PatchState& p;
    ~SaveCache() {
      if (file.empty() || !p.libc_lo) return;
      std::error_code ec;
      fs::create_directories(fs::path(file).parent_path(), ec);
      std::string tmp = file + ".tmp" + std::to_string(getpid());
      {
        std::ofstream out(tmp, std::ios::trunc);
        out << "tapedeck-libc-scan-1 " << (p.libc_hi - p.libc_lo) << "\n";
        for (uint64_t a : p.jump_targets) out << (a - p.libc_lo) << "\n";
      }
      fs::rename(tmp, file, ec);
    }
  } save{cache, patch_};
  const auto* b = reinterpret_cast<const uint8_t*>(code.data());
  size_t n = code.size();
  std::vector<uint8_t> is_site(n, 0);  // 1 at the syscall instruction of each candidate site
  for (size_t i = 0; i + 7 <= n; ++i) {
    if (b[i + 5] == 0x0f && b[i + 6] == 0x05 && b[i] == 0xb8) is_site[i + 5] = 1;
  }
  auto rel32 = [&](size_t at) {
    int32_t v;
    memcpy(&v, b + at, 4);
    return static_cast<int64_t>(v);
  };
  auto note = [&](size_t from_end, int64_t rel) {
    int64_t target = static_cast<int64_t>(from_end) + rel;
    if (target >= 0 && static_cast<size_t>(target) < n && is_site[static_cast<size_t>(target)]) {
      patch_.jump_targets.insert(patch_.libc_lo + static_cast<uint64_t>(target));
    }
  };
  for (size_t i = 0; i + 2 <= n; ++i) {
    uint8_t c = b[i];
    if ((c == 0xe8 || c == 0xe9) && i + 5 <= n) note(i + 5, rel32(i + 1));                   // call/jmp rel32
    if (c == 0xeb || (c >= 0x70 && c <= 0x7f) || (c >= 0xe0 && c <= 0xe3)) {                // jmp/jcc/loop rel8
      note(i + 2, static_cast<int8_t>(b[i + 1]));
    }
    if (c == 0x0f && b[i + 1] >= 0x80 && b[i + 1] <= 0x8f && i + 6 <= n) note(i + 6, rel32(i + 2));  // jcc rel32
  }
}

// After a traced system call made from libc's `mov $NR, %eax; syscall`
// (bytes b8 NN NN NN NN 0f 05), replace those 7 bytes with a jump to a stub
// that leads into the preload (td_hook_entry in preload/gadget.S). The next
// time the program gets here, the call is recorded in process if it can be.
// The instruction after the syscall is untouched, so code returning there is
// unaffected. The new bytes go into the event, and replay writes them at the
// same event.
//
// Never patched: sites some jump in libc may land on (scan_libc); sites where
// any thread, or a signal frame on any thread's stack, would resume at the old
// syscall instruction; calls the kernel is about to restart (they resume at
// the syscall instruction); and calls that change the stack or never return
// to the caller the normal way (clone, fork, exec, exit, sigreturn).
void Recorder::maybe_patch(Thread& t, Event& e) {
  static const bool disabled = env_flag("TAPEDECK_NO_PATCH");
  if (disabled || !patch_.hook || !t.main_process || e.kind != EventKind::kSyscall || e.buffered || !e.returned) return;
  uint64_t R = e.rip;  // after the syscall instruction
  if (patch_.done.count(R)) return;
  switch (e.nr) {
    case SYS_clone: case SYS_fork: case SYS_vfork: case SYS_execve: case SYS_execveat:
    case SYS_exit: case SYS_exit_group: case SYS_rt_sigreturn: case 1000: case 1001:
#ifdef SYS_clone3
    case SYS_clone3:
#endif
      patch_.done.insert(R);
      return;
  }
  if (e.ret == -512 || e.ret == -513 || e.ret == -514 || e.ret == -516) return;  // ERESTART*: try next time
  if (!patch_.scanned) scan_libc(t.tid);
  if (R < patch_.libc_lo + 7 || R > patch_.libc_hi) {
    patch_.done.insert(R);
    return;
  }
  uint8_t site[7];
  uint32_t nr32 = static_cast<uint32_t>(e.nr);
  if (!read_tracee(t.tid, R - 7, site, sizeof site) || site[0] != 0xb8 || memcmp(site + 1, &nr32, 4) != 0 ||
      site[5] != 0x0f || site[6] != 0x05 || patch_.jump_targets.count(R - 2)) {
    patch_.done.insert(R);
    return;
  }
  if (patch_.stub_used + 32 > patch_.stub_size) return;
  // Nobody may be about to resume at the old syscall instruction.
  for (auto& [tid, up] : threads_) {
    Thread& u = *up;
    if (!u.main_process || !u.seen_first_stop) continue;
    uint64_t rip = 0, sp = u.last_sp;
    if (u.tid != t.tid && u.state == TState::kInSyscall) {
      rip = u.pending.rip;
      if (rip == R) return;  // it may be restarted there
    } else {
      user_regs_struct r{};
      if (!get_regs(u.tid, &r)) return;
      rip = r.rip;
      sp = r.rsp;
    }
    if (rip == R - 2) return;
    // Signal frames hold where an interrupted thread resumes (R - 2 after a
    // restartable call). Look for that value near the top of its stack.
    if (sp) {
      // 64 KB up from the stack pointer, in one read that stops at unmapped
      // memory (process_vm_readv returns what it got before the hole).
      static std::vector<char> stack(64 * 1024);
      uint64_t from = sp & ~7ull;
      iovec local{stack.data(), stack.size()};
      iovec remote{reinterpret_cast<void*>(from), stack.size()};
      ssize_t got = process_vm_readv(t.tid, &local, 1, &remote, 1, 0);
      uint64_t want = R - 2;
      for (ssize_t at = 0; at + 8 <= got; at += 8) {
        if (memcmp(stack.data() + at, &want, 8) == 0) return;
      }
    }
  }
  uint64_t A = patch_.stub_area + patch_.stub_used;
  int64_t to_hook = static_cast<int64_t>(patch_.hook) - static_cast<int64_t>(A + 20);
  int64_t to_stub = static_cast<int64_t>(A) - static_cast<int64_t>(R - 7 + 5);
  if (to_hook != static_cast<int32_t>(to_hook) || to_stub != static_cast<int32_t>(to_stub)) {
    patch_.done.insert(R);
    return;
  }
  // The stub: mov $NR, %eax; movabs $R, %r11; jmp td_hook_entry.
  std::string stub(32, '\xcc');
  stub[0] = '\xb8';
  memcpy(&stub[1], &nr32, 4);
  stub[5] = '\x49';
  stub[6] = '\xbb';
  memcpy(&stub[7], &R, 8);
  stub[15] = '\xe9';
  int32_t rel = static_cast<int32_t>(to_hook);
  memcpy(&stub[16], &rel, 4);
  // The site: jmp stub, then a 2-byte nop where the syscall was.
  std::string patch(7, '\0');
  patch[0] = '\xe9';
  rel = static_cast<int32_t>(to_stub);
  memcpy(&patch[1], &rel, 4);
  patch[5] = '\x66';
  patch[6] = '\x90';
  TraceeMem mem;
  if (!mem.open(t.tid) || !mem.write(A, stub.data(), stub.size()) || !mem.write(R - 7, patch.data(), patch.size())) {
    patch_.done.insert(R);
    return;
  }
  e.blobs.push_back({BlobTag::kPatch, A, stub});
  e.blobs.push_back({BlobTag::kPatch, R - 7, patch});
  patch_.stub_used += 32;
  patch_.done.insert(R);
  res_.patched_sites++;
}

bool Recorder::multi_threaded() const { return threads_.size() > 1; }

void Recorder::resume(Thread& t, int sig) {
  // The thread on the CPU gets a time slice whenever others are waiting for it.
  if (t.tid == running_ && multi_threaded() && res_.ticks && t.slice_end == 0) {
    t.slice_end = t.ticks.read() + kTimeSlice;
    t.slice.arm(t.tid, res_.ticks_event, kTimeSlice);
  }
  // With the preload's filter on, run freely: only traced calls stop the
  // thread (as seccomp stops). Inside a traced call we still want its exit.
  __ptrace_request how = t.seccomp_mode && !t.in_syscall ? PTRACE_CONT : PTRACE_SYSCALL;
  if (ptrace(how, t.tid, nullptr, reinterpret_cast<void*>(static_cast<long>(sig))) != 0 && errno != ESRCH &&
      !opt_.quiet) {
    warn("cannot resume thread %d: %s", t.tid, strerror(errno));
  }
}

void Recorder::make_runnable(Thread& t) {
  t.state = TState::kRunnable;
  if (std::find(runq_.begin(), runq_.end(), t.tid) == runq_.end()) runq_.push_back(t.tid);
}

Thread* Recorder::pick_next() {
  while (!runq_.empty()) {
    pid_t p = runq_.front();
    runq_.pop_front();
    auto it = threads_.find(p);
    if (it != threads_.end() && it->second->state == TState::kRunnable && it->second->seen_first_stop) {
      return it->second.get();
    }
  }
  return nullptr;
}

// The thread on the CPU stops running here. Replay must stop it at exactly
// the same point and run the next thread, so the position goes in the trace.
void Recorder::switch_away(Thread& t, uint8_t reason) {
  Event e;
  e.kind = EventKind::kSwitch;
  e.tid = static_cast<uint32_t>(t.tid);
  e.switch_reason = reason;
  if (reason != kSwitchPreempted) {
    e.ticks = t.pending.ticks;
    e.rip = t.pending.rip;
    e.nr = t.pending.nr;
  } else {
    flush_buffer(t);
    e.ticks = t.ticks.read();
    user_regs_struct r{};
    if (get_regs(t.tid, &r)) {
      e.rip = r.rip;
      e.blobs.push_back({BlobTag::kRegs, 0, std::string(reinterpret_cast<const char*>(&r), sizeof r)});
    }
  }
  write(e);
  t.slice.disarm();
  t.slice_end = 0;
  running_ = -1;
}

void Recorder::schedule(Thread& t) {
  write_start(t);  // a child that runs before its parent's call returned (vfork)
  if (t.exit_pending) {
    t.exit_pending = false;
    finish_syscall(t);
  }
  int deliver = 0;
  if (t.signal_pending) {
    int sig = t.signal_pending;
    t.signal_pending = 0;
    deliver = on_signal_stop(t, sig);
  }
  t.state = TState::kRunning;
  running_ = t.tid;
  t.slice_end = 0;
  if (t.gone) {
    running_ = -1;
    return;
  }
  resume(t, deliver);
}

void Recorder::on_ptrace_event(Thread& t, int event) {
  switch (event) {
    case PTRACE_EVENT_EXEC: {
      if (t.tid == main_pid_ && !launched_) {
        for (int i = 0; i < 2; ++i) {
          struct stat sb {};
          out_ok_[i] = stat(strprintf("/proc/%d/fd/%d", t.tid, i + 1).c_str(), &sb) == 0;
          out_dev_[i] = sb.st_dev;
          out_ino_[i] = sb.st_ino;
        }
      }
      if (t.tid == main_pid_) launched_ = true;
      // A new program: its preload (if any) announces a new buffer. A filter
      // from before stays on, so the thread still runs freely between stops.
      t.buf_addr = 0;
      t.gadget_ret = 0;
      if (t.main_process) patch_ = PatchState{};
      Event e;
      e.kind = EventKind::kExec;
      e.tid = static_cast<uint32_t>(t.tid);
      e.ticks = t.ticks.read();
      std::error_code ec;
      e.path = fs::read_symlink(strprintf("/proc/%d/exe", t.tid), ec).string();
      if (t.tid == main_pid_ && exe_path_.empty()) exe_path_ = e.path;
      TraceeMem mem;
      if (mem.open(t.tid)) {
        std::string err;
        if (patch_vdso(t.tid, mem, &err) < 0 && !opt_.quiet) warn("cannot patch the vDSO: %s", err.c_str());
        auto auxv = read_auxv(t.tid);
        auto it = auxv.find(AT_RANDOM);
        if (it != auxv.end()) {
          std::string bytes(16, '\0');
          if (mem.read(it->second, bytes.data(), bytes.size())) {
            e.blobs.push_back({BlobTag::kAtRandom, it->second, bytes});
          }
        }
      }
      // The execve call itself is written at its exit stop; the exec event goes right after it.
      if (t.in_syscall) {
        t.exec_event = e;
        t.exec_stashed = true;
      } else {
        write(e);
      }
      break;
    }
    case PTRACE_EVENT_CLONE:
    case PTRACE_EVENT_FORK:
    case PTRACE_EVENT_VFORK: {
      unsigned long child = 0;
      ptrace(PTRACE_GETEVENTMSG, t.tid, nullptr, &child);
      Thread& c = thread(static_cast<pid_t>(child));
      // The filter is inherited. A new thread announces a buffer of its own;
      // a child process has a copy of its parent's, at the same address.
      c.seccomp_mode = t.seccomp_mode;
      c.gadget_ret = t.gadget_ret;
      if (event != PTRACE_EVENT_CLONE) c.buf_addr = t.buf_addr;
      c.main_process = event == PTRACE_EVENT_CLONE && t.main_process;
      Event e;
      e.kind = EventKind::kThreadStart;
      e.tid = static_cast<uint32_t>(c.tid);
      e.parent_tid = static_cast<uint32_t>(t.tid);
      e.new_process = event != PTRACE_EVENT_CLONE;
      e.ticks = t.ticks.read();
      // Written right after the clone call itself (at its exit), or before
      // the child's own first event if the child runs first (vfork).
      c.start_event = e;
      c.start_pending = true;
      if (t.in_syscall) {
        t.started_child = c.tid;
      } else {
        write_start(c);
      }
      break;
    }
    default:
      break;
  }
}

bool Recorder::try_emulate_rdtsc(Thread& t) {
  user_regs_struct r{};
  if (!get_regs(t.tid, &r)) return false;
  unsigned char insn[3] = {};
  if (!read_tracee(t.tid, r.rip, insn, 2)) return false;
  bool is_rdtsc = insn[0] == 0x0f && insn[1] == 0x31;
  bool is_rdtscp = false;
  if (insn[0] == 0x0f && insn[1] == 0x01 && read_tracee(t.tid, r.rip + 2, insn + 2, 1)) {
    is_rdtscp = insn[2] == 0xf9;
  }
  if (!is_rdtsc && !is_rdtscp) return false;

  unsigned aux = 0;
  uint64_t tsc = is_rdtscp ? __rdtscp(&aux) : __rdtsc();
  Event e;
  e.kind = EventKind::kRdtsc;
  e.tid = static_cast<uint32_t>(t.tid);
  e.ticks = t.ticks.read();
  e.rip = r.rip;
  e.tsc = tsc;
  e.tsc_aux = aux;
  e.rdtscp = is_rdtscp;

  // Do what the instruction would have done, then step over it.
  r.rax = tsc & 0xffffffffu;
  r.rdx = tsc >> 32;
  if (is_rdtscp) r.rcx = aux;
  r.rip += is_rdtscp ? 3 : 2;
  if (!set_regs(t.tid, r)) return false;
  write(e);
  return true;
}

int Recorder::on_signal_stop(Thread& t, int sig) {
  siginfo_t si{};
  if (ptrace(PTRACE_GETSIGINFO, t.tid, nullptr, &si) != 0) return 0;  // group-stop
  bool fault = (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP) && si.si_code > 0;
  if (!fault) {
    // An asynchronous signal can wait until a buffered call's record is
    // complete; it is then delivered from there, with its own siginfo.
    if (!leave_preload(t)) return 0;
    ptrace(PTRACE_SETSIGINFO, t.tid, nullptr, &si);
  }
  flush_buffer(t);
  if (sig == SIGSEGV && si.si_code == SI_KERNEL && try_emulate_rdtsc(t)) return 0;
  Event e;
  e.kind = EventKind::kSignal;
  e.tid = static_cast<uint32_t>(t.tid);
  e.ticks = t.ticks.read();
  e.signo = sig;
  e.si_code = si.si_code;
  // Full registers name the exact moment (even part way through a rep
  // instruction), and the siginfo lets replay deliver an identical signal.
  user_regs_struct r{};
  if (get_regs(t.tid, &r)) {
    e.rip = r.rip;
    e.blobs.push_back({BlobTag::kRegs, 0, std::string(reinterpret_cast<const char*>(&r), sizeof r)});
  }
  e.blobs.push_back({BlobTag::kSigInfo, 0, std::string(reinterpret_cast<const char*>(&si), sizeof si)});
  write(e);
  return sig;
}

void Recorder::on_exit(pid_t tid, int status) {
  if (tid == running_) running_ = -1;
  Event e;
  e.kind = EventKind::kExit;
  e.tid = static_cast<uint32_t>(tid);
  e.wait_status = status;
  auto it = threads_.find(tid);
  if (it != threads_.end()) {
    Thread& t = *it->second;
    write_start(t);
    if (t.in_syscall && t.record_pending) {
      t.pending.returned = false;  // died inside the call
      write(t.pending);
    }
    e.ticks = t.ticks.read();
    threads_.erase(it);
  }
  if (launched_ || tid != main_pid_) write(e);
}

void Recorder::make_trace_dir() {
  std::error_code ec;
  if (!opt_.trace_dir.empty()) {
    fs::create_directories(opt_.trace_dir, ec);
    if (ec) die("cannot create %s: %s", opt_.trace_dir.c_str(), ec.message().c_str());
    fs::remove_all(fs::path(opt_.trace_dir) / "files", ec);  // from an older recording
    res_.trace_dir = opt_.trace_dir;
    return;
  }
  std::string root = default_trace_root();
  fs::create_directories(root, ec);
  if (ec) die("cannot create %s: %s", root.c_str(), ec.message().c_str());
  std::string base = fs::path(opt_.argv[0]).filename().string();
  for (int n = 0;; ++n) {
    std::string name = base + "-" + std::to_string(n);
    std::string dir = root + "/" + name;
    if (fs::create_directory(dir, ec)) {
      fs::path latest = fs::path(root) / "latest";
      fs::remove(latest, ec);
      fs::create_directory_symlink(name, latest, ec);
      res_.trace_dir = dir;
      default_dir_ = true;
      return;
    }
    if (ec) die("cannot create %s: %s", dir.c_str(), ec.message().c_str());
  }
}

void Recorder::save_env() {
  std::ofstream f(res_.trace_dir + "/env", std::ios::binary | std::ios::trunc);
  for (char** p = environ; p && *p; ++p) {
    f << *p;
    f.put('\0');
  }
}

void Recorder::save_meta(bool finished) {
  utsname u{};
  uname(&u);
  rlimit stack{};
  getrlimit(RLIMIT_STACK, &stack);
  std::error_code ec;
  Meta m = {
      {"tapedeck_trace_version", std::to_string(kTraceVersion)},
      {"program", opt_.argv[0]},
      {"argc", std::to_string(opt_.argv.size())},
  };
  for (size_t i = 0; i < opt_.argv.size(); ++i) m.push_back({"arg" + std::to_string(i), opt_.argv[i]});
  m.push_back({"cwd", fs::current_path(ec).string()});
  m.push_back({"stack_limit_cur", std::to_string(static_cast<unsigned long long>(stack.rlim_cur))});
  m.push_back({"stack_limit_max", std::to_string(static_cast<unsigned long long>(stack.rlim_max))});
  m.push_back({"ticks_event",
               res_.ticks ? strprintf("0x%llx", static_cast<unsigned long long>(res_.ticks_event))
                          : "none"});
  m.push_back({"cpu", cpu_name_});
  m.push_back({"kernel", u.release});
  m.push_back({"recorded_utc", utc_now()});
  if (finished) {
    m.push_back({"exe", exe_path_});
    m.push_back({"exit_code", std::to_string(res_.exit_code)});
    m.push_back({"events", std::to_string(res_.events)});
    m.push_back({"syscalls", std::to_string(res_.syscalls)});
    m.push_back({"syscalls_in_process", std::to_string(res_.buffered)});
    m.push_back({"patched_libc_sites", std::to_string(res_.patched_sites)});
    m.push_back({"clock_reads", std::to_string(res_.clock_reads)});
    m.push_back({"signals", std::to_string(res_.signals)});
    m.push_back({"threads", std::to_string(res_.threads)});
    m.push_back({"seconds", strprintf("%.6f", res_.seconds)});
  }
  write_meta(res_.trace_dir + "/meta", m);
}

RecordResult Recorder::run() {
  if (opt_.argv.empty()) die("nothing to record");
  cpu_name_ = read_cpu_info().brand;
  if (opt_.use_ticks) {
    Calibration cal = calibrate_ticks();
    if (cal.chosen) {
      res_.ticks = true;
      res_.ticks_event = cal.chosen->raw_config;
    } else if (!opt_.quiet) {
      warn("no exact branch counter here, recording without ticks (see: tapedeck envcheck)");
    }
  }
  make_trace_dir();
  if (!out_.open(res_.trace_dir + "/events")) {
    die("cannot write %s/events: %s", res_.trace_dir.c_str(), strerror(errno));
  }
  // The preload goes into the program's environment (and so into the
  // recorded one, which replay uses), not into ours for longer than the launch.
  EnvOverride preload_env;
  if (opt_.use_buffer && !env_flag("TAPEDECK_NO_BUFFER")) {
    std::string lib = find_preload();
    if (!lib.empty()) {
      const char* cur = getenv("LD_PRELOAD");
      preload_env.set("LD_PRELOAD", cur && *cur ? lib + ":" + cur : lib);
      preload_env.set("TAPEDECK_BUFFER", "1");
    } else if (!opt_.quiet) {
      warn("libtapedeck_preload.so not found next to tapedeck; every system call will stop (slower)");
    }
  }
  save_env();
  save_meta(false);

  LaunchSpec spec;
  spec.argv = opt_.argv;
  spec.output_to_null = opt_.child_output_to_null;
  double t0 = now_seconds();
  main_pid_ = launch_traced(spec);
  if (main_pid_ < 0) die("fork failed: %s", strerror(errno));
  preload_env.restore();

  // Ctrl-C reaches the program through the terminal. We ignore it ourselves
  // so the trace still gets written when the program dies from it.
  struct sigaction ignore {}, old_int{}, old_quit{};
  ignore.sa_handler = SIG_IGN;
  sigaction(SIGINT, &ignore, &old_int);
  sigaction(SIGQUIT, &ignore, &old_quit);

  int st = 0;
  if (waitpid(main_pid_, &st, 0) != main_pid_) die("waitpid failed: %s", strerror(errno));
  if (WIFEXITED(st) && WEXITSTATUS(st) == 126) die("ptrace(PTRACE_TRACEME) failed");
  if (!WIFSTOPPED(st)) die("the program did not stop under ptrace");
  long options = PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL | PTRACE_O_TRACEEXEC | PTRACE_O_TRACECLONE |
                 PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACESECCOMP;
  if (ptrace(PTRACE_SETOPTIONS, main_pid_, nullptr, reinterpret_cast<void*>(options)) != 0) {
    die("PTRACE_SETOPTIONS failed: %s", strerror(errno));
  }
  Thread& first = thread(main_pid_, /*enable_on_exec=*/true);
  first.seen_first_stop = true;
  first.main_process = true;
  first.state = TState::kRunning;
  running_ = main_pid_;
  ptrace(PTRACE_SYSCALL, main_pid_, nullptr, nullptr);

  // The scheduler. With one thread this is a plain ptrace loop. With more,
  // only one thread runs user code at a time: it keeps the CPU until its
  // time slice ends (a branch counter interrupt) or it enters a system call
  // that may block. Each hand-over is written to the trace as a switch event
  // at its exact position, so replay can interleave the threads identically.
  int main_status = 0;
  for (;;) {
    while (!deferred_exits_.empty()) {
      auto [tid, status] = deferred_exits_.back();
      deferred_exits_.pop_back();
      on_exit(tid, status);
      if (tid == main_pid_) main_status = status;
    }
    if (running_ < 0) {
      if (Thread* next = pick_next()) {
        schedule(*next);
        continue;
      }
      // Nobody runnable: every live thread waits in a system call, or none are left.
    }
    double w0 = now_seconds();
    pid_t tid = waitpid(-1, &st, __WALL);
    wait_seconds_ += now_seconds() - w0;
    if (tid < 0) {
      if (errno == EINTR) continue;
      if (errno == ECHILD) break;
      die("waitpid failed: %s", strerror(errno));
    }
    stops_++;
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
      on_exit(tid, st);
      if (tid == main_pid_) main_status = st;
      continue;
    }
    if (!WIFSTOPPED(st)) continue;

    Thread& t = thread(tid);
    int sig = WSTOPSIG(st);
    int event = (st >> 16) & 0xffff;
    static const bool debug_sched = env_flag("TAPEDECK_DEBUG_SCHED");
    if (debug_sched) {
      fprintf(stderr, "sched: stop tid %d sig %d event %d state %d in_syscall %d nr %llu | running %d runq %zu\n",
              tid, sig, event, static_cast<int>(t.state), t.in_syscall ? 1 : 0,
              static_cast<unsigned long long>(t.pending.nr), running_, runq_.size());
    }

    if (sig == SIGSTOP && !t.seen_first_stop) {  // a new thread, created stopped
      t.seen_first_stop = true;
      if (t.tid == running_) {
        resume(t, 0);
      } else {
        make_runnable(t);
      }
      continue;
    }
    if (t.tid != running_) {
      // Off the CPU: a thread waiting in a system call came back, or got a
      // signal there. It waits for the CPU like everyone else.
      if (sig == kSyscallStopSig || (sig == SIGTRAP && event == PTRACE_EVENT_SECCOMP)) {
        on_syscall_stop(t);
      } else if (sig == SIGTRAP && event != 0) {
        on_ptrace_event(t, event);
        if (t.state == TState::kInSyscall) {
          // An event inside a call it is still in (a vfork parent learning of
          // its child, say): straight back into the call.
          resume(t, 0);
          continue;
        }
      } else if (sig != kTicksInterruptSignal) {
        t.signal_pending = sig;
      }
      make_runnable(t);
      continue;
    }

    int deliver = 0;
    if (sig == kSyscallStopSig || (sig == SIGTRAP && event == PTRACE_EVENT_SECCOMP)) {
      on_syscall_stop(t);
      if (t.in_syscall && t.record_pending && multi_threaded() && may_block(t.pending)) {
        switch_away(t, kSwitchBlocked);
        t.state = TState::kInSyscall;
        resume(t, 0);  // into the system call; it may sleep there while others run
        continue;
      }
    } else if (sig == SIGTRAP && event != 0) {
      on_ptrace_event(t, event);
      if (event == PTRACE_EVENT_VFORK && t.record_pending) {
        // vfork: the parent now waits inside the call until the child execs or
        // exits, so the child must run. The call is complete as far as the
        // program can tell (its result is the child's id): write it, then the
        // child's start, then a switch that parks the parent here.
        t.pending.ret = static_cast<int64_t>(t.started_child);
        t.pending.returned = true;
        write(t.pending);
        t.record_pending = false;
        if (auto it = threads_.find(t.started_child); it != threads_.end()) write_start(*it->second);
        t.started_child = 0;
        switch_away(t, kSwitchVfork);
        t.state = TState::kInSyscall;
        resume(t, 0);
        continue;
      }
    } else if (sig == kTicksInterruptSignal) {
      siginfo_t si{};
      ptrace(PTRACE_GETSIGINFO, t.tid, nullptr, &si);
      bool slice_over = si.si_code > 0 && si.si_code <= 6 && t.slice_end && t.ticks.read() + 1000 >= t.slice_end;
      if (slice_over && multi_threaded()) {
        if (!leave_preload(t)) continue;
        switch_away(t, kSwitchPreempted);
        make_runnable(t);
        continue;
      }
      if (!(si.si_code > 0 && si.si_code <= 6)) deliver = on_signal_stop(t, sig);  // the program's own SIGSTKFLT
      if (t.gone) continue;
    } else {
      deliver = on_signal_stop(t, sig);
    }
    if (t.gone) continue;
    resume(t, deliver);
  }
  res_.seconds = now_seconds() - t0;
  if (env_flag("TAPEDECK_DEBUG_PRELOAD")) {
    warn("%llu ptrace stops; %.1f ms waiting for the program, %.1f ms patching, %.1f ms saving mapped files",
         static_cast<unsigned long long>(stops_), wait_seconds_ * 1000, patch_seconds_ * 1000, mapping_seconds_ * 1000);
  }
  sigaction(SIGINT, &old_int, nullptr);
  sigaction(SIGQUIT, &old_quit, nullptr);

  out_.close();
  res_.trace_bytes = out_.bytes_written();
  res_.started = launched_;
  res_.exit_code = WIFEXITED(main_status) ? WEXITSTATUS(main_status) : 128 + WTERMSIG(main_status);
  if (!launched_) {
    std::error_code ec;
    if (default_dir_) fs::remove_all(res_.trace_dir, ec);
    return res_;
  }
  save_meta(true);
  return res_;
}

}  // namespace

std::string default_trace_root() {
  const char* dir = getenv("TAPEDECK_DIR");
  if (dir && *dir) return dir;
  const char* xdg = getenv("XDG_DATA_HOME");
  if (xdg && *xdg) return std::string(xdg) + "/tapedeck";
  const char* home = getenv("HOME");
  return std::string(home ? home : ".") + "/.local/share/tapedeck";
}

RecordResult record(const RecordOptions& opt) {
  Recorder r(opt);
  return r.run();
}

}  // namespace td
