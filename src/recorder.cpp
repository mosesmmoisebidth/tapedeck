// tapedeck recorder.
//
// The program runs as a ptrace child with address randomisation off and
// rdtsc set to fault. We stop it at every system call entry and exit, and at
// every signal. Each stop becomes one event in the trace, stamped with the
// thread's tick count (retired conditional branches in user space).
#include "recorder.hpp"

#include <fcntl.h>
#include <signal.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <x86intrin.h>

#include <cerrno>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <map>
#include <memory>

#include "perf_ticks.hpp"
#include "syscalls.hpp"
#include "trace.hpp"
#include "util.hpp"

namespace fs = std::filesystem;

namespace td {
namespace {

// Kernel ABI of PTRACE_GET_SYSCALL_INFO (Linux 5.3+). Declared here so the
// build does not depend on which libc headers happen to define it.
constexpr int kPtraceGetSyscallInfo = 0x420e;
constexpr uint8_t kSyscallInfoEntry = 1;
constexpr uint8_t kSyscallInfoExit = 2;
struct SyscallInfo {
  uint8_t op;
  uint8_t pad[3];
  uint32_t arch;
  uint64_t instruction_pointer;
  uint64_t stack_pointer;
  union {
    struct {
      uint64_t nr;
      uint64_t args[6];
    } entry;
    struct {
      int64_t rval;
      uint8_t is_error;
    } exit;
    struct {
      uint64_t nr;
      uint64_t args[6];
      uint32_t ret_data;
    } seccomp;
  };
};

constexpr int kSyscallStopSig = SIGTRAP | 0x80;

long pt(int request, pid_t pid, void* addr, void* data) {
  return ptrace(static_cast<__ptrace_request>(request), pid, addr, data);
}

struct Thread {
  pid_t tid = 0;
  TicksCounter ticks;
  bool seen_first_stop = false;  // every new tracee starts with a SIGSTOP we swallow
  bool in_syscall = false;
  bool record_pending = false;  // false for the launcher's own calls before exec
  Event pending;                // the system call waiting for its exit stop
};

// Forks the program. The child sets itself up for recording, stops, and
// waits for us before exec'ing the real program.
pid_t spawn(const std::vector<std::string>& argv, bool output_to_null) {
  std::vector<char*> cargv;
  for (const std::string& s : argv) cargv.push_back(const_cast<char*>(s.c_str()));
  cargv.push_back(nullptr);

  fflush(stdout);
  fflush(stderr);
  pid_t pid = fork();
  if (pid != 0) return pid;

  if (output_to_null) {
    int fd = ::open("/dev/null", O_WRONLY);
    if (fd >= 0) {
      dup2(fd, 1);
      dup2(fd, 2);
      close(fd);
    }
  }
  personality(personality(0xffffffff) | ADDR_NO_RANDOMIZE);  // same addresses every run
  prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0);               // rdtsc faults, so we see it
  if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0) _exit(126);
  raise(SIGSTOP);
  execvp(cargv[0], cargv.data());
  fprintf(stderr, "tapedeck: cannot run %s: %s\n", cargv[0], strerror(errno));
  _exit(127);
}

std::string utc_now() {
  char buf[32];
  time_t t = time(nullptr);
  tm tmv{};
  gmtime_r(&t, &tmv);
  strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tmv);
  return buf;
}

class Recorder {
 public:
  explicit Recorder(const RecordOptions& o) : opt_(o) {}
  RecordResult run();

 private:
  Thread& thread(pid_t tid, bool enable_on_exec = false);
  void write(const Event& e);
  void on_syscall_stop(Thread& t);
  void on_ptrace_event(Thread& t, int event);
  int on_signal_stop(Thread& t, int sig);
  void on_exit(pid_t tid, int status);
  bool try_emulate_rdtsc(Thread& t);
  void capture_inputs(pid_t tid, Event& e);
  void make_trace_dir();
  void save_meta(bool finished);

  const RecordOptions& opt_;
  RecordResult res_;
  TraceWriter out_;
  std::map<pid_t, std::unique_ptr<Thread>> threads_;
  pid_t main_pid_ = -1;
  bool launched_ = false;  // the main program has been exec'd
  bool default_dir_ = false;
  std::string cpu_name_;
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
    case EventKind::kSyscall: res_.syscalls++; break;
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
      if (!read_tracee(tid, e.args[1] + 8 * i, &ptr, sizeof ptr) || ptr == 0) break;
      std::string s;
      read_tracee_string(tid, ptr, &s, 256);
      if (i) list += '\0';
      list += s;
    }
    e.blobs.push_back({BlobTag::kStringList, 1, list});
  }
}

void Recorder::on_syscall_stop(Thread& t) {
  SyscallInfo info{};
  if (pt(kPtraceGetSyscallInfo, t.tid, reinterpret_cast<void*>(sizeof info), &info) <= 0) {
    if (!opt_.quiet) warn("PTRACE_GET_SYSCALL_INFO failed for thread %d", t.tid);
    return;
  }
  if (info.op == kSyscallInfoEntry) {
    Event& e = t.pending;
    e = Event{};
    e.kind = EventKind::kSyscall;
    e.tid = static_cast<uint32_t>(t.tid);
    e.ticks = t.ticks.read();
    e.rip = info.instruction_pointer;
    e.nr = info.entry.nr;
    for (int i = 0; i < 6; ++i) e.args[i] = info.entry.args[i];
    // Before the first exec, the child is still running tapedeck's own
    // launcher code. Only its final execve belongs in the trace.
    t.record_pending = launched_ || t.tid != main_pid_ || e.nr == SYS_execve;
    if (t.record_pending) capture_inputs(t.tid, e);
    if (syscall_never_returns(e.nr)) {
      e.returned = false;
      if (t.record_pending) write(e);
      t.in_syscall = false;
      return;
    }
    t.in_syscall = true;
  } else if (info.op == kSyscallInfoExit) {
    if (!t.in_syscall) return;
    t.in_syscall = false;
    t.pending.ret = info.exit.rval;
    t.pending.returned = true;
    // A failed execve from the launcher (execvp searching PATH) is noise.
    bool launcher_noise = t.tid == main_pid_ && t.pending.nr == SYS_execve && !launched_;
    if (t.record_pending && !launcher_noise) write(t.pending);
  }
}

void Recorder::on_ptrace_event(Thread& t, int event) {
  switch (event) {
    case PTRACE_EVENT_EXEC: {
      if (t.tid == main_pid_) launched_ = true;
      Event e;
      e.kind = EventKind::kExec;
      e.tid = static_cast<uint32_t>(t.tid);
      e.ticks = t.ticks.read();
      std::error_code ec;
      e.path = fs::read_symlink(strprintf("/proc/%d/exe", t.tid), ec).string();
      write(e);
      break;
    }
    case PTRACE_EVENT_CLONE:
    case PTRACE_EVENT_FORK:
    case PTRACE_EVENT_VFORK: {
      unsigned long child = 0;
      ptrace(PTRACE_GETEVENTMSG, t.tid, nullptr, &child);
      Thread& c = thread(static_cast<pid_t>(child));
      Event e;
      e.kind = EventKind::kThreadStart;
      e.tid = static_cast<uint32_t>(c.tid);
      e.parent_tid = static_cast<uint32_t>(t.tid);
      e.new_process = event != PTRACE_EVENT_CLONE;
      e.ticks = t.ticks.read();
      write(e);
      break;
    }
    default:
      break;
  }
}

bool Recorder::try_emulate_rdtsc(Thread& t) {
  user_regs_struct r{};
  if (ptrace(PTRACE_GETREGS, t.tid, nullptr, &r) != 0) return false;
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
  if (ptrace(PTRACE_SETREGS, t.tid, nullptr, &r) != 0) return false;
  write(e);
  return true;
}

int Recorder::on_signal_stop(Thread& t, int sig) {
  siginfo_t si{};
  if (ptrace(PTRACE_GETSIGINFO, t.tid, nullptr, &si) != 0) return 0;  // group-stop
  if (sig == SIGSEGV && si.si_code == SI_KERNEL && try_emulate_rdtsc(t)) return 0;
  Event e;
  e.kind = EventKind::kSignal;
  e.tid = static_cast<uint32_t>(t.tid);
  e.ticks = t.ticks.read();
  e.signo = sig;
  e.si_code = si.si_code;
  user_regs_struct r{};
  if (ptrace(PTRACE_GETREGS, t.tid, nullptr, &r) == 0) e.rip = r.rip;
  write(e);
  return sig;
}

void Recorder::on_exit(pid_t tid, int status) {
  Event e;
  e.kind = EventKind::kExit;
  e.tid = static_cast<uint32_t>(tid);
  e.wait_status = status;
  auto it = threads_.find(tid);
  if (it != threads_.end()) {
    Thread& t = *it->second;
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

void Recorder::save_meta(bool finished) {
  utsname u{};
  uname(&u);
  std::error_code ec;
  Meta m = {
      {"tapedeck_trace_version", std::to_string(kTraceVersion)},
      {"program", opt_.argv[0]},
      {"argc", std::to_string(opt_.argv.size())},
  };
  for (size_t i = 0; i < opt_.argv.size(); ++i) m.push_back({"arg" + std::to_string(i), opt_.argv[i]});
  m.push_back({"cwd", fs::current_path(ec).string()});
  m.push_back({"ticks_event", res_.ticks ? strprintf("0x%llx", static_cast<unsigned long long>(
                                                                   res_.ticks_event))
                                         : "none"});
  m.push_back({"cpu", cpu_name_});
  m.push_back({"kernel", u.release});
  m.push_back({"recorded_utc", utc_now()});
  if (finished) {
    m.push_back({"exit_code", std::to_string(res_.exit_code)});
    m.push_back({"events", std::to_string(res_.events)});
    m.push_back({"syscalls", std::to_string(res_.syscalls)});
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
  save_meta(false);

  double t0 = now_seconds();
  main_pid_ = spawn(opt_.argv, opt_.child_output_to_null);
  if (main_pid_ < 0) die("fork failed: %s", strerror(errno));

  // Ctrl-C reaches the program through the terminal. We ignore it ourselves
  // so the trace still gets written when the program dies from it.
  struct sigaction ignore{}, old_int{}, old_quit{};
  ignore.sa_handler = SIG_IGN;
  sigaction(SIGINT, &ignore, &old_int);
  sigaction(SIGQUIT, &ignore, &old_quit);

  int st = 0;
  if (waitpid(main_pid_, &st, 0) != main_pid_) die("waitpid failed: %s", strerror(errno));
  if (WIFEXITED(st) && WEXITSTATUS(st) == 126) die("ptrace(PTRACE_TRACEME) failed");
  if (!WIFSTOPPED(st)) die("the program did not stop under ptrace");
  long options = PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL | PTRACE_O_TRACEEXEC |
                 PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK;
  if (ptrace(PTRACE_SETOPTIONS, main_pid_, nullptr, reinterpret_cast<void*>(options)) != 0) {
    die("PTRACE_SETOPTIONS failed: %s", strerror(errno));
  }
  thread(main_pid_, /*enable_on_exec=*/true).seen_first_stop = true;
  ptrace(PTRACE_SYSCALL, main_pid_, nullptr, nullptr);

  int main_status = 0;
  for (;;) {
    pid_t tid = waitpid(-1, &st, __WALL);
    if (tid < 0) {
      if (errno == EINTR) continue;
      if (errno == ECHILD) break;
      die("waitpid failed: %s", strerror(errno));
    }
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
      on_exit(tid, st);
      if (tid == main_pid_) main_status = st;
      continue;
    }
    if (!WIFSTOPPED(st)) continue;

    Thread& t = thread(tid);
    int sig = WSTOPSIG(st);
    int event = (st >> 16) & 0xffff;
    int deliver = 0;
    if (sig == kSyscallStopSig) {
      on_syscall_stop(t);
    } else if (sig == SIGTRAP && event != 0) {
      on_ptrace_event(t, event);
    } else if (sig == SIGSTOP && !t.seen_first_stop) {
      t.seen_first_stop = true;
    } else {
      deliver = on_signal_stop(t, sig);
    }
    if (ptrace(PTRACE_SYSCALL, tid, nullptr, reinterpret_cast<void*>(static_cast<long>(deliver))) !=
            0 &&
        errno != ESRCH && !opt_.quiet) {
      warn("cannot resume thread %d: %s", tid, strerror(errno));
    }
  }
  res_.seconds = now_seconds() - t0;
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
