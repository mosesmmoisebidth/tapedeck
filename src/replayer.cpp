// tapedeck replayer.
//
// Starts the recorded program again, with the recorded arguments, environment,
// working directory and stack limit, address randomisation off and rdtsc set
// to fault. Then it walks the trace in step with the program:
//
//   - At each system call entry, the call must be the next recorded event:
//     same number, same arguments, same instruction pointer and, with a
//     hardware counter, the same number of retired conditional branches.
//     Anything else is a divergence, reported with both sides.
//   - Most calls are emulated: the kernel is told to skip them (orig_rax = -1)
//     and at the exit stop we write back the recorded result and every byte
//     the kernel wrote into memory.
//   - Calls that shape the process (mmap, brk, mprotect, signal state) are
//     really performed. File mappings become anonymous mappings at the
//     recorded address, filled from the copy saved in the trace.
//   - Every rdtsc faults again and gets the recorded value.
#include "replayer.hpp"

#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sstream>
#include <vector>

#include "format.hpp"
#include "launch.hpp"
#include "perf_ticks.hpp"
#include "ptrace_abi.hpp"
#include "syscall_model.hpp"
#include "syscalls.hpp"
#include "trace.hpp"
#include "tracee.hpp"
#include "util.hpp"

namespace td {
namespace {

constexpr size_t kNone = SIZE_MAX;

class Replayer {
 public:
  explicit Replayer(const ReplayOptions& o) : opt_(o) {}
  ReplayResult run();

 private:
  bool load();
  const Event* peek() const { return pos_ < ev_.size() ? &ev_[pos_] : nullptr; }
  void diverge(const std::string& what);
  bool check_position(const Event& e, uint64_t rip, const char* what);
  void on_syscall_entry(const SyscallInfo& info);
  void on_syscall_exit();
  void on_exec();
  int on_signal(int sig);
  void on_exit(int status);
  void apply_mem_writes(const Event& e);
  void fill_mapping(const Event& e);
  void echo_output(const Event& e);

  const ReplayOptions& opt_;
  ReplayResult res_;
  std::vector<Event> ev_;
  std::map<std::string, std::string> meta_;
  std::vector<std::string> env_;
  size_t pos_ = 0;
  pid_t pid_ = -1;
  uint32_t rec_pid_ = 0;
  TraceeMem mem_;
  TicksCounter ticks_;
  uint64_t ticks_config_ = 0;
  bool launched_ = false;
  bool diverged_ = false;
  size_t pending_ = kNone;
  ReplayMode pending_mode_ = ReplayMode::kEmulate;
  bool pending_emulated_ = false;
};

bool Replayer::load() {
  std::string warning;
  if (!read_trace_events(opt_.trace_dir + "/events", &ev_, &res_.error, &warning)) return false;
  meta_ = read_meta(opt_.trace_dir + "/meta");
  if (meta_.empty()) {
    res_.error = "no meta file in " + opt_.trace_dir;
    return false;
  }
  if (!meta_.count("exit_code")) {
    res_.error = "this recording did not finish (the recorder was stopped)";
    return false;
  }
  std::string env = read_text_file(opt_.trace_dir + "/env");
  size_t start = 0;
  while (start < env.size()) {
    size_t end = env.find('\0', start);
    if (end == std::string::npos) end = env.size();
    env_.push_back(env.substr(start, end - start));
    start = end + 1;
  }
  for (const Event& e : ev_) {
    if (e.kind == EventKind::kThreadStart) {
      res_.error = "this recording starts another thread or process; replaying those arrives in Phase 7";
      return false;
    }
  }
  if (ev_.empty() || ev_[0].kind != EventKind::kSyscall || ev_[0].nr != SYS_execve ||
      !ev_[0].find_blob(BlobTag::kStringArg, 0)) {
    res_.error = "the recording does not start with the program's execve";
    return false;
  }
  rec_pid_ = ev_[0].tid;
  res_.total_events = ev_.size();
  return true;
}

void Replayer::diverge(const std::string& what) {
  if (diverged_) return;
  diverged_ = true;
  res_.divergence = strprintf("at event %zu of %zu: ", pos_, ev_.size()) + what;
}

bool Replayer::check_position(const Event& e, uint64_t rip, const char* what) {
  if (e.rip != rip) {
    diverge(strprintf("%s happened at address 0x%llx, the recording has it at 0x%llx", what,
                      static_cast<unsigned long long>(rip),
                      static_cast<unsigned long long>(e.rip)));
    return false;
  }
  if (res_.ticks_checked && e.ticks != kNoTicks) {
    uint64_t now = ticks_.read();
    if (now != e.ticks) {
      diverge(strprintf("%s came after %llu conditional branches, the recording has %llu", what,
                        static_cast<unsigned long long>(now),
                        static_cast<unsigned long long>(e.ticks)));
      return false;
    }
  }
  return true;
}

void Replayer::on_syscall_entry(const SyscallInfo& info) {
  if (!launched_) {
    // The launcher's own execve of the program: the first recorded event.
    if (info.entry.nr != SYS_execve) {
      diverge("the launcher made an unexpected system call");
      return;
    }
    pending_ = pos_++;
    pending_mode_ = ReplayMode::kExec;
    pending_emulated_ = false;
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

  size_t idx = pos_++;
  ReplayMode mode = record_blocks(e->nr) ? ReplayMode::kEmulate : replay_mode(e->nr);
  user_regs_struct r{};
  if (!get_regs(pid_, &r)) {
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
        // Same address, same protection, but anonymous: the file's bytes come from the trace.
        uint64_t flags = e->args[3];
        flags &= ~static_cast<uint64_t>(0x0f);  // MAP_TYPE
        flags &= ~static_cast<uint64_t>(MAP_FIXED_NOREPLACE | MAP_HUGETLB | (0x3full << 26));
        flags |= MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
        r.rdi = static_cast<uint64_t>(e->ret);
        r.r10 = flags;
        r.r8 = ~0ull;  // fd -1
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
    case ReplayMode::kSignalSelf: {
      // Signals the program sends itself must reach the replayed process.
      uint32_t a0 = static_cast<uint32_t>(e->args[0]);
      uint32_t a1 = static_cast<uint32_t>(e->args[1]);
      if (e->nr == SYS_tgkill && a0 == rec_pid_ && a1 == rec_pid_) {
        r.rdi = r.rsi = static_cast<uint64_t>(pid_);
        changed = true;
      } else if ((e->nr == SYS_kill || e->nr == SYS_tkill) && a0 == rec_pid_) {
        r.rdi = static_cast<uint64_t>(pid_);
        changed = true;
      } else {
        emulate = true;
      }
      break;
    }
    case ReplayMode::kUnsupported:
      diverge("the program starts a thread or process; replaying those arrives in Phase 7");
      return;
    default:
      break;
  }
  if (emulate) {
    r.orig_rax = ~0ull;  // the kernel skips the call
    changed = true;
  }
  if (changed && !set_regs(pid_, r)) {
    diverge("cannot set the registers");
    return;
  }
  if (syscall_never_returns(e->nr)) return;  // exit/exit_group: no exit stop
  pending_ = idx;
  pending_mode_ = mode;
  pending_emulated_ = emulate;
}

void Replayer::on_syscall_exit() {
  if (pending_ == kNone) return;
  const Event& e = ev_[pending_];
  pending_ = kNone;
  user_regs_struct r{};
  if (!get_regs(pid_, &r)) {
    diverge("cannot read the registers");
    return;
  }
  if (pending_emulated_) {
    r.rax = static_cast<uint64_t>(e.ret);
    if (!set_regs(pid_, r)) diverge("cannot set the registers");
    apply_mem_writes(e);
    echo_output(e);
    res_.emulated++;
    return;
  }
  res_.executed++;
  int64_t got = static_cast<int64_t>(r.rax);
  // Argument registers we rewrote at the entry stop must hold the program's
  // own values again, or its register state would differ from the recording.
  auto restore_args = [&]() {
    r.rdi = e.args[0];
    r.rsi = e.args[1];
    r.rdx = e.args[2];
    r.r10 = e.args[3];
    r.r8 = e.args[4];
    r.r9 = e.args[5];
  };
  switch (pending_mode_) {
    case ReplayMode::kExecuteThenSetResult:
    case ReplayMode::kSignalSelf:
      restore_args();
      r.rax = static_cast<uint64_t>(e.ret);
      if (!set_regs(pid_, r)) diverge("cannot set the registers");
      return;
    case ReplayMode::kMmap:
    case ReplayMode::kMremap:
      if (got != e.ret) {
        diverge(strprintf("%s returned 0x%llx, the recording had 0x%llx", syscall_name(e.nr).c_str(),
                          static_cast<unsigned long long>(got), static_cast<unsigned long long>(e.ret)));
        return;
      }
      restore_args();
      if (!set_regs(pid_, r)) diverge("cannot set the registers");
      if (pending_mode_ == ReplayMode::kMmap) fill_mapping(e);
      return;
    default:
      if (e.nr == SYS_rt_sigreturn) return;  // rax is the restored register, not a result
      if (got != e.ret) {
        diverge(strprintf("%s returned %lld, the recording had %lld", syscall_name(e.nr).c_str(),
                          static_cast<long long>(got), static_cast<long long>(e.ret)));
      }
      return;
  }
}

void Replayer::on_exec() {
  launched_ = true;
  if (!mem_.open(pid_)) {
    diverge("cannot open the program's memory");
    return;
  }
  const Event* e = peek();
  if (!e || e->kind != EventKind::kExec) {
    diverge("the program exec'd, but the recording has no exec here");
    return;
  }
  pos_++;
  std::string err;
  if (patch_vdso(pid_, mem_, &err) < 0) {
    diverge("cannot patch the vDSO: " + err);
    return;
  }
  if (const Blob* b = e->find_blob(BlobTag::kAtRandom)) {
    auto auxv = read_auxv(pid_);
    auto it = auxv.find(AT_RANDOM);
    if (it == auxv.end() || it->second != b->key) {
      diverge("the program's startup stack is laid out differently than in the recording");
      return;
    }
    mem_.write(b->key, b->data.data(), b->data.size());
  }
}

int Replayer::on_signal(int sig) {
  siginfo_t si{};
  if (ptrace(PTRACE_GETSIGINFO, pid_, nullptr, &si) != 0) return 0;  // group-stop
  user_regs_struct r{};
  if (!get_regs(pid_, &r)) {
    diverge("cannot read the registers");
    return 0;
  }
  if (sig == SIGSEGV && si.si_code == SI_KERNEL) {
    unsigned char insn[3] = {};
    if (mem_.read(r.rip, insn, 2)) {
      bool is_rdtsc = insn[0] == 0x0f && insn[1] == 0x31;
      bool is_rdtscp = insn[0] == 0x0f && insn[1] == 0x01 && mem_.read(r.rip + 2, insn + 2, 1) &&
                       insn[2] == 0xf9;
      if (is_rdtsc || is_rdtscp) {
        const Event* e = peek();
        if (!e || e->kind != EventKind::kRdtsc) {
          diverge("the program read the clock (rdtsc), the recording has " +
                  (e ? format_event(*e) : std::string("nothing more")) + " here");
          return 0;
        }
        if (!check_position(*e, r.rip, "this clock read")) return 0;
        pos_++;
        r.rax = e->tsc & 0xffffffffu;
        r.rdx = e->tsc >> 32;
        if (is_rdtscp) r.rcx = e->tsc_aux;
        r.rip += is_rdtscp ? 3 : 2;
        if (!set_regs(pid_, r)) diverge("cannot set the registers");
        res_.clock_reads++;
        return 0;
      }
    }
  }
  const Event* e = peek();
  if (!e || e->kind != EventKind::kSignal || e->signo != sig) {
    diverge("the program received " + signal_name(sig) + ", the recording has " +
            (e ? format_event(*e) : std::string("nothing more")) + " here");
    return 0;
  }
  if (!check_position(*e, r.rip, signal_name(sig).c_str())) return 0;
  pos_++;
  res_.signals++;
  return sig;
}

void Replayer::on_exit(int status) {
  res_.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
  const Event* e = peek();
  if (!e || e->kind != EventKind::kExit) {
    diverge("the program ended, but the recording continues with " +
            (e ? format_event(*e) : std::string("nothing")));
    return;
  }
  pos_++;
  if (e->wait_status != status) {
    Event got;
    got.kind = EventKind::kExit;
    got.wait_status = status;
    diverge("the program " + format_event(got) + ", the recording " + format_event(*e));
  }
}

void Replayer::apply_mem_writes(const Event& e) {
  for (const Blob& b : e.blobs) {
    if (b.tag != BlobTag::kMemWrite) continue;
    if (!mem_.write(b.key, b.data.data(), b.data.size())) {
      diverge(strprintf("cannot write %zu recorded bytes at 0x%llx", b.data.size(),
                        static_cast<unsigned long long>(b.key)));
      return;
    }
  }
}

void Replayer::fill_mapping(const Event& e) {
  const Blob* b = e.find_blob(BlobTag::kMappedFile);
  if (!b) return;
  std::string path = opt_.trace_dir + "/files/" + b->data;
  int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    diverge("the saved copy of a mapped file is missing: " + path);
    return;
  }
  struct stat st {};
  fstat(fd, &st);
  uint64_t file_size = static_cast<uint64_t>(st.st_size);
  uint64_t offset = b->key;
  uint64_t len = offset < file_size ? std::min<uint64_t>(e.args[1], file_size - offset) : 0;
  std::vector<char> buf(1 << 20);
  uint64_t done = 0;
  while (done < len) {
    size_t chunk = static_cast<size_t>(std::min<uint64_t>(buf.size(), len - done));
    ssize_t n = pread64(fd, buf.data(), chunk, static_cast<off64_t>(offset + done));
    if (n <= 0 || !mem_.write(static_cast<uint64_t>(e.ret) + done, buf.data(), static_cast<size_t>(n))) {
      diverge("cannot fill a file mapping from " + path);
      break;
    }
    done += static_cast<uint64_t>(n);
  }
  ::close(fd);
}

void Replayer::echo_output(const Event& e) {
  if (!opt_.echo_output || e.ret <= 0) return;
  int fd = static_cast<int>(e.args[0]);
  if (fd != 1 && fd != 2) return;
  auto out = [&](uint64_t addr, uint64_t len) {
    std::vector<char> buf(static_cast<size_t>(std::min<uint64_t>(len, 1 << 20)));
    while (len > 0) {
      size_t chunk = static_cast<size_t>(std::min<uint64_t>(len, buf.size()));
      if (!mem_.read(addr, buf.data(), chunk)) return;
      if (::write(fd, buf.data(), chunk) < 0) return;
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
    if (!count || !mem_.read(e.args[1], iov.data(), iov.size() * sizeof(iovec))) return;
    for (const iovec& v : iov) {
      if (!total) break;
      uint64_t n = std::min<uint64_t>(total, v.iov_len);
      out(reinterpret_cast<uint64_t>(v.iov_base), n);
      total -= n;
    }
  }
}

ReplayResult Replayer::run() {
  if (!load()) return res_;

  LaunchSpec spec;
  int argc = atoi(meta_["argc"].c_str());
  for (int i = 0; i < argc; ++i) spec.argv.push_back(meta_["arg" + std::to_string(i)]);
  spec.exec_path = ev_[0].find_blob(BlobTag::kStringArg, 0)->data;
  spec.env = env_;
  spec.cwd = meta_["cwd"];
  if (meta_.count("stack_limit_cur")) {
    spec.set_stack_limit = true;
    spec.stack_cur = strtoull(meta_["stack_limit_cur"].c_str(), nullptr, 10);
    spec.stack_max = strtoull(meta_["stack_limit_max"].c_str(), nullptr, 10);
  }
  spec.output_to_null = true;  // all output comes from the trace

  if (meta_["ticks_event"] != "none") {
    ticks_config_ = strtoull(meta_["ticks_event"].c_str(), nullptr, 16);
    Calibration cal = calibrate_ticks();
    if (cal.chosen && cal.chosen->raw_config == ticks_config_) {
      res_.ticks_checked = true;
    } else {
      warn("this recording used branch counter 0x%llx, which is not exact here; ticks will not be checked",
           static_cast<unsigned long long>(ticks_config_));
    }
  }

  double t0 = now_seconds();
  pid_ = launch_traced(spec);
  if (pid_ < 0) {
    res_.error = strprintf("fork failed: %s", strerror(errno));
    return res_;
  }
  int st = 0;
  if (waitpid(pid_, &st, 0) != pid_ || !WIFSTOPPED(st)) {
    res_.error = "the program did not start under ptrace";
    return res_;
  }
  long options = PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL | PTRACE_O_TRACEEXEC;
  if (ptrace(PTRACE_SETOPTIONS, pid_, nullptr, reinterpret_cast<void*>(options)) != 0) {
    res_.error = strprintf("PTRACE_SETOPTIONS failed: %s", strerror(errno));
    kill(pid_, SIGKILL);
    waitpid(pid_, &st, 0);
    return res_;
  }
  if (res_.ticks_checked && !ticks_.open(pid_, ticks_config_, /*enable_on_exec=*/true)) {
    res_.ticks_checked = false;
  }
  ptrace(PTRACE_SYSCALL, pid_, nullptr, nullptr);

  bool alive = true;
  while (alive) {
    if (waitpid(pid_, &st, __WALL) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (WIFEXITED(st) || WIFSIGNALED(st)) {
      on_exit(st);
      alive = false;
      break;
    }
    if (!WIFSTOPPED(st)) continue;
    int sig = WSTOPSIG(st);
    int event = (st >> 16) & 0xffff;
    int deliver = 0;
    if (sig == kSyscallStopSig) {
      SyscallInfo info{};
      if (!get_syscall_info(pid_, &info)) {
        diverge("PTRACE_GET_SYSCALL_INFO failed");
      } else if (info.op == kSyscallInfoEntry) {
        on_syscall_entry(info);
      } else if (info.op == kSyscallInfoExit) {
        on_syscall_exit();
      }
    } else if (sig == SIGTRAP && event == PTRACE_EVENT_EXEC) {
      on_exec();
    } else if (sig == SIGTRAP && event != 0) {
      // No other ptrace events are expected in a single-threaded replay.
    } else {
      deliver = on_signal(sig);
    }
    if (diverged_) break;
    ptrace(PTRACE_SYSCALL, pid_, nullptr, reinterpret_cast<void*>(static_cast<long>(deliver)));
  }
  if (alive) {
    kill(pid_, SIGKILL);
    while (waitpid(pid_, &st, __WALL) > 0 && !(WIFEXITED(st) || WIFSIGNALED(st))) {
    }
  }
  res_.seconds = now_seconds() - t0;
  res_.matched = pos_;
  if (!diverged_ && pos_ != ev_.size()) {
    diverge(strprintf("the replay ended with %zu recorded events left", ev_.size() - pos_));
  }
  res_.ok = !diverged_;
  return res_;
}

}  // namespace

ReplayResult replay(const ReplayOptions& opt) {
  Replayer r(opt);
  return r.run();
}

}  // namespace td
