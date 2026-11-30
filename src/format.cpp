#include "format.hpp"

#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "syscalls.hpp"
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

}  // namespace

std::string signal_name(int sig) {
  const char* n = sigabbrev_np(sig);
  return n ? std::string("SIG") + n : strprintf("signal %d", sig);
}

std::string format_call(const Event& e) {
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
  return s + ")";
}

std::string format_event(const Event& e) {
  switch (e.kind) {
    case EventKind::kExec:
      return "exec " + e.path;
    case EventKind::kSyscall: {
      std::string s = format_call(e);
      if (!e.returned) return s + " = ?";
      if (e.buffered) {
        std::string r = e.ret < 0 && e.ret > -4096 ? "-1 " + errno_name(static_cast<int>(-e.ret)) : std::to_string(e.ret);
        return s + " = " + r + "  (in process)";
      }
      if (e.ret < 0 && e.ret > -4096) {
        s += " = -1 " + errno_name(static_cast<int>(-e.ret));
      } else if (syscall_returns_address(e.nr)) {
        s += strprintf(" = 0x%llx", static_cast<unsigned long long>(e.ret));
      } else {
        s += " = " + std::to_string(e.ret);
      }
      if (e.find_blob(BlobTag::kPatch)) s += "  (libc site rerouted to the preload)";
      return s;
    }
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
      if (WIFSIGNALED(e.wait_status)) return "killed by " + signal_name(WTERMSIG(e.wait_status));
      return strprintf("exited with code %d", WEXITSTATUS(e.wait_status));
    case EventKind::kSwitch:
      if (e.switch_reason == kSwitchBlocked) {
        return "gives up the CPU: waiting in " + syscall_name(e.nr) + "()";
      }
      if (e.switch_reason == kSwitchVfork) return "gives up the CPU: waits for its vfork child to exec or exit";
      return strprintf("gives up the CPU: time slice over  at 0x%llx", static_cast<unsigned long long>(e.rip));
  }
  return "?";
}

}  // namespace td
