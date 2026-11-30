// tapedeck: the bits of the ptrace ABI we use that libc headers may not have.
#pragma once

#include <signal.h>
#include <sys/ptrace.h>
#include <sys/types.h>

#include <cstdint>

namespace td {

// PTRACE_GET_SYSCALL_INFO (Linux 5.3+), with the kernel's struct layout.
inline constexpr int kPtraceGetSyscallInfo = 0x420e;
inline constexpr uint8_t kSyscallInfoEntry = 1;
inline constexpr uint8_t kSyscallInfoExit = 2;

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

// The stop signal of a syscall-stop when PTRACE_O_TRACESYSGOOD is set.
inline constexpr int kSyscallStopSig = SIGTRAP | 0x80;

inline bool get_syscall_info(pid_t pid, SyscallInfo* info) {
  return ptrace(static_cast<__ptrace_request>(kPtraceGetSyscallInfo), pid,
                reinterpret_cast<void*>(sizeof *info), info) > 0;
}

}  // namespace td
