// tapedeck: inspecting and changing a stopped tracee.
#pragma once

#include <sys/types.h>
#include <sys/user.h>

#include <cstdint>
#include <map>
#include <string>

namespace td {

// Reads and writes a stopped tracee's memory through /proc/PID/mem. Writes
// work even on read-only and executable pages, which is what lets replay
// fill mappings and patch code. Reopen after every exec.
class TraceeMem {
 public:
  TraceeMem() = default;
  ~TraceeMem();
  TraceeMem(const TraceeMem&) = delete;
  TraceeMem& operator=(const TraceeMem&) = delete;

  bool open(pid_t pid);
  void close();
  bool is_open() const { return fd_ >= 0; }
  bool read(uint64_t addr, void* buf, size_t len) const;
  bool write(uint64_t addr, const void* buf, size_t len) const;

 private:
  int fd_ = -1;
};

// The auxiliary vector the kernel passed to the program (AT_* -> value).
std::map<uint64_t, uint64_t> read_auxv(pid_t pid);

bool get_regs(pid_t pid, user_regs_struct* r);
bool set_regs(pid_t pid, const user_regs_struct& r);

// Overwrites the vDSO clock functions with the stubs in asm/vdso_stubs.S so
// they make real system calls. Returns how many functions were patched
// (0 if there is no vDSO), or -1 with `error` set. If `syscall_insn` is not
// null, it receives the address of a `syscall` instruction inside one of the
// stubs, which replay uses to make the program perform calls of our own.
int patch_vdso(pid_t pid, const TraceeMem& mem, std::string* error,
               uint64_t* syscall_insn = nullptr);

// Debug registers DR0 to DR7 of a stopped thread.
bool set_debugreg(pid_t pid, int index, uint64_t value);
uint64_t get_debugreg(pid_t pid, int index);

}  // namespace td
