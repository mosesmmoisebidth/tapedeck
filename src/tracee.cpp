#include "tracee.hpp"

#include <elf.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <unistd.h>

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <set>
#include <sstream>

#include "util.hpp"

extern "C" {
extern const unsigned char td_stub_clock_gettime[], td_stub_clock_gettime_end[];
extern const unsigned char td_stub_gettimeofday[], td_stub_gettimeofday_end[];
extern const unsigned char td_stub_time[], td_stub_time_end[];
extern const unsigned char td_stub_getcpu[], td_stub_getcpu_end[];
extern const unsigned char td_stub_clock_getres[], td_stub_clock_getres_end[];
}

namespace td {

TraceeMem::~TraceeMem() { close(); }

bool TraceeMem::open(pid_t pid) {
  close();
  fd_ = ::open(strprintf("/proc/%d/mem", pid).c_str(), O_RDWR | O_CLOEXEC);
  return fd_ >= 0;
}

void TraceeMem::close() {
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
}

bool TraceeMem::read(uint64_t addr, void* buf, size_t len) const {
  auto* p = static_cast<unsigned char*>(buf);
  while (len > 0) {
    ssize_t n = pread64(fd_, p, len, static_cast<off64_t>(addr));
    if (n <= 0) return false;
    p += n;
    addr += static_cast<uint64_t>(n);
    len -= static_cast<size_t>(n);
  }
  return true;
}

bool TraceeMem::write(uint64_t addr, const void* buf, size_t len) const {
  const auto* p = static_cast<const unsigned char*>(buf);
  while (len > 0) {
    ssize_t n = pwrite64(fd_, p, len, static_cast<off64_t>(addr));
    if (n <= 0) return false;
    p += n;
    addr += static_cast<uint64_t>(n);
    len -= static_cast<size_t>(n);
  }
  return true;
}

std::map<uint64_t, uint64_t> read_auxv(pid_t pid) {
  std::map<uint64_t, uint64_t> out;
  std::string data = read_text_file(strprintf("/proc/%d/auxv", pid));
  for (size_t off = 0; off + 16 <= data.size(); off += 16) {
    uint64_t type = 0, value = 0;
    memcpy(&type, data.data() + off, 8);
    memcpy(&value, data.data() + off + 8, 8);
    if (type == AT_NULL) break;
    out[type] = value;
  }
  return out;
}

bool get_regs(pid_t pid, user_regs_struct* r) {
  return ptrace(PTRACE_GETREGS, pid, nullptr, r) == 0;
}

bool set_regs(pid_t pid, const user_regs_struct& r) {
  return ptrace(PTRACE_SETREGS, pid, nullptr, &r) == 0;
}

bool set_debugreg(pid_t pid, int index, uint64_t value) {
  long off = static_cast<long>(offsetof(struct user, u_debugreg) + static_cast<size_t>(index) * sizeof(long));
  return ptrace(PTRACE_POKEUSER, pid, reinterpret_cast<void*>(off), reinterpret_cast<void*>(value)) == 0;
}

uint64_t get_debugreg(pid_t pid, int index) {
  long off = static_cast<long>(offsetof(struct user, u_debugreg) + static_cast<size_t>(index) * sizeof(long));
  return static_cast<uint64_t>(ptrace(PTRACE_PEEKUSER, pid, reinterpret_cast<void*>(off), nullptr));
}

int patch_vdso(pid_t pid, const TraceeMem& mem, std::string* error, uint64_t* syscall_insn) {
  struct Stub {
    const char* symbol;
    const unsigned char* begin;
    const unsigned char* end;
  };
  const Stub stubs[] = {
      {"__vdso_clock_gettime", td_stub_clock_gettime, td_stub_clock_gettime_end},
      {"__vdso_gettimeofday", td_stub_gettimeofday, td_stub_gettimeofday_end},
      {"__vdso_time", td_stub_time, td_stub_time_end},
      {"__vdso_getcpu", td_stub_getcpu, td_stub_getcpu_end},
      {"__vdso_clock_getres", td_stub_clock_getres, td_stub_clock_getres_end},
  };

  auto auxv = read_auxv(pid);
  auto it = auxv.find(AT_SYSINFO_EHDR);
  if (it == auxv.end() || it->second == 0) return 0;
  uint64_t base = it->second;

  uint64_t size = 0;
  std::istringstream maps(read_text_file(strprintf("/proc/%d/maps", pid)));
  std::string line;
  while (std::getline(maps, line)) {
    if (line.find("[vdso]") == std::string::npos) continue;
    unsigned long long lo = 0, hi = 0;
    if (sscanf(line.c_str(), "%llx-%llx", &lo, &hi) == 2 && lo == base) size = hi - lo;
  }
  if (size < sizeof(Elf64_Ehdr) || size > (1u << 20)) {
    *error = "cannot find the [vdso] mapping";
    return -1;
  }
  std::string img(size, '\0');
  if (!mem.read(base, img.data(), size)) {
    *error = "cannot read the vDSO";
    return -1;
  }
  const char* d = img.data();
  const auto* eh = reinterpret_cast<const Elf64_Ehdr*>(d);
  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64) {
    *error = "the vDSO is not a 64-bit ELF image";
    return -1;
  }

  // Symbol values are relative to the image's link address.
  uint64_t link_base = 0;
  for (unsigned i = 0; i < eh->e_phnum; ++i) {
    uint64_t off = eh->e_phoff + static_cast<uint64_t>(i) * eh->e_phentsize;
    if (off + sizeof(Elf64_Phdr) > size) break;
    const auto* ph = reinterpret_cast<const Elf64_Phdr*>(d + off);
    if (ph->p_type == PT_LOAD) {
      link_base = ph->p_vaddr - ph->p_offset;
      break;
    }
  }
  uint64_t bias = base - link_base;

  if (eh->e_shoff == 0 || eh->e_shoff + static_cast<uint64_t>(eh->e_shnum) * sizeof(Elf64_Shdr) > size) {
    *error = "the vDSO has no section headers";
    return -1;
  }
  const auto* sh = reinterpret_cast<const Elf64_Shdr*>(d + eh->e_shoff);
  std::set<uint64_t> patched;
  for (unsigned i = 0; i < eh->e_shnum; ++i) {
    if (sh[i].sh_type != SHT_DYNSYM || sh[i].sh_link >= eh->e_shnum) continue;
    const Elf64_Shdr& strtab = sh[sh[i].sh_link];
    if (sh[i].sh_offset + sh[i].sh_size > size || strtab.sh_offset + strtab.sh_size > size) continue;
    const auto* syms = reinterpret_cast<const Elf64_Sym*>(d + sh[i].sh_offset);
    size_t nsyms = sh[i].sh_size / sizeof(Elf64_Sym);
    for (size_t k = 0; k < nsyms; ++k) {
      if (syms[k].st_name >= strtab.sh_size) continue;
      const char* name = d + strtab.sh_offset + syms[k].st_name;
      for (const Stub& s : stubs) {
        size_t len = static_cast<size_t>(s.end - s.begin);
        if (strcmp(name, s.symbol) != 0) continue;
        if (syms[k].st_size != 0 && syms[k].st_size < len) continue;
        uint64_t addr = bias + syms[k].st_value;
        if (patched.count(addr)) continue;
        if (!mem.write(addr, s.begin, len)) {
          *error = strprintf("cannot write the stub for %s", s.symbol);
          return -1;
        }
        patched.insert(addr);
        if (syscall_insn && *syscall_insn == 0) *syscall_insn = addr + 5;  // after "mov eax, NR"
      }
    }
  }
  return static_cast<int>(patched.size());
}

}  // namespace td
