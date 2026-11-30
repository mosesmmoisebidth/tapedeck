#include "debuginfo.hpp"

#include <dwarf.h>
#include <elfutils/libdw.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>

#include "util.hpp"

namespace studio {
namespace {

struct Sym {
  uint64_t addr;
  uint64_t size;
  std::string name;
};

struct Module {
  std::string path;
  std::string name;
  uint64_t bias = 0;
  uint64_t lo = UINT64_MAX;
  uint64_t hi = 0;
  int fd = -1;
  Elf* elf = nullptr;
  Dwarf* dwarf = nullptr;
  Dwarf_CFI* cfi = nullptr;
  std::vector<Sym> syms;  // sorted by address
};

struct LineRow {
  uint64_t addr;
  int file;
  int line;
  bool stmt;
  bool end;
};

struct Func {
  uint64_t lo;
  uint64_t hi;
  std::string name;
  Dwarf_Off die;
};

// DWARF register number -> user_regs_struct field (x86-64 System V numbering).
bool dwarf_reg(const user_regs_struct& r, int n, uint64_t* v) {
  switch (n) {
    case 0: *v = r.rax; return true;
    case 1: *v = r.rdx; return true;
    case 2: *v = r.rcx; return true;
    case 3: *v = r.rbx; return true;
    case 4: *v = r.rsi; return true;
    case 5: *v = r.rdi; return true;
    case 6: *v = r.rbp; return true;
    case 7: *v = r.rsp; return true;
    case 8: *v = r.r8; return true;
    case 9: *v = r.r9; return true;
    case 10: *v = r.r10; return true;
    case 11: *v = r.r11; return true;
    case 12: *v = r.r12; return true;
    case 13: *v = r.r13; return true;
    case 14: *v = r.r14; return true;
    case 15: *v = r.r15; return true;
    case 16: *v = r.rip; return true;
    default: return false;
  }
}

void set_dwarf_reg(user_regs_struct& r, int n, uint64_t v) {
  switch (n) {
    case 3: r.rbx = v; break;
    case 6: r.rbp = v; break;
    case 7: r.rsp = v; break;
    case 12: r.r12 = v; break;
    case 13: r.r13 = v; break;
    case 14: r.r14 = v; break;
    case 15: r.r15 = v; break;
    default: break;
  }
}

// Follows typedefs and qualifiers to describe a variable's type.
void describe_type(Dwarf_Die* type, VarInfo* v) {
  std::string prefix;
  Dwarf_Die cur = *type;
  for (int depth = 0; depth < 16; ++depth) {
    int tag = dwarf_tag(&cur);
    const char* name = dwarf_diename(&cur);
    Dwarf_Attribute attr;
    Dwarf_Word bytes = 0;
    if (dwarf_formudata(dwarf_attr_integrate(&cur, DW_AT_byte_size, &attr), &bytes) != 0) bytes = 0;
    switch (tag) {
      case DW_TAG_base_type: {
        Dwarf_Word enc = 0;
        dwarf_formudata(dwarf_attr_integrate(&cur, DW_AT_encoding, &attr), &enc);
        v->size = static_cast<int>(bytes);
        switch (enc) {
          case DW_ATE_signed: v->kind = VarInfo::kSigned; break;
          case DW_ATE_unsigned: v->kind = VarInfo::kUnsigned; break;
          case DW_ATE_float: v->kind = VarInfo::kFloat; break;
          case DW_ATE_signed_char:
          case DW_ATE_unsigned_char: v->kind = VarInfo::kChar; break;
          case DW_ATE_boolean: v->kind = VarInfo::kBool; break;
          default: v->kind = VarInfo::kOther; break;
        }
        if (v->type.empty()) v->type = prefix + (name ? name : "?");
        return;
      }
      case DW_TAG_pointer_type: {
        v->kind = VarInfo::kPointer;
        v->size = 8;
        if (v->type.empty()) {
          Dwarf_Die pointee;
          std::string inner = "void";
          if (dwarf_attr_integrate(&cur, DW_AT_type, &attr) && dwarf_formref_die(&attr, &pointee)) {
            const char* pn = dwarf_diename(&pointee);
            if (pn) inner = pn;
          }
          v->type = prefix + inner + " *";
        }
        return;
      }
      case DW_TAG_typedef:
        if (v->type.empty() && name) v->type = prefix + name;
        break;
      case DW_TAG_const_type: prefix = "const " + prefix; break;
      case DW_TAG_volatile_type: prefix = "volatile " + prefix; break;
      case DW_TAG_structure_type:
      case DW_TAG_union_type:
      case DW_TAG_class_type:
      case DW_TAG_enumeration_type:
      case DW_TAG_array_type:
        v->kind = tag == DW_TAG_enumeration_type ? VarInfo::kSigned : VarInfo::kOther;
        v->size = static_cast<int>(bytes);
        if (v->type.empty()) {
          const char* kw = tag == DW_TAG_structure_type ? "struct " : tag == DW_TAG_union_type ? "union " : "";
          v->type = prefix + kw + (name ? name : (tag == DW_TAG_array_type ? "array" : "?"));
        }
        return;
      default:
        break;
    }
    Dwarf_Die next;
    if (!dwarf_attr_integrate(&cur, DW_AT_type, &attr) || !dwarf_formref_die(&attr, &next)) {
      if (v->type.empty()) v->type = prefix + "void";
      return;
    }
    cur = next;
  }
}

}  // namespace

struct DebugInfo::Impl {
  std::vector<Module> modules;  // [0] is the program
  std::vector<std::string> files;
  std::map<std::string, int> file_index;
  std::vector<LineRow> lines;  // sorted by address
  std::vector<Func> funcs;     // sorted by address
  struct Global {
    VarInfo info;
  };
  std::vector<VarInfo> global_vars;
  mutable std::mutex source_mu;
  mutable std::map<std::string, std::string> sources;

  ~Impl() {
    for (Module& m : modules) {
      if (m.dwarf) dwarf_end(m.dwarf);
      if (m.elf) elf_end(m.elf);
      if (m.fd >= 0) close(m.fd);
    }
  }

  bool open_module(Module& m, uint64_t map_start) {
    m.fd = ::open(m.path.c_str(), O_RDONLY | O_CLOEXEC);
    if (m.fd < 0) return false;
    m.elf = elf_begin(m.fd, ELF_C_READ_MMAP, nullptr);
    if (!m.elf) return false;
    // Load bias: where the first loadable segment ended up.
    size_t nph = 0;
    elf_getphdrnum(m.elf, &nph);
    uint64_t first_vaddr = UINT64_MAX;
    for (size_t i = 0; i < nph; ++i) {
      GElf_Phdr ph;
      if (!gelf_getphdr(m.elf, static_cast<int>(i), &ph) || ph.p_type != PT_LOAD) continue;
      first_vaddr = std::min<uint64_t>(first_vaddr, ph.p_vaddr & ~0xfffull);
      m.hi = std::max<uint64_t>(m.hi, ph.p_vaddr + ph.p_memsz);
      m.lo = std::min<uint64_t>(m.lo, ph.p_vaddr);
    }
    if (first_vaddr == UINT64_MAX) return false;
    m.bias = map_start - first_vaddr;
    m.lo += m.bias;
    m.hi += m.bias;
    // Function symbols.
    Elf_Scn* scn = nullptr;
    while ((scn = elf_nextscn(m.elf, scn)) != nullptr) {
      GElf_Shdr sh;
      if (!gelf_getshdr(scn, &sh) || (sh.sh_type != SHT_SYMTAB && sh.sh_type != SHT_DYNSYM)) continue;
      Elf_Data* data = elf_getdata(scn, nullptr);
      if (!data || sh.sh_entsize == 0) continue;
      size_t n = sh.sh_size / sh.sh_entsize;
      for (size_t i = 0; i < n; ++i) {
        GElf_Sym s;
        if (!gelf_getsym(data, static_cast<int>(i), &s) || GELF_ST_TYPE(s.st_info) != STT_FUNC || s.st_value == 0) continue;
        const char* name = elf_strptr(m.elf, sh.sh_link, s.st_name);
        if (name && *name) m.syms.push_back({s.st_value + m.bias, s.st_size, name});
      }
    }
    std::sort(m.syms.begin(), m.syms.end(), [](const Sym& a, const Sym& b) { return a.addr < b.addr; });
    m.syms.erase(std::unique(m.syms.begin(), m.syms.end(), [](const Sym& a, const Sym& b) { return a.addr == b.addr; }),
                 m.syms.end());
    m.cfi = dwarf_getcfi_elf(m.elf);
    return true;
  }

  int intern(const char* f) {
    std::string s = f ? f : "?";
    auto it = file_index.find(s);
    if (it != file_index.end()) return it->second;
    int idx = static_cast<int>(files.size());
    files.push_back(s);
    file_index[s] = idx;
    return idx;
  }

  void load_dwarf(Module& m) {
    m.dwarf = dwarf_begin_elf(m.elf, DWARF_C_READ, nullptr);
    if (!m.dwarf) return;
    Dwarf_Off off = 0, next = 0;
    size_t hsize = 0;
    while (dwarf_nextcu(m.dwarf, off, &next, &hsize, nullptr, nullptr, nullptr) == 0) {
      Dwarf_Die cu;
      if (dwarf_offdie(m.dwarf, off + hsize, &cu)) {
        Dwarf_Lines* dl = nullptr;
        size_t n = 0;
        if (dwarf_getsrclines(&cu, &dl, &n) == 0) {
          for (size_t i = 0; i < n; ++i) {
            Dwarf_Line* l = dwarf_onesrcline(dl, i);
            Dwarf_Addr a = 0;
            int ln = 0;
            bool stmt = false, end = false;
            dwarf_lineaddr(l, &a);
            dwarf_lineno(l, &ln);
            dwarf_linebeginstatement(l, &stmt);
            dwarf_lineendsequence(l, &end);
            lines.push_back({a + m.bias, intern(dwarf_linesrc(l, nullptr, nullptr)), ln, stmt, end});
          }
        }
        Dwarf_Die child;
        if (dwarf_child(&cu, &child) == 0) {
          do {
            int tag = dwarf_tag(&child);
            if (tag == DW_TAG_subprogram) {
              Dwarf_Addr lo = 0, hi = 0;
              if (dwarf_lowpc(&child, &lo) == 0 && dwarf_highpc(&child, &hi) == 0) {
                const char* name = dwarf_diename(&child);
                funcs.push_back({lo + m.bias, hi + m.bias, name ? name : "?", dwarf_dieoffset(&child)});
              }
            } else if (tag == DW_TAG_variable && global_vars.size() < 256) {
              VarInfo v;
              if (describe_var(m, &child, 0, &v) && v.where == VarInfo::kGlobal) global_vars.push_back(v);
            }
          } while (dwarf_siblingof(&child, &child) == 0);
        }
      }
      off = next;
    }
    std::stable_sort(lines.begin(), lines.end(), [](const LineRow& a, const LineRow& b) { return a.addr < b.addr; });
    std::sort(funcs.begin(), funcs.end(), [](const Func& a, const Func& b) { return a.lo < b.lo; });
  }

  bool describe_var(const Module& m, Dwarf_Die* die, uint64_t pc, VarInfo* v) const {
    const char* name = dwarf_diename(die);
    if (!name) return false;
    v->name = name;
    v->param = dwarf_tag(die) == DW_TAG_formal_parameter;
    Dwarf_Attribute attr;
    Dwarf_Die type;
    if (dwarf_attr_integrate(die, DW_AT_type, &attr) && dwarf_formref_die(&attr, &type)) {
      describe_type(&type, v);
    } else {
      v->type = "?";
    }
    if (!dwarf_attr_integrate(die, DW_AT_location, &attr)) return true;
    Dwarf_Op* ops = nullptr;
    size_t nops = 0;
    int got = dwarf_getlocation_addr(&attr, pc ? pc - m.bias : 0, &ops, &nops, 1);
    if (got < 1 || nops < 1) {
      // A global has a single expression, not a list.
      if (dwarf_getlocation(&attr, &ops, &nops) != 0 || nops < 1) return true;
    }
    if (ops[0].atom == DW_OP_fbreg) {
      v->where = VarInfo::kFrame;
      v->frame_offset = static_cast<int64_t>(ops[0].number);
    } else if (ops[0].atom == DW_OP_addr) {
      v->where = VarInfo::kGlobal;
      v->addr = ops[0].number + m.bias;
    }
    return true;
  }

  const Module* module_for(uint64_t pc) const {
    for (const Module& m : modules) {
      if (pc >= m.lo && pc < m.hi) return &m;
    }
    return nullptr;
  }

  const Func* func_for(uint64_t pc) const {
    auto it = std::upper_bound(funcs.begin(), funcs.end(), pc, [](uint64_t p, const Func& f) { return p < f.lo; });
    if (it == funcs.begin()) return nullptr;
    --it;
    return pc < it->hi ? &*it : nullptr;
  }

  // CFA (and optionally the caller's registers) at `pc` from the CFI.
  bool cfi_step(const Module& m, uint64_t pc, const user_regs_struct& r, MemoryReader* mem, uint64_t* cfa,
                user_regs_struct* caller) const {
    if (!m.cfi) return false;
    Dwarf_Frame* frame = nullptr;
    if (dwarf_cfi_addrframe(m.cfi, pc - m.bias, &frame) != 0 || !frame) return false;
    bool ok = false;
    Dwarf_Op* ops = nullptr;
    size_t nops = 0;
    if (dwarf_frame_cfa(frame, &ops, &nops) == 0 && nops >= 1) {
      // libdw encodes "register + offset" as DW_OP_bregx (number = register,
      // number2 = offset); a plain DW_OP_bregN can appear too.
      uint64_t base = 0;
      if (ops[0].atom == DW_OP_bregx && dwarf_reg(r, static_cast<int>(ops[0].number), &base)) {
        *cfa = base + ops[0].number2;
        ok = true;
      } else if (ops[0].atom >= DW_OP_breg0 && ops[0].atom <= DW_OP_breg31 &&
                 dwarf_reg(r, ops[0].atom - DW_OP_breg0, &base)) {
        *cfa = base + ops[0].number;
        ok = true;
      }
    }
    if (ok && caller && mem) {
      *caller = r;
      const int saved[] = {3, 6, 12, 13, 14, 15};  // rbx, rbp, r12-r15: callee-saved
      for (int reg : saved) {
        Dwarf_Op mem_ops[3];
        Dwarf_Op* rops = nullptr;
        size_t rn = 0;
        if (dwarf_frame_register(frame, reg, mem_ops, &rops, &rn) != 0) continue;
        if (rn == 0) continue;  // same value or undefined: keep what we have
        if (rops[0].atom != DW_OP_call_frame_cfa) continue;
        uint64_t loc = *cfa;
        if (rn >= 2 && rops[1].atom == DW_OP_plus_uconst) loc += rops[1].number;
        bool is_value = rops[rn - 1].atom == DW_OP_stack_value;
        uint64_t v = loc;
        if (!is_value && !mem->read(loc, &v, sizeof v)) continue;
        set_dwarf_reg(*caller, reg, v);
      }
    }
    free(frame);
    return ok;
  }
};

DebugInfo::DebugInfo() : impl_(std::make_unique<Impl>()) { elf_version(EV_CURRENT); }
DebugInfo::~DebugInfo() = default;

bool DebugInfo::load_program(const std::string& path, uint64_t map_start, std::string* error) {
  Module m;
  m.path = path;
  m.name = path.substr(path.find_last_of('/') + 1);
  if (!impl_->open_module(m, map_start)) {
    *error = "cannot read " + path;
    return false;
  }
  impl_->modules.insert(impl_->modules.begin(), std::move(m));
  impl_->load_dwarf(impl_->modules.front());
  return true;
}

void DebugInfo::add_library(const std::string& path, const std::string& name, uint64_t map_start) {
  Module m;
  m.path = path;
  m.name = name;
  if (impl_->open_module(m, map_start)) impl_->modules.push_back(std::move(m));
}

bool DebugInfo::has_lines() const { return !impl_->lines.empty(); }

bool DebugInfo::lookup(uint64_t pc, SourceLoc* out) const {
  const auto& L = impl_->lines;
  auto it = std::upper_bound(L.begin(), L.end(), pc, [](uint64_t p, const LineRow& r) { return p < r.addr; });
  if (it == L.begin()) return false;
  --it;
  if (it->end) return false;
  if (!impl_->func_for(pc)) return false;
  out->file = impl_->files[static_cast<size_t>(it->file)];
  out->line = it->line;
  return true;
}

uint64_t DebugInfo::line_address(const std::string& file, int line) const {
  uint64_t best = 0;
  for (const LineRow& r : impl_->lines) {
    if (r.line == line && r.stmt && !r.end && impl_->files[static_cast<size_t>(r.file)] == file) {
      if (best == 0 || r.addr < best) best = r.addr;
    }
  }
  return best;
}

std::vector<std::pair<int, uint64_t>> DebugInfo::file_lines(const std::string& file) const {
  std::map<int, std::vector<uint64_t>> addrs;
  for (const LineRow& r : impl_->lines) {
    if (!r.stmt || r.end || impl_->files[static_cast<size_t>(r.file)] != file) continue;
    addrs[r.line].push_back(r.addr);
  }
  std::vector<std::pair<int, uint64_t>> out;
  for (auto& [line, list] : addrs) {
    std::sort(list.begin(), list.end());
    list.erase(std::unique(list.begin(), list.end()), list.end());
    uint64_t a = list.front();
    // On a function's opening line, break after the prologue, like gdb:
    // before it the arguments are not in their stack slots yet.
    const Func* f = impl_->func_for(a);
    if (f && f->lo == a && list.size() > 1 && list[1] < f->hi) a = list[1];
    out.push_back({line, a});
  }
  return out;
}

uint64_t DebugInfo::breakpoint_address(const std::string& function) const {
  uint64_t lo = function_address(function);
  if (!lo) return 0;
  std::vector<uint64_t> st = function_statements(lo);
  // The second statement of the function is the first one after the prologue.
  if (st.size() > 1 && st[0] == lo) return st[1];
  return lo;
}

std::vector<uint64_t> DebugInfo::function_statements(uint64_t pc) const {
  std::vector<uint64_t> out;
  const Func* f = impl_->func_for(pc);
  if (!f) return out;
  for (const LineRow& r : impl_->lines) {
    if (r.addr >= f->lo && r.addr < f->hi && r.stmt && !r.end) out.push_back(r.addr);
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

bool DebugInfo::function_range(uint64_t pc, uint64_t* lo, uint64_t* hi, std::string* name) const {
  if (const Func* f = impl_->func_for(pc)) {
    *lo = f->lo;
    *hi = f->hi;
    *name = f->name;
    return true;
  }
  const Module* m = impl_->module_for(pc);
  if (!m) return false;
  auto it = std::upper_bound(m->syms.begin(), m->syms.end(), pc, [](uint64_t p, const Sym& s) { return p < s.addr; });
  if (it == m->syms.begin()) return false;
  --it;
  uint64_t end = it->size ? it->addr + it->size : (std::next(it) != m->syms.end() ? std::next(it)->addr : it->addr + 64);
  if (pc >= end) return false;
  *lo = it->addr;
  *hi = end;
  *name = it->name;
  return true;
}

uint64_t DebugInfo::function_address(const std::string& name) const {
  for (const Func& f : impl_->funcs) {
    if (f.name == name) return f.lo;
  }
  for (const Module& m : impl_->modules) {
    for (const Sym& s : m.syms) {
      if (s.name == name) return s.addr;
    }
  }
  return 0;
}

std::string DebugInfo::symbolize(uint64_t addr) const {
  const Module* m = impl_->module_for(addr);
  if (!m) return "";
  uint64_t lo = 0, hi = 0;
  std::string name;
  if (!function_range(addr, &lo, &hi, &name)) return m == &impl_->modules.front() ? "" : m->name;
  std::string s = (m == &impl_->modules.front() ? "" : m->name + "!") + name;
  if (addr > lo) s += td::strprintf("+0x%llx", static_cast<unsigned long long>(addr - lo));
  return s;
}

std::vector<VarInfo> DebugInfo::variables_at(uint64_t pc) const {
  std::vector<VarInfo> out;
  const Func* f = impl_->func_for(pc);
  if (!f || impl_->modules.empty() || !impl_->modules.front().dwarf) return out;
  const Module& m = impl_->modules.front();
  Dwarf_Die fn;
  if (!dwarf_offdie(m.dwarf, f->die, &fn)) return out;
  // Walk the function's DIE, entering lexical blocks that contain pc.
  std::vector<Dwarf_Die> stack{fn};
  while (!stack.empty()) {
    Dwarf_Die scope = stack.back();
    stack.pop_back();
    Dwarf_Die child;
    if (dwarf_child(&scope, &child) != 0) continue;
    do {
      int tag = dwarf_tag(&child);
      if (tag == DW_TAG_formal_parameter || tag == DW_TAG_variable) {
        VarInfo v;
        if (impl_->describe_var(m, &child, pc, &v)) out.push_back(v);
      } else if (tag == DW_TAG_lexical_block && dwarf_haspc(&child, pc - m.bias) == 1) {
        stack.push_back(child);
      }
    } while (dwarf_siblingof(&child, &child) == 0);
  }
  std::stable_sort(out.begin(), out.end(), [](const VarInfo& a, const VarInfo& b) { return a.param > b.param; });
  return out;
}

std::vector<VarInfo> DebugInfo::globals() const { return impl_->global_vars; }

bool DebugInfo::frame_base(uint64_t pc, const user_regs_struct& regs, uint64_t cfa, uint64_t* out) const {
  const Func* f = impl_->func_for(pc);
  if (!f || impl_->modules.empty() || !impl_->modules.front().dwarf) return false;
  const Module& m = impl_->modules.front();
  Dwarf_Die fn;
  Dwarf_Attribute attr;
  if (!dwarf_offdie(m.dwarf, f->die, &fn) || !dwarf_attr_integrate(&fn, DW_AT_frame_base, &attr)) return false;
  Dwarf_Op* ops = nullptr;
  size_t nops = 0;
  if (dwarf_getlocation(&attr, &ops, &nops) != 0 || nops < 1) return false;
  if (ops[0].atom == DW_OP_call_frame_cfa) {
    *out = cfa;
    return true;
  }
  if (ops[0].atom >= DW_OP_breg0 && ops[0].atom <= DW_OP_breg31) {
    uint64_t base = 0;
    if (!dwarf_reg(regs, ops[0].atom - DW_OP_breg0, &base)) return false;
    *out = base + ops[0].number;
    return true;
  }
  return false;
}

std::vector<Frame> DebugInfo::unwind(const user_regs_struct& regs, MemoryReader& mem, int max_frames) const {
  std::vector<Frame> frames;
  user_regs_struct r = regs;
  for (int i = 0; i < max_frames; ++i) {
    Frame f;
    f.pc = r.rip;
    // Caller frames point after the call; look up the call itself.
    uint64_t at = i == 0 ? r.rip : r.rip - 1;
    uint64_t lo = 0, hi = 0;
    if (!function_range(at, &lo, &hi, &f.function)) f.function = symbolize(at);
    f.has_loc = lookup(at, &f.loc);
    const Module* m = impl_->module_for(at);
    uint64_t cfa = 0;
    user_regs_struct caller{};
    if (m && impl_->cfi_step(*m, at, r, &mem, &cfa, &caller)) {
      f.cfa = cfa;
      frames.push_back(f);
      uint64_t ret = 0;
      if (!mem.read(cfa - 8, &ret, sizeof ret) || ret == 0) break;
      caller.rsp = cfa;
      caller.rip = ret;
      r = caller;
    } else {
      // No CFI here: follow the frame pointer chain.
      if (r.rbp == 0) {
        frames.push_back(f);
        break;
      }
      uint64_t saved_rbp = 0, ret = 0;
      f.cfa = r.rbp + 16;
      frames.push_back(f);
      if (!mem.read(r.rbp, &saved_rbp, 8) || !mem.read(r.rbp + 8, &ret, 8) || ret == 0) break;
      r.rsp = r.rbp + 16;
      r.rbp = saved_rbp;
      r.rip = ret;
    }
    if (frames.size() >= 2 && frames.back().cfa <= frames[frames.size() - 2].cfa) break;  // not moving outwards
  }
  return frames;
}

const std::string& DebugInfo::source(const std::string& file) const {
  std::lock_guard<std::mutex> lock(impl_->source_mu);
  auto it = impl_->sources.find(file);
  if (it != impl_->sources.end()) return it->second;
  return impl_->sources[file] = td::read_text_file(file);
}

}  // namespace studio
