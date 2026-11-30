// tapedeck studio: debug information (DWARF line tables, functions,
// variables, call frame information) for the replayed program, via elfutils.
#pragma once

#include <sys/user.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace studio {

struct SourceLoc {
  std::string file;  // full path from the line table
  int line = 0;
};

struct VarInfo {
  std::string name;
  std::string type;
  int size = 0;  // bytes
  enum Kind { kSigned, kUnsigned, kFloat, kPointer, kChar, kBool, kOther } kind = kOther;
  enum Where { kFrame, kGlobal, kNowhere } where = kNowhere;
  int64_t frame_offset = 0;  // from the function's frame base
  uint64_t addr = 0;         // globals, load bias applied
  bool param = false;
};

struct Frame {
  uint64_t pc = 0;
  uint64_t cfa = 0;  // canonical frame address: rsp just before the call into this frame
  std::string function;
  SourceLoc loc;
  bool has_loc = false;
};

// Reads the stopped program's memory. The engine implements it.
struct MemoryReader {
  virtual bool read(uint64_t addr, void* buf, size_t len) = 0;
  virtual ~MemoryReader() = default;
};

class DebugInfo {
 public:
  DebugInfo();
  ~DebugInfo();

  // The program itself: symbols, line tables, variables and CFI. `map_start`
  // is where its first segment is mapped.
  bool load_program(const std::string& path, uint64_t map_start, std::string* error);
  // A shared library: symbols and CFI.
  void add_library(const std::string& path, const std::string& name, uint64_t map_start);

  bool has_lines() const;
  bool lookup(uint64_t pc, SourceLoc* out) const;
  // The lowest statement address of `line` in `file`, or 0.
  uint64_t line_address(const std::string& file, int line) const;
  // Every line of `file` that has code: line -> lowest statement address.
  std::vector<std::pair<int, uint64_t>> file_lines(const std::string& file) const;
  // Statement start addresses in the function containing `pc`.
  std::vector<uint64_t> function_statements(uint64_t pc) const;
  bool function_range(uint64_t pc, uint64_t* lo, uint64_t* hi, std::string* name) const;
  uint64_t function_address(const std::string& name) const;  // 0 if unknown
  uint64_t breakpoint_address(const std::string& function) const;  // after the prologue
  std::string symbolize(uint64_t addr) const;  // "apply+0x8", "libc.so.6!puts+0x1a"

  std::vector<VarInfo> variables_at(uint64_t pc) const;  // parameters and locals in scope
  std::vector<VarInfo> globals() const;
  // The frame base the function at `pc` uses for its variables.
  bool frame_base(uint64_t pc, const user_regs_struct& regs, uint64_t cfa, uint64_t* out) const;
  std::vector<Frame> unwind(const user_regs_struct& regs, MemoryReader& mem, int max_frames = 48) const;

  const std::string& source(const std::string& file) const;  // cached file text, "" if unreadable

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace studio
