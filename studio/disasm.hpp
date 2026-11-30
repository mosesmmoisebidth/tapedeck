// tapedeck studio: x86-64 disassembly with Zydis.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace studio {

struct Insn {
  uint64_t addr = 0;
  uint8_t len = 0;
  std::string text;  // Intel syntax
  bool is_call = false;
  bool is_ret = false;
  bool is_branch = false;
  uint64_t target = 0;  // direct call or jump target, if any
};

bool decode_one(const uint8_t* data, size_t size, uint64_t addr, Insn* out);
std::vector<Insn> disassemble(const uint8_t* data, size_t size, uint64_t addr, size_t max = 4096);

}  // namespace studio
