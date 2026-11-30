#include "disasm.hpp"

#include <Zydis/Zydis.h>

namespace studio {

bool decode_one(const uint8_t* data, size_t size, uint64_t addr, Insn* out) {
  ZydisDisassembledInstruction insn;
  if (!ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, addr, data, size, &insn))) return false;
  out->addr = addr;
  out->len = insn.info.length;
  out->text = insn.text;
  ZydisInstructionCategory cat = insn.info.meta.category;
  out->is_call = cat == ZYDIS_CATEGORY_CALL;
  out->is_ret = cat == ZYDIS_CATEGORY_RET;
  out->is_branch = cat == ZYDIS_CATEGORY_COND_BR || cat == ZYDIS_CATEGORY_UNCOND_BR;
  out->target = 0;
  if ((out->is_call || out->is_branch) && insn.info.operand_count_visible > 0 &&
      insn.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
    ZyanU64 target = 0;
    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn.info, &insn.operands[0], addr, &target))) out->target = target;
  }
  return true;
}

std::vector<Insn> disassemble(const uint8_t* data, size_t size, uint64_t addr, size_t max) {
  std::vector<Insn> out;
  size_t off = 0;
  while (off < size && out.size() < max) {
    Insn i;
    if (!decode_one(data + off, size - off, addr + off, &i)) {
      i.addr = addr + off;
      i.len = 1;
      i.text = "(bad)";
    }
    out.push_back(i);
    off += i.len;
  }
  return out;
}

}  // namespace studio
