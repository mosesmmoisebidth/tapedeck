// tapedeck: what we know about each x86-64 system call.
#pragma once

#include <cstdint>
#include <string>

namespace td {

// "read" for 0, or "syscall_N" if the number is not in the table.
std::string syscall_name(uint64_t nr);

// How many arguments the call takes, or 6 if it is not in the table.
int syscall_arity(uint64_t nr);

// Indices of the arguments that point to C strings (paths). Returns how many (0 to 2).
int syscall_string_args(uint64_t nr, int idx[2]);

// True for exit and exit_group, which never reach a syscall-exit stop.
bool syscall_never_returns(uint64_t nr);

// True when the return value is an address (mmap, brk, mremap) and reads best in hex.
bool syscall_returns_address(uint64_t nr);

}  // namespace td
