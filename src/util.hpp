// tapedeck: small shared helpers.
#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <string>

namespace td {

// Marks "no tick count available" (no hardware counter, or not read).
inline constexpr uint64_t kNoTicks = UINT64_MAX;

[[noreturn]] void die(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
void warn(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
std::string strprintf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

// "ENOENT" for ENOENT, "E123" if the number is unknown.
std::string errno_name(int err);

// The whole file as a string, or "" if it cannot be read.
std::string read_text_file(const std::string& path);

// Monotonic clock in seconds.
double now_seconds();

// An on/off switch in the environment: on if set to anything but "" or "0".
bool env_flag(const char* name);

// Reads `len` bytes of tracee memory at `addr`. False if any byte is unreadable.
bool read_tracee(pid_t tid, uint64_t addr, void* buf, size_t len);

// Reads a NUL-terminated string from the tracee, at most `max` bytes.
// False if nothing could be read at all.
bool read_tracee_string(pid_t tid, uint64_t addr, std::string* out, size_t max = 4096);

// C-style escaping for display (\n, \t, \", \\, \xNN), cut at `max_shown` bytes.
std::string escape_bytes(const std::string& s, size_t max_shown = 64);

}  // namespace td
