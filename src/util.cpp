#include "util.hpp"

#include <sys/ptrace.h>
#include <sys/uio.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

namespace td {
namespace {

std::string vformat(const char* fmt, va_list ap) {
  va_list ap2;
  va_copy(ap2, ap);
  int n = vsnprintf(nullptr, 0, fmt, ap2);
  va_end(ap2);
  if (n < 0) return {};
  std::string s(static_cast<size_t>(n), '\0');
  vsnprintf(s.data(), s.size() + 1, fmt, ap);
  return s;
}

}  // namespace

void die(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  std::string m = vformat(fmt, ap);
  va_end(ap);
  fprintf(stderr, "tapedeck: %s\n", m.c_str());
  exit(1);
}

void warn(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  std::string m = vformat(fmt, ap);
  va_end(ap);
  fprintf(stderr, "tapedeck: warning: %s\n", m.c_str());
}

std::string strprintf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  std::string m = vformat(fmt, ap);
  va_end(ap);
  return m;
}

std::string errno_name(int err) {
  const char* n = strerrorname_np(err);
  return n ? std::string(n) : strprintf("E%d", err);
}

std::string read_text_file(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return {};
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

double now_seconds() {
  using namespace std::chrono;
  return duration<double>(steady_clock::now().time_since_epoch()).count();
}

bool env_flag(const char* name) {
  const char* v = getenv(name);
  return v && *v && strcmp(v, "0") != 0;
}

bool read_tracee(pid_t tid, uint64_t addr, void* buf, size_t len) {
  if (len == 0) return true;
  iovec local{buf, len};
  iovec remote{reinterpret_cast<void*>(addr), len};
  if (process_vm_readv(tid, &local, 1, &remote, 1, 0) == static_cast<ssize_t>(len)) return true;

  // Fallback: ptrace one word at a time.
  auto* out = static_cast<unsigned char*>(buf);
  for (size_t off = 0; off < len; off += sizeof(long)) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKDATA, tid, reinterpret_cast<void*>(addr + off), nullptr);
    if (errno != 0) return false;
    memcpy(out + off, &word, std::min(sizeof(long), len - off));
  }
  return true;
}

bool read_tracee_string(pid_t tid, uint64_t addr, std::string* out, size_t max) {
  out->clear();
  char buf[4096];
  while (out->size() < max) {
    size_t page_left = 4096 - (addr & 4095);
    size_t chunk = std::min(page_left, max - out->size());
    if (!read_tracee(tid, addr, buf, chunk)) return !out->empty();
    if (const void* nul = memchr(buf, 0, chunk)) {
      out->append(buf, static_cast<const char*>(nul) - buf);
      return true;
    }
    out->append(buf, chunk);
    addr += chunk;
  }
  return true;
}

std::string escape_bytes(const std::string& s, size_t max_shown) {
  std::string r;
  size_t n = std::min(s.size(), max_shown);
  for (size_t i = 0; i < n; ++i) {
    unsigned char c = static_cast<unsigned char>(s[i]);
    switch (c) {
      case '\n': r += "\\n"; break;
      case '\t': r += "\\t"; break;
      case '\r': r += "\\r"; break;
      case '"': r += "\\\""; break;
      case '\\': r += "\\\\"; break;
      default:
        if (c >= 0x20 && c < 0x7f) {
          r += static_cast<char>(c);
        } else {
          r += strprintf("\\x%02x", c);
        }
    }
  }
  if (s.size() > max_shown) r += "...";
  return r;
}

}  // namespace td
