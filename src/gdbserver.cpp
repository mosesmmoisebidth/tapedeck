// tapedeck gdb server: the gdb remote serial protocol over TCP.
//
// One thread, one connection, one replay session. Supported: register and
// memory reads, software breakpoints (Z0/Z1), write watchpoints (Z2),
// continue and step in both directions (c/s, vCont, bc/bs), the target
// description, auxv and exec-file objects, and no-ack mode. Writes to
// registers or memory are refused: they would change what the program does
// and the replay would no longer match the recording.
#include "gdbserver.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "format.hpp"
#include "session.hpp"
#include "util.hpp"

namespace td {
namespace {

// x86-64 register layout, in the order of the target description below.
const char kTargetXml[] = R"(<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target version="1.0">
  <architecture>i386:x86-64</architecture>
  <osabi>GNU/Linux</osabi>
  <feature name="org.gnu.gdb.i386.core">
    <reg name="rax" bitsize="64" type="int64"/>
    <reg name="rbx" bitsize="64" type="int64"/>
    <reg name="rcx" bitsize="64" type="int64"/>
    <reg name="rdx" bitsize="64" type="int64"/>
    <reg name="rsi" bitsize="64" type="int64"/>
    <reg name="rdi" bitsize="64" type="int64"/>
    <reg name="rbp" bitsize="64" type="data_ptr"/>
    <reg name="rsp" bitsize="64" type="data_ptr"/>
    <reg name="r8" bitsize="64" type="int64"/>
    <reg name="r9" bitsize="64" type="int64"/>
    <reg name="r10" bitsize="64" type="int64"/>
    <reg name="r11" bitsize="64" type="int64"/>
    <reg name="r12" bitsize="64" type="int64"/>
    <reg name="r13" bitsize="64" type="int64"/>
    <reg name="r14" bitsize="64" type="int64"/>
    <reg name="r15" bitsize="64" type="int64"/>
    <reg name="rip" bitsize="64" type="code_ptr"/>
    <reg name="eflags" bitsize="32" type="int32"/>
    <reg name="cs" bitsize="32" type="int32"/>
    <reg name="ss" bitsize="32" type="int32"/>
    <reg name="ds" bitsize="32" type="int32"/>
    <reg name="es" bitsize="32" type="int32"/>
    <reg name="fs" bitsize="32" type="int32"/>
    <reg name="gs" bitsize="32" type="int32"/>
    <reg name="st0" bitsize="80" type="i387_ext"/>
    <reg name="st1" bitsize="80" type="i387_ext"/>
    <reg name="st2" bitsize="80" type="i387_ext"/>
    <reg name="st3" bitsize="80" type="i387_ext"/>
    <reg name="st4" bitsize="80" type="i387_ext"/>
    <reg name="st5" bitsize="80" type="i387_ext"/>
    <reg name="st6" bitsize="80" type="i387_ext"/>
    <reg name="st7" bitsize="80" type="i387_ext"/>
    <reg name="fctrl" bitsize="32" type="int32" group="float"/>
    <reg name="fstat" bitsize="32" type="int32" group="float"/>
    <reg name="ftag" bitsize="32" type="int32" group="float"/>
    <reg name="fiseg" bitsize="32" type="int32" group="float"/>
    <reg name="fioff" bitsize="32" type="int32" group="float"/>
    <reg name="foseg" bitsize="32" type="int32" group="float"/>
    <reg name="fooff" bitsize="32" type="int32" group="float"/>
    <reg name="fop" bitsize="32" type="int32" group="float"/>
  </feature>
  <feature name="org.gnu.gdb.i386.sse">
    <reg name="xmm0" bitsize="128" type="uint128"/>
    <reg name="xmm1" bitsize="128" type="uint128"/>
    <reg name="xmm2" bitsize="128" type="uint128"/>
    <reg name="xmm3" bitsize="128" type="uint128"/>
    <reg name="xmm4" bitsize="128" type="uint128"/>
    <reg name="xmm5" bitsize="128" type="uint128"/>
    <reg name="xmm6" bitsize="128" type="uint128"/>
    <reg name="xmm7" bitsize="128" type="uint128"/>
    <reg name="xmm8" bitsize="128" type="uint128"/>
    <reg name="xmm9" bitsize="128" type="uint128"/>
    <reg name="xmm10" bitsize="128" type="uint128"/>
    <reg name="xmm11" bitsize="128" type="uint128"/>
    <reg name="xmm12" bitsize="128" type="uint128"/>
    <reg name="xmm13" bitsize="128" type="uint128"/>
    <reg name="xmm14" bitsize="128" type="uint128"/>
    <reg name="xmm15" bitsize="128" type="uint128"/>
    <reg name="mxcsr" bitsize="32" type="int32" group="vector"/>
  </feature>
  <feature name="org.gnu.gdb.i386.linux">
    <reg name="orig_rax" bitsize="64" type="int64"/>
  </feature>
  <feature name="org.gnu.gdb.i386.segments">
    <reg name="fs_base" bitsize="64" type="int64"/>
    <reg name="gs_base" bitsize="64" type="int64"/>
  </feature>
</target>
)";

constexpr int kNumRegs = 60;

std::string hex_bytes(const void* p, size_t n) {
  static const char* digits = "0123456789abcdef";
  std::string s;
  const auto* b = static_cast<const unsigned char*>(p);
  for (size_t i = 0; i < n; ++i) {
    s += digits[b[i] >> 4];
    s += digits[b[i] & 15];
  }
  return s;
}

std::string hex_of(const std::string& text) { return hex_bytes(text.data(), text.size()); }

// Escapes binary data for a qXfer reply.
std::string escape_binary(const std::string& d) {
  std::string out;
  for (char c : d) {
    if (c == '#' || c == '$' || c == '}' || c == '*') {
      out += '}';
      out += static_cast<char>(c ^ 0x20);
    } else {
      out += c;
    }
  }
  return out;
}

class GdbServer {
 public:
  // `printed` marks the events whose output the user has already seen: going
  // backwards re-runs old ground, and that output must not appear twice.
  GdbServer(ReplaySession& s, int fd, bool verbose, size_t* printed)
      : s_(s), fd_(fd), verbose_(verbose), printed_(printed) {}
  void run();

 private:
  bool read_packet(std::string* out);
  void send(const std::string& data);
  void console(const std::string& text) { send("O" + hex_of(text)); }
  std::string handle(const std::string& p);
  std::string stop_reply(const Stop& st);
  std::string park_at_end();
  std::string reg(int n);
  std::string all_regs();
  std::string read_mem(const std::string& args);
  std::string xfer(const std::string& p);
  std::string breakpoint(const std::string& p, bool insert);
  std::string resume(char action, bool reverse);

  ReplaySession& s_;
  int fd_;
  bool verbose_;
  size_t* printed_;
  bool ack_ = true;
  bool done_ = false;
  std::string in_;
};

bool GdbServer::read_packet(std::string* out) {
  for (;;) {
    // A complete packet in the buffer?
    size_t start = in_.find('$');
    size_t hash = start == std::string::npos ? std::string::npos : in_.find('#', start);
    if (hash != std::string::npos && hash + 2 < in_.size()) {
      *out = in_.substr(start + 1, hash - start - 1);
      in_.erase(0, hash + 3);
      if (ack_ && ::write(fd_, "+", 1) < 0) return false;
      if (verbose_) fprintf(stderr, "gdb> %s\n", out->c_str());
      return true;
    }
    // Drop acks and interrupts that sit before the next packet.
    if (start == std::string::npos) in_.clear();
    char buf[4096];
    ssize_t n = ::read(fd_, buf, sizeof buf);
    if (n <= 0) return false;
    in_.append(buf, static_cast<size_t>(n));
  }
}

void GdbServer::send(const std::string& data) {
  unsigned sum = 0;
  for (unsigned char c : data) sum += c;
  std::string pkt = "$" + data + strprintf("#%02x", sum & 0xff);
  if (verbose_) fprintf(stderr, "gdb< %s\n", data.size() > 200 ? (data.substr(0, 200) + "...").c_str() : data.c_str());
  const char* p = pkt.data();
  size_t left = pkt.size();
  while (left > 0) {
    ssize_t n = ::write(fd_, p, left);
    if (n <= 0) return;
    p += n;
    left -= static_cast<size_t>(n);
  }
}

std::string GdbServer::reg(int n) {
  user_regs_struct r{};
  user_fpregs_struct f{};
  if (!s_.regs(&r)) return std::string(16, 'x');
  s_.fpregs(&f);
  auto u64 = [](unsigned long long v) { return hex_bytes(&v, 8); };
  auto u32 = [](uint32_t v) { return hex_bytes(&v, 4); };
  const unsigned long long gpr[] = {r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
                                    r.r8,  r.r9,  r.r10, r.r11, r.r12, r.r13, r.r14, r.r15, r.rip};
  if (n >= 0 && n <= 16) return u64(gpr[n]);
  if (n == 17) return u32(static_cast<uint32_t>(r.eflags));
  const unsigned long long seg[] = {r.cs, r.ss, r.ds, r.es, r.fs, r.gs};
  if (n >= 18 && n <= 23) return u32(static_cast<uint32_t>(seg[n - 18]));
  if (n >= 24 && n <= 31) return hex_bytes(reinterpret_cast<const char*>(f.st_space) + (n - 24) * 16, 10);
  switch (n) {
    case 32: return u32(f.cwd);
    case 33: return u32(f.swd);
    case 34: return u32(f.ftw);
    case 35: return u32(0);
    case 36: return u32(static_cast<uint32_t>(f.rip));
    case 37: return u32(0);
    case 38: return u32(static_cast<uint32_t>(f.rdp));
    case 39: return u32(f.fop);
    default: break;
  }
  if (n >= 40 && n <= 55) return hex_bytes(reinterpret_cast<const char*>(f.xmm_space) + (n - 40) * 16, 16);
  if (n == 56) return u32(f.mxcsr);
  if (n == 57) return u64(r.orig_rax);
  if (n == 58) return u64(r.fs_base);
  if (n == 59) return u64(r.gs_base);
  return "";
}

std::string GdbServer::all_regs() {
  std::string s;
  for (int i = 0; i < kNumRegs; ++i) s += reg(i);
  return s;
}

std::string GdbServer::read_mem(const std::string& args) {
  unsigned long long addr = 0, len = 0;
  if (sscanf(args.c_str(), "%llx,%llx", &addr, &len) != 2) return "E01";
  len = std::min<unsigned long long>(len, 0x2000);
  std::string buf(static_cast<size_t>(len), '\0');
  if (s_.read_memory(addr, buf.data(), buf.size())) return hex_bytes(buf.data(), buf.size());
  // Partial read: as much as is readable from the start.
  size_t ok = 0;
  while (ok < buf.size() && s_.read_memory(addr + ok, &buf[ok], 1)) ++ok;
  return ok ? hex_bytes(buf.data(), ok) : "E14";
}

std::string GdbServer::xfer(const std::string& p) {
  // qXfer:OBJECT:read:ANNEX:OFFSET,LENGTH
  size_t a = p.find(':'), b = p.find(':', a + 1), c = p.find(':', b + 1), d = p.find(':', c + 1);
  if (d == std::string::npos) return "";
  std::string object = p.substr(a + 1, b - a - 1);
  std::string op = p.substr(b + 1, c - b - 1);
  std::string annex = p.substr(c + 1, d - c - 1);
  unsigned long long off = 0, len = 0;
  sscanf(p.c_str() + d + 1, "%llx,%llx", &off, &len);
  if (op != "read") return "";
  std::string data;
  if (object == "features" && annex == "target.xml") {
    data = kTargetXml;
  } else if (object == "auxv") {
    data = read_text_file(strprintf("/proc/%d/auxv", s_.pid()));
  } else if (object == "exec-file") {
    auto it = s_.meta().find("exe");
    data = it != s_.meta().end() ? it->second : "";
  } else {
    return "";
  }
  if (off >= data.size()) return "l";
  std::string chunk = data.substr(static_cast<size_t>(off), static_cast<size_t>(len));
  bool last = off + chunk.size() >= data.size();
  return (last ? "l" : "m") + escape_binary(chunk);
}

std::string GdbServer::breakpoint(const std::string& p, bool insert) {
  int type = 0;
  unsigned long long addr = 0, kind = 0;
  if (sscanf(p.c_str() + 1, "%d,%llx,%llx", &type, &addr, &kind) != 3) return "E01";
  if (type == 0 || type == 1) {
    s_.set_breakpoint(addr, insert);
    return "OK";
  }
  if (type == 2) return s_.set_watchpoint(addr, static_cast<int>(kind), insert) ? "OK" : "E01";
  return "";  // read and access watchpoints: not supported
}

// At the end of the recording there is no process left to look at. Stop at
// the last moment instead: the fatal signal if the program crashed, else the
// exit system call, and tell gdb the history ends there.
std::string GdbServer::park_at_end() {
  const auto& ev = s_.events();
  size_t last_call = ev.size();
  for (size_t i = ev.size(); i-- > 0;) {
    if (ev[i].kind == EventKind::kSignal && i + 2 >= ev.size()) {
      s_.run_to_event(i);
      return strprintf("T%02xthread:1;", ev[i].signo);
    }
    if (ev[i].kind == EventKind::kSyscall) {
      last_call = i;
      break;
    }
  }
  if (last_call < ev.size()) s_.run_to_event(last_call);
  return "T05replaylog:end;thread:1;";
}

std::string GdbServer::stop_reply(const Stop& st) {
  switch (st.kind) {
    case Stop::kStart:
      return "T05replaylog:begin;thread:1;";
    case Stop::kEnd:
      return park_at_end();
    case Stop::kBreakpoint:
      return "T05swbreak:;thread:1;";
    case Stop::kWatchpoint:
      return strprintf("T05watch:%llx;thread:1;", static_cast<unsigned long long>(st.addr));
    case Stop::kSignal:
      return strprintf("T%02xthread:1;", st.signo);
    case Stop::kDiverged:
      console("tapedeck: the replay diverged " + st.message + "\n");
      return "T05thread:1;";
    default:
      return "T05thread:1;";
  }
}

std::string GdbServer::resume(char action, bool reverse) {
  Stop st;
  if (action == 'c') {
    st = reverse ? s_.reverse_cont() : s_.cont();
  } else {
    // gdb counts instructions. A system call or clock read the program is at
    // takes two of our steps (stop at the event, then complete it); fold
    // them into one so gdb always sees the pc move by one instruction.
    for (int i = 0; i < 3; ++i) {
      st = reverse ? s_.reverse_step() : s_.step();
      if (st.kind != Stop::kStep && st.kind != Stop::kEvent) break;
      if (!s_.moment().at_event) break;
    }
    if (st.kind == Stop::kEvent) st.kind = Stop::kStep;
  }
  // Mark the output seen before stop_reply, which may rewind to park at the end.
  *printed_ = std::max(*printed_, s_.next_event());
  std::string reply = stop_reply(st);
  *printed_ = std::max(*printed_, s_.next_event());
  return reply;
}

std::string GdbServer::handle(const std::string& p) {
  if (p.empty()) return "";
  switch (p[0]) {
    case '?':
      return "T05thread:1;";
    case 'g':
      return all_regs();
    case 'p': {
      int n = static_cast<int>(strtol(p.c_str() + 1, nullptr, 16));
      std::string v = reg(n);
      return v.empty() ? "E01" : v;
    }
    case 'm':
      return read_mem(p.substr(1));
    case 'G':
    case 'P':
    case 'M':
    case 'X':
      console("tapedeck: a recording cannot be changed, so writes to registers and memory are refused\n");
      return "E01";
    case 'Z':
      return breakpoint(p, true);
    case 'z':
      return breakpoint(p, false);
    case 'c':
      return resume('c', false);
    case 's':
      return resume('s', false);
    case 'b':
      if (p == "bc") return resume('c', true);
      if (p == "bs") return resume('s', true);
      return "";
    case 'H':
    case 'T':
      return "OK";
    case 'D':
      done_ = true;
      return "OK";
    case 'k':
      done_ = true;
      return "";
    default:
      break;
  }
  if (p.rfind("qSupported", 0) == 0) {
    return "PacketSize=4000;QStartNoAckMode+;qXfer:features:read+;qXfer:auxv:read+;qXfer:exec-file:read+;"
           "swbreak+;hwbreak+;ReverseContinue+;ReverseStep+;vContSupported+";
  }
  if (p == "QStartNoAckMode") {
    send("OK");
    ack_ = false;
    return "\x01";  // already answered
  }
  if (p.rfind("qXfer:", 0) == 0) return xfer(p);
  if (p == "qC") return "QC1";
  if (p == "qfThreadInfo") return "m1";
  if (p == "qsThreadInfo") return "l";
  if (p == "qAttached") return "1";
  if (p.rfind("qSymbol", 0) == 0) return "OK";
  if (p == "vCont?") return "vCont;c;C;s;S";
  if (p.rfind("vCont;", 0) == 0) {
    char a = p.size() > 6 ? p[6] : 'c';
    return resume(a == 's' || a == 'S' ? 's' : 'c', false);
  }
  if (p.rfind("vKill", 0) == 0) {
    done_ = true;
    return "OK";
  }
  return "";  // not supported
}

void GdbServer::run() {
  std::string p;
  while (!done_ && read_packet(&p)) {
    std::string reply = handle(p);
    if (reply != "\x01") send(reply);
  }
}

}  // namespace

int serve_gdb(const GdbServerOptions& opt) {
  ReplaySession s;
  SessionOptions so;
  so.trace_dir = opt.trace_dir;
  size_t printed = 0;
  so.on_output = [&printed](size_t ev, int fd, const char* d, size_t n) {
    if (ev < printed) return;  // already shown on an earlier pass
    if (::write(fd, d, n) < 0) return;
  };
  std::string error;
  if (!s.open(so, &error)) {
    fprintf(stderr, "tapedeck serve: %s\n", error.c_str());
    return 2;
  }
  int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  int one = 1;
  setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(static_cast<uint16_t>(opt.port));
  if (bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(lfd, 1) != 0) {
    fprintf(stderr, "tapedeck serve: cannot listen on port %d: %s\n", opt.port, strerror(errno));
    return 2;
  }
  socklen_t alen = sizeof addr;
  getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &alen);
  int port = ntohs(addr.sin_port);
  if (opt.on_listen) opt.on_listen(port);
  int fd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
  close(lfd);
  if (fd < 0) return 2;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  signal(SIGPIPE, SIG_IGN);
  GdbServer server(s, fd, opt.verbose, &printed);
  server.run();
  close(fd);
  return 0;
}

}  // namespace td
