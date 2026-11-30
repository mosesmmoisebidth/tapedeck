#include "trace.hpp"

#include <cstring>
#include <fstream>
#include <sstream>

namespace td {
namespace {

struct Enc {
  std::vector<uint8_t>& b;
  void u8(uint8_t v) { b.push_back(v); }
  void u32(uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
  }
  void u64(uint64_t v) {
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
  }
  void bytes(const std::string& s) {
    u32(static_cast<uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
  }
};

struct Dec {
  const uint8_t* p;
  const uint8_t* end;
  bool ok = true;
  bool need(size_t n) {
    if (static_cast<size_t>(end - p) < n) ok = false;
    return ok;
  }
  uint8_t u8() { return need(1) ? *p++ : 0; }
  uint32_t u32() {
    if (!need(4)) return 0;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[i]) << (8 * i);
    p += 4;
    return v;
  }
  uint64_t u64() {
    if (!need(8)) return 0;
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    p += 8;
    return v;
  }
  std::string bytes() {
    uint32_t n = u32();
    if (!ok || !need(n)) return {};
    std::string s(reinterpret_cast<const char*>(p), n);
    p += n;
    return s;
  }
};

std::string escape_meta(const std::string& s) {
  std::string r;
  for (char c : s) {
    if (c == '\\') r += "\\\\";
    else if (c == '\n') r += "\\n";
    else r += c;
  }
  return r;
}

std::string unescape_meta(const std::string& s) {
  std::string r;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '\\' && i + 1 < s.size()) {
      ++i;
      r += s[i] == 'n' ? '\n' : s[i];
    } else {
      r += s[i];
    }
  }
  return r;
}

}  // namespace

const Blob* Event::find_blob(BlobTag tag, uint64_t key) const {
  for (const Blob& b : blobs) {
    if (b.tag == tag && b.key == key) return &b;
  }
  return nullptr;
}

const Blob* Event::find_blob(BlobTag tag) const {
  for (const Blob& b : blobs) {
    if (b.tag == tag) return &b;
  }
  return nullptr;
}

TraceWriter::~TraceWriter() { close(); }

bool TraceWriter::open(const std::string& path) {
  f_ = fopen(path.c_str(), "wb");
  if (!f_) return false;
  Enc w{buf_};
  buf_.insert(buf_.end(), kTraceMagic, kTraceMagic + sizeof kTraceMagic);
  w.u32(kTraceVersion);
  w.u32(0);
  return true;
}

void TraceWriter::write(const Event& e) {
  if (!f_) return;
  size_t start = buf_.size();
  Enc w{buf_};
  w.u32(0);  // frame length, patched below
  w.u8(static_cast<uint8_t>(e.kind));
  w.u32(e.tid);
  w.u64(e.ticks);
  w.u64(e.rip);
  switch (e.kind) {
    case EventKind::kExec:
      w.bytes(e.path);
      break;
    case EventKind::kSyscall:
      w.u64(e.nr);
      for (uint64_t a : e.args) w.u64(a);
      w.u64(static_cast<uint64_t>(e.ret));
      w.u8(static_cast<uint8_t>((e.returned ? 1 : 0) | (e.buffered ? 2 : 0)));
      break;
    case EventKind::kRdtsc:
      w.u64(e.tsc);
      w.u32(e.tsc_aux);
      w.u8(e.rdtscp ? 1 : 0);
      break;
    case EventKind::kSignal:
      w.u32(static_cast<uint32_t>(e.signo));
      w.u32(static_cast<uint32_t>(e.si_code));
      break;
    case EventKind::kThreadStart:
      w.u32(e.parent_tid);
      w.u8(e.new_process ? 1 : 0);
      break;
    case EventKind::kExit:
      w.u32(static_cast<uint32_t>(e.wait_status));
      break;
    case EventKind::kSwitch:
      w.u8(e.switch_reason);
      w.u64(e.nr);
      break;
  }
  w.u32(static_cast<uint32_t>(e.blobs.size()));
  for (const Blob& b : e.blobs) {
    w.u8(static_cast<uint8_t>(b.tag));
    w.u64(b.key);
    w.bytes(b.data);
  }
  uint32_t len = static_cast<uint32_t>(buf_.size() - start - 4);
  memcpy(&buf_[start], &len, 4);  // x86-64 is little-endian
  if (buf_.size() >= (1u << 20)) flush();
}

void TraceWriter::flush() {
  if (!f_ || buf_.empty()) return;
  fwrite(buf_.data(), 1, buf_.size(), f_);
  bytes_ += buf_.size();
  buf_.clear();
}

void TraceWriter::close() {
  if (!f_) return;
  flush();
  fclose(f_);
  f_ = nullptr;
}

bool read_trace_events(const std::string& path, std::vector<Event>* out, std::string* error,
                       std::string* warning) {
  std::string data = read_text_file(path);
  if (data.size() < 16 || memcmp(data.data(), kTraceMagic, sizeof kTraceMagic) != 0) {
    *error = "not a tapedeck events file: " + path;
    return false;
  }
  const auto* base = reinterpret_cast<const uint8_t*>(data.data());
  Dec hdr{base + 8, base + data.size()};
  uint32_t version = hdr.u32();
  if (version != kTraceVersion) {
    *error = strprintf("trace format version %u, this tapedeck reads version %u", version,
                       kTraceVersion);
    return false;
  }
  const uint8_t* p = base + 16;
  const uint8_t* end = base + data.size();
  while (p < end) {
    Dec len_dec{p, end};
    uint32_t len = len_dec.u32();
    if (!len_dec.ok || static_cast<size_t>(end - len_dec.p) < len) {
      *warning = strprintf("trace ends in a damaged frame after %zu events", out->size());
      break;
    }
    Dec d{len_dec.p, len_dec.p + len};
    Event e;
    e.kind = static_cast<EventKind>(d.u8());
    e.tid = d.u32();
    e.ticks = d.u64();
    e.rip = d.u64();
    switch (e.kind) {
      case EventKind::kExec:
        e.path = d.bytes();
        break;
      case EventKind::kSyscall:
        e.nr = d.u64();
        for (uint64_t& a : e.args) a = d.u64();
        e.ret = static_cast<int64_t>(d.u64());
        {
          uint8_t flags = d.u8();
          e.returned = (flags & 1) != 0;
          e.buffered = (flags & 2) != 0;
        }
        break;
      case EventKind::kRdtsc:
        e.tsc = d.u64();
        e.tsc_aux = d.u32();
        e.rdtscp = d.u8() != 0;
        break;
      case EventKind::kSignal:
        e.signo = static_cast<int32_t>(d.u32());
        e.si_code = static_cast<int32_t>(d.u32());
        break;
      case EventKind::kThreadStart:
        e.parent_tid = d.u32();
        e.new_process = d.u8() != 0;
        break;
      case EventKind::kExit:
        e.wait_status = static_cast<int32_t>(d.u32());
        break;
      case EventKind::kSwitch:
        e.switch_reason = d.u8();
        e.nr = d.u64();
        break;
      default:
        d.ok = false;
    }
    uint32_t nblobs = d.u32();
    for (uint32_t i = 0; i < nblobs && d.ok; ++i) {
      Blob b;
      b.tag = static_cast<BlobTag>(d.u8());
      b.key = d.u64();
      b.data = d.bytes();
      e.blobs.push_back(std::move(b));
    }
    if (!d.ok) {
      *warning = strprintf("damaged event %zu, stopped reading", out->size());
      break;
    }
    out->push_back(std::move(e));
    p = len_dec.p + len;
  }
  return true;
}

bool write_meta(const std::string& path, const Meta& meta) {
  std::ofstream f(path, std::ios::trunc);
  if (!f) return false;
  for (const auto& [k, v] : meta) f << k << '=' << escape_meta(v) << '\n';
  return static_cast<bool>(f);
}

std::map<std::string, std::string> read_meta(const std::string& path) {
  std::map<std::string, std::string> m;
  std::istringstream in(read_text_file(path));
  std::string line;
  while (std::getline(in, line)) {
    size_t eq = line.find('=');
    if (eq != std::string::npos) m[line.substr(0, eq)] = unescape_meta(line.substr(eq + 1));
  }
  return m;
}

}  // namespace td
