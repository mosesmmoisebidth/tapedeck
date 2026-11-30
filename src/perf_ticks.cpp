#include "perf_ticks.hpp"

#include <cpuid.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "util.hpp"

extern "C" uint64_t td_calib_loop(uint64_t n);

namespace td {
namespace {

int perf_open(pid_t tid, uint64_t raw_config, bool disabled, bool enable_on_exec) {
  perf_event_attr attr;
  memset(&attr, 0, sizeof attr);
  attr.size = sizeof attr;
  attr.type = PERF_TYPE_RAW;
  attr.config = raw_config;
  attr.disabled = disabled ? 1 : 0;
  attr.enable_on_exec = enable_on_exec ? 1 : 0;
  attr.exclude_kernel = 1;
  attr.exclude_hv = 1;
  attr.pinned = 1;
  return static_cast<int>(
      syscall(SYS_perf_event_open, &attr, tid, -1, -1, PERF_FLAG_FD_CLOEXEC));
}

// Counter value for one call of the calibration loop, or -1 on error.
int64_t measure_once(int fd, uint64_t n) {
  ioctl(fd, PERF_EVENT_IOC_RESET, 0);
  ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
  td_calib_loop(n);
  ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
  uint64_t v = 0;
  if (::read(fd, &v, sizeof v) != static_cast<ssize_t>(sizeof v)) return -1;
  return static_cast<int64_t>(v);
}

std::vector<TicksEvent> candidates(const CpuInfo& cpu) {
  if (cpu.vendor == "GenuineIntel") {
    return {{0x5111c4, "BR_INST_RETIRED.COND (Ice Lake and newer)"},
            {0x5101c4, "BR_INST_RETIRED.CONDITIONAL (Nehalem to Comet Lake)"}};
  }
  if (cpu.vendor == "AuthenticAMD") {
    return {{0x5100d1, "Retired conditional branches (Zen, PMCx0D1)"}};
  }
  return {};
}

std::string trim(std::string s) {
  size_t a = s.find_first_not_of(' ');
  size_t b = s.find_last_not_of(' ');
  return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}

}  // namespace

CpuInfo read_cpu_info() {
  CpuInfo c;
  unsigned a = 0, b = 0, cx = 0, d = 0;
  if (__get_cpuid(0, &a, &b, &cx, &d)) {
    char v[13];
    memcpy(v, &b, 4);
    memcpy(v + 4, &d, 4);
    memcpy(v + 8, &cx, 4);
    v[12] = '\0';
    c.vendor = v;
  }
  if (__get_cpuid(1, &a, &b, &cx, &d)) {
    unsigned base_family = (a >> 8) & 0xf;
    unsigned base_model = (a >> 4) & 0xf;
    unsigned ext_family = (a >> 20) & 0xff;
    unsigned ext_model = (a >> 16) & 0xf;
    c.stepping = a & 0xf;
    c.family = base_family == 0xf ? base_family + ext_family : base_family;
    c.model = (base_family == 0x6 || base_family == 0xf) ? (ext_model << 4) | base_model
                                                         : base_model;
  }
  if (__get_cpuid_max(0x80000000, nullptr) >= 0x80000004) {
    char brand[49] = {};
    for (unsigned i = 0; i < 3; ++i) {
      unsigned r[4] = {};
      __get_cpuid(0x80000002 + i, &r[0], &r[1], &r[2], &r[3]);
      memcpy(brand + 16 * i, r, 16);
    }
    c.brand = trim(brand);
  }
  return c;
}

Calibration calibrate_ticks() {
  constexpr uint64_t kN = 100000;
  constexpr int kRepeats = 10;
  Calibration cal;
  for (const TicksEvent& ev : candidates(read_cpu_info())) {
    CalibrationRow row;
    row.event = ev;
    row.expected = 2 * static_cast<int64_t>(kN);
    int fd = perf_open(0, ev.raw_config, /*disabled=*/true, /*enable_on_exec=*/false);
    if (fd < 0) {
      row.open_errno = errno;
      cal.rows.push_back(row);
      continue;
    }
    row.opened = true;
    int64_t first_n = -1;
    int64_t first_2n = -1;
    bool same = true;
    for (int i = 0; i < kRepeats; ++i) {
      int64_t c1 = measure_once(fd, kN);
      int64_t c2 = measure_once(fd, 2 * kN);
      if (c1 < 0 || c2 < 0) {
        same = false;
        break;
      }
      if (i == 0) {
        first_n = c1;
        first_2n = c2;
      } else if (c1 != first_n || c2 != first_2n) {
        same = false;
      }
    }
    close(fd);
    row.deterministic = same;
    row.delta = first_2n - first_n;
    cal.rows.push_back(row);
    if (!cal.chosen && row.usable()) cal.chosen = ev;
  }
  return cal;
}

TicksCounter::~TicksCounter() {
  if (fd_ >= 0) close(fd_);
}

TicksCounter& TicksCounter::operator=(TicksCounter&& o) noexcept {
  if (this != &o) {
    if (fd_ >= 0) close(fd_);
    fd_ = o.fd_;
    o.fd_ = -1;
  }
  return *this;
}

bool TicksCounter::open(pid_t tid, uint64_t raw_config, bool enable_on_exec, int* err) {
  if (fd_ >= 0) {
    close(fd_);
    fd_ = -1;
  }
  fd_ = perf_open(tid, raw_config, /*disabled=*/enable_on_exec, enable_on_exec);
  if (fd_ < 0 && err) *err = errno;
  return fd_ >= 0;
}

uint64_t TicksCounter::read() const {
  if (fd_ < 0) return kNoTicks;
  uint64_t v = 0;
  if (::read(fd_, &v, sizeof v) != static_cast<ssize_t>(sizeof v)) return kNoTicks;
  return v;
}

TicksInterrupt::~TicksInterrupt() { disarm(); }

bool TicksInterrupt::arm(pid_t tid, uint64_t raw_config, uint64_t period) {
  disarm();
  perf_event_attr attr;
  memset(&attr, 0, sizeof attr);
  attr.size = sizeof attr;
  attr.type = PERF_TYPE_RAW;
  attr.config = raw_config;
  attr.sample_period = period;
  attr.wakeup_events = 1;
  attr.disabled = 1;
  attr.exclude_kernel = 1;
  attr.exclude_hv = 1;
  fd_ = static_cast<int>(syscall(SYS_perf_event_open, &attr, tid, -1, -1, PERF_FLAG_FD_CLOEXEC));
  if (fd_ < 0) return false;
  f_owner_ex owner{F_OWNER_TID, tid};
  if (fcntl(fd_, F_SETOWN_EX, &owner) != 0 || fcntl(fd_, F_SETFL, O_ASYNC) != 0 ||
      fcntl(fd_, F_SETSIG, kTicksInterruptSignal) != 0 ||
      ioctl(fd_, PERF_EVENT_IOC_ENABLE, 0) != 0) {
    disarm();
    return false;
  }
  return true;
}

void TicksInterrupt::disarm() {
  if (fd_ >= 0) close(fd_);
  fd_ = -1;
}

}  // namespace td
