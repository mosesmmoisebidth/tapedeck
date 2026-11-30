// tapedeck: the replay clock.
//
// A "tick" is one retired conditional branch in user space. The count of ticks
// plus the register state names any point in a run exactly, because a program
// that gets the same inputs executes the same branches in the same order.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace td {

struct CpuInfo {
  std::string vendor;  // "GenuineIntel", "AuthenticAMD"
  std::string brand;   // marketing name
  unsigned family = 0;
  unsigned model = 0;
  unsigned stepping = 0;
};
CpuInfo read_cpu_info();

// A raw PMU event that might count retired conditional branches.
struct TicksEvent {
  uint64_t raw_config = 0;
  std::string name;
};

struct CalibrationRow {
  TicksEvent event;
  bool opened = false;
  int open_errno = 0;
  int64_t delta = 0;           // count for 2N loop iterations minus count for N
  int64_t expected = 0;        // what "all retired conditional branches" must give
  bool deterministic = false;  // identical counts on every repeat
  bool usable() const { return opened && deterministic && delta == expected; }
};

struct Calibration {
  std::vector<CalibrationRow> rows;
  std::optional<TicksEvent> chosen;
};

// Runs every candidate event against the assembly loop in asm/calibrate.S and
// picks the first one that is both exact and deterministic.
Calibration calibrate_ticks();

// One hardware counter attached to one thread of the tracee.
class TicksCounter {
 public:
  TicksCounter() = default;
  ~TicksCounter();
  TicksCounter(const TicksCounter&) = delete;
  TicksCounter& operator=(const TicksCounter&) = delete;
  TicksCounter(TicksCounter&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
  TicksCounter& operator=(TicksCounter&& o) noexcept;

  // Attaches to `tid`. With `enable_on_exec`, counting starts at the next execve.
  bool open(pid_t tid, uint64_t raw_config, bool enable_on_exec, int* err = nullptr);
  bool valid() const { return fd_ >= 0; }
  // Current count, or kNoTicks if the counter is not open.
  uint64_t read() const;

 private:
  int fd_ = -1;
};

// The signal a TicksInterrupt sends. Programs almost never use SIGSTKFLT.
inline constexpr int kTicksInterruptSignal = 16;  // SIGSTKFLT

// Interrupts a thread after it retires a given number of further conditional
// branches, by having the kernel send it kTicksInterruptSignal. This is how
// replay runs at full speed to just before an exact point in the program.
class TicksInterrupt {
 public:
  TicksInterrupt() = default;
  ~TicksInterrupt();
  TicksInterrupt(const TicksInterrupt&) = delete;
  TicksInterrupt& operator=(const TicksInterrupt&) = delete;

  bool arm(pid_t tid, uint64_t raw_config, uint64_t period);
  void disarm();

 private:
  int fd_ = -1;
};

}  // namespace td
