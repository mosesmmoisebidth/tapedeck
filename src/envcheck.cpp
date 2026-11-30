// tapedeck envcheck: can this machine record, and how precisely?
#include <asm/prctl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <x86intrin.h>

#include <cstdio>
#include <cstring>
#include <string>

#include "commands.hpp"
#include "perf_ticks.hpp"
#include "util.hpp"

#ifndef ARCH_SET_CPUID
#define ARCH_SET_CPUID 0x1012
#endif

namespace td {
namespace {

// Runs `fn` in a child process and returns its wait status.
template <typename F>
int in_child(F fn) {
  fflush(stdout);
  fflush(stderr);
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    fn();
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  return st;
}

bool check_ptrace() {
  fflush(stdout);
  pid_t pid = fork();
  if (pid < 0) return false;
  if (pid == 0) {
    if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0) _exit(2);
    raise(SIGSTOP);
    _exit(0);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  if (!WIFSTOPPED(st)) return false;
  ptrace(PTRACE_CONT, pid, nullptr, nullptr);
  waitpid(pid, &st, 0);
  return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

// With PR_TSC_SIGSEGV, rdtsc must fault. That is how every clock read gets recorded.
bool check_rdtsc_trap() {
  int st = in_child([] {
    prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0);
    volatile unsigned long long t = __rdtsc();
    (void)t;
  });
  return WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV;
}

// CPUID faulting lets tapedeck record cpuid results too (used from Phase 3).
bool check_cpuid_faulting() {
  int st = in_child([] {
    if (syscall(SYS_arch_prctl, ARCH_SET_CPUID, 0) != 0) _exit(1);
  });
  return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

std::string sysctl_value(const char* path) {
  std::string s = read_text_file(path);
  while (!s.empty() && (s.back() == '\n' || s.back() == ' ')) s.pop_back();
  return s.empty() ? "n/a" : s;
}

}  // namespace

int cmd_envcheck() {
  CpuInfo cpu = read_cpu_info();
  utsname u{};
  uname(&u);

  printf("tapedeck environment check\n\n");
  printf("  cpu                  %s\n", cpu.brand.c_str());
  printf("                       %s, family %u, model %u (0x%x), stepping %u\n",
         cpu.vendor.c_str(), cpu.family, cpu.model, cpu.model, cpu.stepping);
  printf("  kernel               %s\n", u.release);
  printf("  perf_event_paranoid  %s\n",
         sysctl_value("/proc/sys/kernel/perf_event_paranoid").c_str());
  printf("  ptrace_scope         %s\n\n",
         sysctl_value("/proc/sys/kernel/yama/ptrace_scope").c_str());

  bool pt = check_ptrace();
  bool tsc = check_rdtsc_trap();
  bool cpuid = check_cpuid_faulting();
  printf("  ptrace               %s\n", pt ? "ok" : "FAILED");
  printf("  rdtsc trapping       %s\n", tsc ? "ok" : "FAILED");
  printf("  cpuid faulting       %s\n\n",
         cpuid ? "ok" : "not available (cpuid results will not be recorded)");

  printf("  branch counter calibration\n");
  printf("  (assembly loop: N vs 2N iterations, exactly 2 conditional branches each)\n\n");
  Calibration cal = calibrate_ticks();
  if (cal.rows.empty()) printf("    no known counter for this CPU vendor\n");
  for (const CalibrationRow& r : cal.rows) {
    if (!r.opened) {
      printf("    0x%06llx  %-52s  cannot open: %s\n",
             static_cast<unsigned long long>(r.event.raw_config), r.event.name.c_str(),
             strerror(r.open_errno));
      continue;
    }
    printf("    0x%06llx  %-52s  counted %lld, need %lld, %s%s\n",
           static_cast<unsigned long long>(r.event.raw_config), r.event.name.c_str(),
           static_cast<long long>(r.delta), static_cast<long long>(r.expected),
           r.deterministic ? "same every run" : "VARIES between runs",
           r.usable() ? "  <- exact" : "");
  }
  printf("\n");

  if (!pt || !tsc) {
    printf("result: tapedeck cannot record on this machine\n");
    return 1;
  }
  if (cal.chosen) {
    printf("result: fast mode, exact positions using counter 0x%llx\n",
           static_cast<unsigned long long>(cal.chosen->raw_config));
  } else {
    printf("result: no-PMU mode, recording works but signals and thread switches\n"
           "        will be limited to system call boundaries\n");
  }
  return 0;
}

}  // namespace td
