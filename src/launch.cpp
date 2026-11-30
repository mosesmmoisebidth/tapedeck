#include "launch.hpp"

#include <fcntl.h>
#include <signal.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

namespace td {

pid_t launch_traced(const LaunchSpec& spec) {
  // Build every array before fork, so the child does no allocation.
  std::vector<char*> cargv;
  for (const std::string& s : spec.argv) cargv.push_back(const_cast<char*>(s.c_str()));
  cargv.push_back(nullptr);
  std::vector<char*> cenv;
  for (const std::string& s : spec.env) cenv.push_back(const_cast<char*>(s.c_str()));
  cenv.push_back(nullptr);

  fflush(stdout);
  fflush(stderr);
  pid_t pid = fork();
  if (pid != 0) return pid;

  // Child. Nothing here is traced yet, except the final execve.
  if (spec.output_to_null) {
    int fd = ::open("/dev/null", O_WRONLY);
    if (fd >= 0) {
      dup2(fd, 1);
      dup2(fd, 2);
      close(fd);
    }
  }
  if (!spec.cwd.empty() && chdir(spec.cwd.c_str()) != 0) {
    fprintf(stderr, "tapedeck: cannot enter %s: %s\n", spec.cwd.c_str(), strerror(errno));
    _exit(127);
  }
  if (spec.new_process_group) setpgid(0, 0);
  if (spec.set_stack_limit) {
    // The stack limit decides where the kernel places mmap regions.
    rlimit rl{static_cast<rlim_t>(spec.stack_cur), static_cast<rlim_t>(spec.stack_max)};
    setrlimit(RLIMIT_STACK, &rl);
  }
  personality(personality(0xffffffff) | ADDR_NO_RANDOMIZE);  // same addresses every run
  prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0);               // rdtsc faults, so we see it
  if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0) _exit(126);
  raise(SIGSTOP);
  if (spec.exec_path.empty()) {
    execvp(cargv[0], cargv.data());
  } else {
    execve(spec.exec_path.c_str(), cargv.data(), cenv.data());
  }
  fprintf(stderr, "tapedeck: cannot run %s: %s\n", cargv[0], strerror(errno));
  _exit(127);
}

}  // namespace td
