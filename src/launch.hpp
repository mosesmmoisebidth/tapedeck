// tapedeck: starting a program under ptrace, the same way for record and replay.
#pragma once

#include <sys/types.h>

#include <cstdint>
#include <string>
#include <vector>

namespace td {

struct LaunchSpec {
  std::vector<std::string> argv;
  // Empty: search PATH for argv[0] and keep the current environment (record).
  // Set: execve exactly this path with exactly `env` (replay).
  std::string exec_path;
  std::vector<std::string> env;
  std::string cwd;  // chdir here first, if set
  bool set_stack_limit = false;
  uint64_t stack_cur = 0;
  uint64_t stack_max = 0;
  bool output_to_null = false;  // stdout and stderr to /dev/null
  bool new_process_group = false;  // keep Ctrl-C in our terminal away from the program
};

// Forks a child that turns off address randomisation, makes rdtsc fault,
// asks to be traced and stops itself with SIGSTOP. When resumed, its next
// system call is the execve of the program. Returns the child's pid.
pid_t launch_traced(const LaunchSpec& spec);

}  // namespace td
