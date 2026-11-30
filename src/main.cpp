// tapedeck: time-travel debugger for x86-64 Linux.
#include <cstdio>
#include <string>

#include "commands.hpp"

namespace {

void usage(FILE* f) {
  fprintf(f,
          "usage: tapedeck <command> [options]\n"
          "\n"
          "commands:\n"
          "  envcheck   check this machine: ptrace, rdtsc trapping, branch counter\n"
          "  version    print the version\n");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    usage(stderr);
    return 2;
  }
  std::string cmd = argv[1];
  if (cmd == "envcheck") return td::cmd_envcheck();
  if (cmd == "version" || cmd == "--version") {
    printf("tapedeck %s\n", TAPEDECK_VERSION);
    return 0;
  }
  if (cmd == "help" || cmd == "--help" || cmd == "-h") {
    usage(stdout);
    return 0;
  }
  fprintf(stderr, "tapedeck: unknown command '%s'\n\n", argv[1]);
  usage(stderr);
  return 2;
}
