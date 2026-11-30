// tapedeck: time-travel debugger for x86-64 Linux.
#include <cstdio>
#include <string>

#include "commands.hpp"
#include "recorder.hpp"

namespace {

void usage(FILE* f) {
  fprintf(f,
          "usage: tapedeck <command> [options]\n"
          "\n"
          "commands:\n"
          "  record [-o DIR] [--no-ticks] [--] PROGRAM [ARGS...]\n"
          "             run PROGRAM and record everything it receives\n"
          "  dump [--summary] [TRACE_DIR]\n"
          "             print a trace (default: the latest recording)\n"
          "  bench [-n RUNS] [--] PROGRAM [ARGS...]\n"
          "             measure recording overhead against a native run\n"
          "  envcheck   check this machine: ptrace, rdtsc trapping, branch counter\n"
          "  version    print the version\n");
}

}  // namespace

namespace td {

int cmd_record(int argc, char** argv) {
  RecordOptions o;
  int i = 0;
  for (; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--") {
      ++i;
      break;
    }
    if (a == "-o" || a == "--output") {
      if (i + 1 >= argc) {
        fprintf(stderr, "tapedeck record: %s needs a directory\n", a.c_str());
        return 2;
      }
      o.trace_dir = argv[++i];
    } else if (a == "--no-ticks") {
      o.use_ticks = false;
    } else if (a == "-q" || a == "--quiet") {
      o.quiet = true;
    } else if (a == "-h" || a == "--help") {
      printf("usage: tapedeck record [-o DIR] [--no-ticks] [-q] [--] PROGRAM [ARGS...]\n");
      return 0;
    } else if (!a.empty() && a[0] == '-') {
      fprintf(stderr, "tapedeck record: unknown option %s\n", a.c_str());
      return 2;
    } else {
      break;
    }
  }
  for (; i < argc; ++i) o.argv.push_back(argv[i]);
  if (o.argv.empty()) {
    fprintf(stderr, "usage: tapedeck record [-o DIR] [--no-ticks] [-q] [--] PROGRAM [ARGS...]\n");
    return 2;
  }

  RecordResult r = record(o);
  if (!r.started) return r.exit_code ? r.exit_code : 127;
  if (!o.quiet) {
    fprintf(stderr,
            "\ntapedeck: recorded %llu events (%llu system calls, %llu clock reads, %llu signals)"
            " in %.3f s\n",
            static_cast<unsigned long long>(r.events), static_cast<unsigned long long>(r.syscalls),
            static_cast<unsigned long long>(r.clock_reads),
            static_cast<unsigned long long>(r.signals), r.seconds);
    fprintf(stderr, "tapedeck: trace saved to %s\n", r.trace_dir.c_str());
  }
  return r.exit_code;
}

}  // namespace td

int main(int argc, char** argv) {
  if (argc < 2) {
    usage(stderr);
    return 2;
  }
  std::string cmd = argv[1];
  int sub_argc = argc - 2;
  char** sub_argv = argv + 2;
  if (cmd == "record") return td::cmd_record(sub_argc, sub_argv);
  if (cmd == "dump") return td::cmd_dump(sub_argc, sub_argv);
  if (cmd == "bench") return td::cmd_bench(sub_argc, sub_argv);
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
