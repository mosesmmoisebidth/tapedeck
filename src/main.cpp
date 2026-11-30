// tapedeck: time-travel debugger for x86-64 Linux.
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "commands.hpp"
#include "recorder.hpp"
#include "replayer.hpp"

namespace {

void usage(FILE* f) {
  fprintf(f,
          "usage: tapedeck <command> [options]\n"
          "\n"
          "commands:\n"
          "  record [-o DIR] [--no-ticks] [--no-buffer] [--] PROGRAM [ARGS...]\n"
          "             run PROGRAM and record everything it receives\n"
          "  replay [-q] [TRACE_DIR]\n"
          "             run the recording again, exactly (default: the latest recording)\n"
          "  dump [--summary] [TRACE_DIR]\n"
          "             print a trace (default: the latest recording)\n"
          "  export [-o FILE] [TRACE_DIR]\n"
          "             write a timeline of the recording for ui.perfetto.dev or chrome://tracing\n"
          "  studio [TRACE_DIR]\n"
          "             open a recording in tapedeck studio, the desktop debugger\n"
          "  gdb [TRACE_DIR] [-- GDB_ARGS]\n"
          "             debug a recording in gdb, forwards and backwards\n"
          "  serve [-p PORT] [TRACE_DIR]\n"
          "             gdb remote protocol server, for gdb or VS Code to connect to\n"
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
    } else if (a == "--no-buffer") {
      o.use_buffer = false;
    } else if (a == "-q" || a == "--quiet") {
      o.quiet = true;
    } else if (a == "-h" || a == "--help") {
      printf(
          "usage: tapedeck record [-o DIR] [--no-ticks] [--no-buffer] [-q] [--] PROGRAM [ARGS...]\n"
          "  -o DIR       where to save the trace (default: a new directory under the trace root)\n"
          "  --no-ticks   do not use the hardware branch counter\n"
          "  --no-buffer  stop for every system call (no in-process recording by the preload)\n"
          "  -q           no summary or warnings\n");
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
    fprintf(stderr, "usage: tapedeck record [-o DIR] [--no-ticks] [--no-buffer] [-q] [--] PROGRAM [ARGS...]\n");
    return 2;
  }

  RecordResult r = record(o);
  if (!r.started) return r.exit_code ? r.exit_code : 127;
  if (!o.quiet) {
    std::string in_process;
    if (r.buffered) {
      in_process = " (" + std::to_string(r.buffered) + " recorded inside the process";
      if (r.patched_sites) in_process += ", " + std::to_string(r.patched_sites) + " libc sites rerouted";
      in_process += ")";
    }
    fprintf(stderr,
            "\ntapedeck: recorded %llu events (%llu system calls%s, %llu clock reads, %llu signals)"
            " in %.3f s\n",
            static_cast<unsigned long long>(r.events), static_cast<unsigned long long>(r.syscalls),
            in_process.c_str(), static_cast<unsigned long long>(r.clock_reads),
            static_cast<unsigned long long>(r.signals), r.seconds);
    fprintf(stderr, "tapedeck: trace saved to %s\n", r.trace_dir.c_str());
  }
  return r.exit_code;
}

// Exit code: the program's own exit code if the replay matched, 125 if it
// diverged, 2 if it could not start.
int cmd_replay(int argc, char** argv) {
  ReplayOptions o;
  for (int i = 0; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "-q" || a == "--no-output") {
      o.echo_output = false;
    } else if (a == "-h" || a == "--help") {
      printf("usage: tapedeck replay [-q] [TRACE_DIR]\n"
             "  -q   do not print the program's recorded output\n");
      return 0;
    } else if (!a.empty() && a[0] == '-') {
      fprintf(stderr, "tapedeck replay: unknown option %s\n", a.c_str());
      return 2;
    } else {
      o.trace_dir = a;
    }
  }
  if (o.trace_dir.empty()) o.trace_dir = default_trace_root() + "/latest";

  ReplayResult r = replay(o);
  if (!r.error.empty()) {
    fprintf(stderr, "tapedeck replay: %s\n", r.error.c_str());
    return 2;
  }
  if (!r.ok) {
    fprintf(stderr, "\ntapedeck: replay DIVERGED %s\n", r.divergence.c_str());
    fprintf(stderr, "tapedeck: %zu of %zu events matched before that\n", r.matched, r.total_events);
    return 125;
  }
  fprintf(stderr,
          "\ntapedeck: replay matched the recording: %zu of %zu events (%llu calls answered from "
          "the trace, %llu performed, %llu clock reads), %s, %.3f s\n",
          r.matched, r.total_events, static_cast<unsigned long long>(r.emulated),
          static_cast<unsigned long long>(r.executed),
          static_cast<unsigned long long>(r.clock_reads),
          r.ticks_checked ? "branch count checked at every event" : "branch counts not checked",
          r.seconds);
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
  if (cmd == "replay") return td::cmd_replay(sub_argc, sub_argv);
  if (cmd == "dump") return td::cmd_dump(sub_argc, sub_argv);
  if (cmd == "export") return td::cmd_export(sub_argc, sub_argv);
  if (cmd == "bench") return td::cmd_bench(sub_argc, sub_argv);
  if (cmd == "serve") return td::cmd_serve(sub_argc, sub_argv);
  if (cmd == "gdb") return td::cmd_gdb(sub_argc, sub_argv);
  if (cmd == "script") return td::cmd_script(sub_argc, sub_argv);
  if (cmd == "envcheck") return td::cmd_envcheck();
  if (cmd == "studio") {
    // tapedeck-studio lives next to tapedeck (installed) or in studio/ (build tree).
    std::error_code ec;
    std::filesystem::path self = std::filesystem::read_symlink("/proc/self/exe", ec).parent_path();
    for (const char* rel : {"tapedeck-studio", "studio/tapedeck-studio"}) {
      std::filesystem::path p = self / rel;
      if (access(p.c_str(), X_OK) != 0) continue;
      std::vector<char*> args{const_cast<char*>(p.c_str())};
      for (int i = 0; i < sub_argc; ++i) args.push_back(sub_argv[i]);
      args.push_back(nullptr);
      execv(p.c_str(), args.data());
      fprintf(stderr, "tapedeck: cannot start %s: %s\n", p.c_str(), strerror(errno));
      return 1;
    }
    fprintf(stderr, "tapedeck: tapedeck studio is not built (it needs SDL2, OpenGL and libdw)\n");
    return 1;
  }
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
