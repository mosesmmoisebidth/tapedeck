// tapedeck bench: how much slower does a program run while it is recorded?
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

#include "commands.hpp"
#include "recorder.hpp"
#include "util.hpp"

namespace fs = std::filesystem;

namespace td {
namespace {

// Wall time of one untraced run, or -1 if the program could not be started.
double run_native(const std::vector<std::string>& argv) {
  std::vector<char*> cargv;
  for (const std::string& s : argv) cargv.push_back(const_cast<char*>(s.c_str()));
  cargv.push_back(nullptr);
  fflush(stdout);
  double t0 = now_seconds();
  pid_t pid = fork();
  if (pid == 0) {
    int fd = ::open("/dev/null", O_WRONLY);
    if (fd >= 0) {
      dup2(fd, 1);
      dup2(fd, 2);
      close(fd);
    }
    execvp(cargv[0], cargv.data());
    _exit(127);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  double t = now_seconds() - t0;
  if (WIFEXITED(st) && WEXITSTATUS(st) == 127) return -1;
  return t;
}

double median(std::vector<double> v) {
  std::sort(v.begin(), v.end());
  size_t n = v.size();
  return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
}

std::string human_bytes(uint64_t b) {
  if (b < 1024) return strprintf("%llu B", static_cast<unsigned long long>(b));
  if (b < 1024 * 1024) return strprintf("%.1f KB", static_cast<double>(b) / 1024);
  return strprintf("%.1f MB", static_cast<double>(b) / (1024 * 1024));
}

}  // namespace

int cmd_bench(int argc, char** argv) {
  int runs = 5;
  int i = 0;
  for (; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--") {
      ++i;
      break;
    }
    if ((a == "-n" || a == "--runs") && i + 1 < argc) {
      runs = std::max(1, atoi(argv[++i]));
    } else if (!a.empty() && a[0] == '-') {
      fprintf(stderr, "usage: tapedeck bench [-n RUNS] [--] PROGRAM [ARGS...]\n");
      return 2;
    } else {
      break;
    }
  }
  std::vector<std::string> prog(argv + i, argv + argc);
  if (prog.empty()) {
    fprintf(stderr, "usage: tapedeck bench [-n RUNS] [--] PROGRAM [ARGS...]\n");
    return 2;
  }
  std::string cmdline;
  for (const std::string& s : prog) cmdline += (cmdline.empty() ? "" : " ") + s;
  printf("tapedeck bench: %s  (%d runs each, program output discarded)\n\n", cmdline.c_str(), runs);

  if (run_native(prog) < 0) {  // also warms the page cache
    fprintf(stderr, "tapedeck bench: cannot run %s\n", prog[0].c_str());
    return 1;
  }
  // Native runs, recordings, and recordings without the preload (every
  // system call stops) take turns, so all three see the same conditions.
  std::vector<double> native, recorded, unbuffered;
  fs::path tmp = fs::temp_directory_path() / strprintf("tapedeck-bench-%d", getpid());
  RecordResult last;
  for (int r = 0; r < runs; ++r) {
    native.push_back(run_native(prog));
    for (int k = 0; k < 2; ++k) {
      int buffered = (k + r) % 2;  // alternate which goes first
      RecordOptions o;
      o.argv = prog;
      o.trace_dir = (tmp / std::to_string(r)).string();
      o.quiet = true;
      o.child_output_to_null = true;
      o.use_buffer = buffered != 0;
      RecordResult res = record(o);
      (buffered ? recorded : unbuffered).push_back(res.seconds);
      if (buffered) last = res;
    }
  }
  std::error_code ec;
  fs::remove_all(tmp, ec);

  double n = median(native);
  double rec = median(recorded);
  double unb = median(unbuffered);
  printf("  native     %9.4f s   (median)\n", n);
  printf("  recorded   %9.4f s   (median)\n", rec);
  printf("  overhead   %9.1fx\n", n > 0 ? rec / n : 0.0);
  printf("  without the preload (every system call stops): %.4f s, %.1fx\n\n", unb, n > 0 ? unb / n : 0.0);
  printf("  each recording: %llu events (%llu system calls, %llu of them in process), trace %s\n",
         static_cast<unsigned long long>(last.events), static_cast<unsigned long long>(last.syscalls),
         static_cast<unsigned long long>(last.buffered), human_bytes(last.trace_bytes).c_str());
  printf("  ticks: %s\n", last.ticks ? "on" : "off (no exact hardware counter)");
  return 0;
}

}  // namespace td
