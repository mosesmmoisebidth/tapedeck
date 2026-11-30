// tapedeck serve / tapedeck gdb: debug a recording with gdb.
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "commands.hpp"
#include "gdbserver.hpp"
#include "recorder.hpp"
#include "trace.hpp"

namespace td {

int cmd_serve(int argc, char** argv) {
  GdbServerOptions o;
  for (int i = 0; i < argc; ++i) {
    std::string a = argv[i];
    if ((a == "-p" || a == "--port") && i + 1 < argc) {
      o.port = atoi(argv[++i]);
    } else if (a == "-v" || a == "--verbose") {
      o.verbose = true;
    } else if (a == "-h" || a == "--help") {
      printf("usage: tapedeck serve [-p PORT] [-v] [TRACE_DIR]\n"
             "  waits for one gdb connection on 127.0.0.1 (then: target remote :PORT)\n");
      return 0;
    } else {
      o.trace_dir = a;
    }
  }
  if (o.trace_dir.empty()) o.trace_dir = default_trace_root() + "/latest";
  o.on_listen = [](int port) {
    fprintf(stderr, "tapedeck: waiting for gdb on 127.0.0.1:%d\n", port);
    fprintf(stderr, "tapedeck: in gdb, run:  target remote :%d\n", port);
  };
  return serve_gdb(o);
}

// Starts the server in a child process, waits until it listens, then
// replaces this process with gdb, already connected.
int cmd_gdb(int argc, char** argv) {
  std::string dir;
  std::vector<std::string> extra;
  for (int i = 0; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--") {
      extra.assign(argv + i + 1, argv + argc);
      break;
    }
    if (a == "-h" || a == "--help") {
      printf("usage: tapedeck gdb [TRACE_DIR] [-- GDB_ARGS...]\n"
             "  replays the recording under gdb: break, watch, continue, and reverse-continue,\n"
             "  reverse-step, reverse-next, reverse-finish\n");
      return 0;
    }
    dir = a;
  }
  if (dir.empty()) dir = default_trace_root() + "/latest";
  auto meta = read_meta(dir + "/meta");
  if (meta.empty()) {
    fprintf(stderr, "tapedeck gdb: no recording in %s\n", dir.c_str());
    return 2;
  }

  int fds[2];
  if (pipe(fds) != 0) return 2;
  pid_t child = fork();
  if (child == 0) {
    close(fds[0]);
    GdbServerOptions o;
    o.trace_dir = dir;
    o.on_listen = [&](int port) {
      if (write(fds[1], &port, sizeof port) < 0) _exit(2);
      close(fds[1]);
    };
    _exit(serve_gdb(o));
  }
  close(fds[1]);
  int port = 0;
  if (read(fds[0], &port, sizeof port) != static_cast<ssize_t>(sizeof port) || port == 0) {
    waitpid(child, nullptr, 0);
    return 2;
  }
  close(fds[0]);

  std::string target = "target remote 127.0.0.1:" + std::to_string(port);
  std::vector<std::string> args = {"gdb", "-q"};
  if (meta.count("exe")) args.push_back(meta["exe"]);
  args.insert(args.end(), {"-ex", target});
  args.insert(args.end(), extra.begin(), extra.end());
  std::vector<char*> cargs;
  for (std::string& s : args) cargs.push_back(s.data());
  cargs.push_back(nullptr);
  execvp("gdb", cargs.data());
  fprintf(stderr, "tapedeck gdb: cannot run gdb: %s\n", strerror(errno));
  kill(child, SIGKILL);
  return 2;
}

}  // namespace td
