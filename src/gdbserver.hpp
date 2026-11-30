// tapedeck: a gdb remote protocol server on top of the replay engine, so gdb
// (and anything that drives gdb, such as VS Code) can debug a recording,
// forwards and backwards.
#pragma once

#include <functional>
#include <string>

namespace td {

struct GdbServerOptions {
  std::string trace_dir;
  int port = 0;                            // 0: pick a free port
  std::function<void(int port)> on_listen;  // called once the socket is listening
  bool verbose = false;                     // log every packet to stderr
};

// Opens the recording, waits for one gdb connection on 127.0.0.1 and serves
// it until gdb detaches or disconnects. Returns a process exit code.
int serve_gdb(const GdbServerOptions& opt);

}  // namespace td
