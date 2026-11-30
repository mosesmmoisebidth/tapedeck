// tapedeck: entry points for each command line subcommand.
// Each one gets the arguments that follow the subcommand name.
#pragma once

namespace td {

int cmd_envcheck();
int cmd_record(int argc, char** argv);
int cmd_replay(int argc, char** argv);
int cmd_dump(int argc, char** argv);
int cmd_export(int argc, char** argv);
int cmd_bench(int argc, char** argv);
int cmd_serve(int argc, char** argv);
int cmd_gdb(int argc, char** argv);
int cmd_script(int argc, char** argv);

}  // namespace td
