// tapedeck: human-readable descriptions of events.
#pragma once

#include <string>

#include "trace.hpp"

namespace td {

// One line, as `tapedeck dump` prints it: "openat(AT_FDCWD, "/etc/x", 0x80000, 0) = 3".
std::string format_event(const Event& e);

// The call without its result: "openat(AT_FDCWD, "/etc/x", 0x80000, 0)".
std::string format_call(const Event& e);

std::string signal_name(int sig);

}  // namespace td
