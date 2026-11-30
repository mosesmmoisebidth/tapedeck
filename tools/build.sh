#!/bin/bash
# Configure and build tapedeck.
# Usage: tools/build.sh [build-dir]     (default: ~/build/tapedeck)
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
build=${1:-$HOME/build/tapedeck}
cmake -S "$src" -B "$build" -DCMAKE_BUILD_TYPE=RelWithDebInfo > /dev/null
cmake --build "$build" -j"$(nproc)"
