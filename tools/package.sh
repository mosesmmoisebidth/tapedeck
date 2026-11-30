#!/bin/bash
# Builds a release tarball: tapedeck-<version>-x86_64-linux.tar.gz and SHA256SUMS.
# The binaries link libstdc++ statically, so they need only glibc 2.35 or newer
# (Ubuntu 22.04 and later); tapedeck studio also needs SDL2, OpenGL and libdw.
# Usage: tools/package.sh [OUT_DIR]
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$HOME/tapedeck-release}
build=$HOME/build/tapedeck-release
version=$(sed -n 's/^  VERSION \([0-9.]*\)$/\1/p' "$src/CMakeLists.txt" | head -1)
name=tapedeck-$version-x86_64-linux

cmake -S "$src" -B "$build" -DCMAKE_BUILD_TYPE=Release -DTAPEDECK_STUDIO=ON \
      -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" > /dev/null
cmake --build "$build" -j"$(nproc)" > /dev/null
echo "testing the release build"
bash "$src/tests/smoke.sh" "$build" | tail -1

rm -rf "$out/$name"
mkdir -p "$out/$name/bin" "$out/$name/lib/tapedeck" "$out/$name/licenses" "$out/$name/examples/strategy" \
         "$out/$name/docs"
cp "$build/tapedeck" "$out/$name/bin/"
[ -x "$build/studio/tapedeck-studio" ] && cp "$build/studio/tapedeck-studio" "$out/$name/bin/"
strip "$out/$name/bin/"*
# Loaded into recorded programs; tapedeck finds it at ../lib/tapedeck.
cp "$build/libtapedeck_preload.so" "$out/$name/lib/tapedeck/"
strip --strip-unneeded "$out/$name/lib/tapedeck/libtapedeck_preload.so"
cp "$src/README.md" "$src/LICENSE" "$out/$name/"
cp "$src/docs/PLAN.md" "$src/docs/DESIGN.md" "$out/$name/docs/"
cp "$src/examples/strategy/"{market_maker.c,tape.csv,README.md} "$out/$name/examples/strategy/"
cp "$src/studio/fonts/"*-OFL.txt "$out/$name/licenses/"
tar -C "$out" -czf "$out/$name.tar.gz" "$name"
# The same files as a Debian/Ubuntu package (installs under /usr).
deb=tapedeck_${version}_amd64.deb
rm -f "$build/$deb"
(cd "$build" && cpack -G DEB > /dev/null)
cp "$build/$deb" "$out/"
(cd "$out" && sha256sum "$name.tar.gz" "$deb" > SHA256SUMS)
echo "$out/$name.tar.gz"
echo "$out/$deb"
ls -la "$out/$name/bin"
cat "$out/SHA256SUMS"
