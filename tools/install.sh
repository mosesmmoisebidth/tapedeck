#!/bin/sh
# Installs a tapedeck release (the latest by default) into ~/.local.
#
#   curl -fsSL https://raw.githubusercontent.com/mosesmmoisebidth/tapedeck/main/tools/install.sh | sh
#
#   PREFIX=/opt/tapedeck sh install.sh   install somewhere else
#   VERSION=0.2.0 sh install.sh          install a given release
#
# Puts tapedeck and tapedeck-studio in PREFIX/bin, the preload library in
# PREFIX/lib/tapedeck (where tapedeck looks for it), and the docs and the demo
# in PREFIX/share/doc/tapedeck. The download is checked against the
# release's SHA256SUMS.
set -eu
repo=mosesmmoisebidth/tapedeck
prefix=${PREFIX:-$HOME/.local}

if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
  echo "tapedeck runs on x86-64 Linux only" >&2
  exit 1
fi
version=${VERSION:-}
if [ -z "$version" ]; then
  version=$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" |
            sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -n 1)
fi
if [ -z "$version" ]; then
  echo "could not find the latest tapedeck release" >&2
  exit 1
fi

name=tapedeck-$version-x86_64-linux
url=https://github.com/$repo/releases/download/v$version
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "downloading tapedeck $version"
curl -fsSL -o "$tmp/$name.tar.gz" "$url/$name.tar.gz"
curl -fsSL -o "$tmp/SHA256SUMS" "$url/SHA256SUMS"
if ! (cd "$tmp" && grep " $name.tar.gz\$" SHA256SUMS | sha256sum -c - > /dev/null); then
  echo "the download does not match the release's SHA256SUMS" >&2
  exit 1
fi
tar -C "$tmp" -xzf "$tmp/$name.tar.gz"

src=$tmp/$name
doc=$prefix/share/doc/tapedeck
mkdir -p "$prefix/bin" "$doc"
cp "$src/bin/"* "$prefix/bin/"
if [ -d "$src/lib/tapedeck" ]; then
  mkdir -p "$prefix/lib/tapedeck"
  cp "$src/lib/tapedeck/"* "$prefix/lib/tapedeck/"
fi
cp -R "$src/README.md" "$src/LICENSE" "$src/docs" "$src/examples" "$src/licenses" "$doc/"

echo "installed tapedeck $version into $prefix"
case ":$PATH:" in
  *":$prefix/bin:"*) ;;
  *) echo "note: $prefix/bin is not on your PATH" ;;
esac
"$prefix/bin/tapedeck" envcheck || true
