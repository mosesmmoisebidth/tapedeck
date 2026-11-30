#!/bin/bash
# Records a program once, then replays it N times and checks every replay
# matched the recording event for event and printed the same output.
# Usage: tools/replay_stress.sh N PROGRAM [ARGS...]
set -u
n=${1:?usage: replay_stress.sh N PROGRAM [ARGS...]}
shift
TD=${TAPEDECK:-$HOME/build/tapedeck/tapedeck}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

"$TD" record -q -o "$dir/trace" -- "$@" > "$dir/recorded.out" 2> /dev/null
start=$(date +%s.%N)
ok=0
for i in $(seq 1 "$n"); do
  if "$TD" replay "$dir/trace" > "$dir/replayed.out" 2> "$dir/replay.err" &&
     grep -q "replay matched the recording" "$dir/replay.err" &&
     cmp -s "$dir/recorded.out" "$dir/replayed.out"; then
    ok=$((ok + 1))
  else
    echo "replay $i differed:"
    cat "$dir/replay.err"
  fi
done
end=$(date +%s.%N)
echo "$ok of $n replays matched exactly ($(awk "BEGIN { printf \"%.1f\", $end - $start }") s)"
[ "$ok" -eq "$n" ]
