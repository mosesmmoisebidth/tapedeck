#!/bin/bash
# tapedeck smoke tests.
# Usage: tests/smoke.sh BUILD_DIR
set -u
B=$(cd "${1:?usage: smoke.sh BUILD_DIR}" && pwd) || exit 2
TD="$B/tapedeck"
[ -x "$TD" ] || { echo "no tapedeck binary in $B"; exit 2; }
P="$B/tests"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export TAPEDECK_DIR="$T/traces"

pass=0
fail=0
ok()  { echo "PASS  $1"; pass=$((pass + 1)); }
bad() { echo "FAIL  $1"; fail=$((fail + 1)); }
# Event lines of a dump, with the values that legitimately differ between two
# recordings masked out: thread ids, clock readings, and calls that return a
# process id. Those are inputs from outside the program, which is exactly what
# the trace stores. Tick positions, addresses and every call must still match.
events() {
  awk '$1 ~ /^[0-9]+$/ {
    $3 = ""
    line = $0
    sub(/rdtsc = 0x[0-9a-f]+/, "rdtsc = <clock>", line)
    sub(/rdtscp = 0x[0-9a-f]+, aux [0-9]+/, "rdtscp = <clock>", line)
    if (line ~ /(set_tid_address|getpid|gettid|getppid)\(/) sub(/= [0-9]+$/, "= <pid>", line)
    print line
  }' "$1"
}

# 1. The machine check runs.
if "$TD" envcheck > "$T/env.txt" 2>&1; then ok "envcheck"; else bad "envcheck"; cat "$T/env.txt"; fi
if grep -q "fast mode" "$T/env.txt"; then
  echo "      hardware branch counter available: tick counts are compared too"
else
  echo "      no hardware branch counter: tick counts are not checked"
fi

# 2. The program's output and exit code pass through unchanged.
out=$("$TD" record -o "$T/hello" -- "$P/hello" 2> "$T/hello.err"); rc=$?
if [ "$out" = "hello from tapedeck" ] && [ "$rc" -eq 7 ]; then
  ok "record passes output and exit code through"
else
  bad "record: output '$out', exit code $rc"; cat "$T/hello.err"
fi

# 3. The dump shows the system calls with their data.
"$TD" dump "$T/hello" > "$T/hello.txt" 2>&1
if grep -qF 'write(1, "hello from tapedeck\n", 20) = 20' "$T/hello.txt"; then
  ok "dump shows write() with its data"
else
  bad "dump is missing the write() line"; cat "$T/hello.txt"
fi
grep -qF 'exit_group(7) = ?' "$T/hello.txt" && ok "dump shows exit_group(7)" || bad "dump is missing exit_group(7)"
grep -qE 'exec .*/hello$' "$T/hello.txt" && ok "dump shows the exec" || bad "dump is missing the exec"

# 4. rdtsc traps and every clock read is recorded.
out=$("$TD" record -o "$T/rdtsc" -- "$P/rdtsc" 2> /dev/null)
n=$("$TD" dump "$T/rdtsc" | grep -c ' rdtsc = ')
if [ "$out" = "rdtsc ok" ] && [ "$n" -ge 5 ]; then
  ok "rdtsc trapped, emulated and recorded ($n reads)"
else
  bad "rdtsc: output '$out', $n reads recorded"
fi

# 5. Path arguments are captured.
printf 'tapedeck test input\n' > "$T/input.txt"
out=$("$TD" record -o "$T/files" -- "$P/files" "$T/input.txt" 2> /dev/null)
"$TD" dump "$T/files" > "$T/files.txt"
if [ "$out" = "read 20 bytes" ] && grep -qF "\"$T/input.txt\"" "$T/files.txt"; then
  ok "openat() path captured"
else
  bad "files: output '$out'"; grep -F openat "$T/files.txt"
fi

# 6. Determinism: two recordings of the same program give identical event streams.
"$TD" record -o "$T/loop1" -- "$P/loop" > "$T/loop1.out" 2> /dev/null
"$TD" record -o "$T/loop2" -- "$P/loop" > "$T/loop2.out" 2> /dev/null
"$TD" dump "$T/loop1" > "$T/loop1.txt"
"$TD" dump "$T/loop2" > "$T/loop2.txt"
nevents=$(events "$T/loop1.txt" | wc -l)
if [ "$nevents" -gt 10 ] && cmp -s "$T/loop1.out" "$T/loop2.out" &&
   diff <(events "$T/loop1.txt") <(events "$T/loop2.txt") > "$T/loop.diff"; then
  ok "two recordings give identical event streams ($nevents events)"
else
  bad "two recordings differ"; head -20 "$T/loop.diff"
fi

# 6b. Child processes record without hanging: fork with a pipe back, then
# posix_spawn, whose clone(CLONE_VFORK) keeps the parent waiting inside the
# call until the child has exec'd.
out=$(timeout 60 "$TD" record -q -o "$T/r-spawn" -- "$P/spawn" 2> /dev/null); rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -q 'read 20 bytes: hello from the child; child exited with 3' &&
   echo "$out" | grep -q 'spawned child says hi'; then
  ok "child processes (fork, pipe, posix_spawn) record without hanging"
else
  bad "recording child processes: exit $rc, output '$out'"
fi

# 7. A program that does not exist fails cleanly.
"$TD" record -- /nonexistent/program > /dev/null 2>&1; rc=$?
[ "$rc" -eq 127 ] && ok "missing program exits with 127" || bad "missing program exited with $rc"

# 8. Replay: same output and exit code as the recording, with every event matched.
# replay_same NAME PROGRAM [ARGS...]
replay_same() {
  local name=$1; shift
  local rec rep rrc prc
  rec=$("$TD" record -q -o "$T/r-$name" -- "$@" 2> /dev/null); rrc=$?
  rep=$("$TD" replay "$T/r-$name" 2> "$T/r-$name.err"); prc=$?
  if [ "$rec" = "$rep" ] && [ "$rrc" -eq "$prc" ] && grep -q "replay matched the recording" "$T/r-$name.err"; then
    ok "replay of $name matches (exit code $rrc)"
  else
    bad "replay of $name: recorded '$rec' ($rrc), replayed '$rep' ($prc)"; cat "$T/r-$name.err"
  fi
}
# Child processes: fork with a pipe back, posix_spawn (clone with
# CLONE_VFORK), a shell pipeline and Python's subprocess. Each child is
# replayed too, with its own memory, and output shows only what reached the
# terminal (a child's fd 1 may be a pipe).
replay_same spawn "$P/spawn"
# Children that die of signals: a crash, SIGTERM from the parent while it
# waits in pause(), and SIGKILL. Only that child ends; the replay goes on.
replay_same childsig "$P/childsig"
replay_same sh-pipe sh -c 'echo hi | tr a-z A-Z; echo done'
if command -v python3 > /dev/null; then
  replay_same subprocess python3 -c 'import subprocess; print(subprocess.run(["echo","child"],capture_output=True).stdout)'
fi
replay_same hello "$P/hello"
replay_same date date
replay_same random "$P/random"
replay_same clock "$P/clock"
replay_same pid "$P/pid"
replay_same crash "$P/crash"
replay_same loop "$P/loop"
if grep -q "fast mode" "$T/env.txt"; then
  # Timer signals landing at arbitrary instructions: needs the branch counter.
  replay_same alarm "$P/alarm"
  # Threads: a data race that loses a different number of updates every run,
  # and a producer with two consumers blocking on a mutex and condition
  # variables. The replay must interleave the threads exactly as recorded.
  replay_same race "$P/race"
  replay_same pingpong "$P/pingpong"
  # Time travel inside the multithreaded part: jump to a thread switch from
  # two directions and land on the identical moment.
  sw=$("$TD" dump "$T/r-pingpong" | awk '$1 ~ /^[0-9]+$/ && /gives up the CPU/ {print $1}' | sed -n '300p')
  "$TD" script "$T/r-pingpong" "event=$sw" event=20 "event=$sw" rstep step > "$T/tt.txt" 2>&1
  first=$(grep -m1 '^event=' "$T/tt.txt" | sed 's/  (.*ms)$//; s/^[^>]*>//')
  third=$(grep '^event=' "$T/tt.txt" | sed -n '3p' | sed 's/  (.*ms)$//; s/^[^>]*>//')
  if [ -n "$sw" ] && [ "$first" = "$third" ] && ! grep -q DIVERGED "$T/tt.txt"; then
    ok "threads: jumping back and forth to a thread switch lands on the identical moment"
  else
    bad "threads time travel"; cat "$T/tt.txt"
  fi
  # Calls recorded inside the process by the preload, under fire: a timer
  # signal (whose handler makes the same call) or a time slice landing in the
  # middle of one.
  replay_same bufstress-signals "$P/bufstress" signals
  replay_same bufstress-threads "$P/bufstress" threads
fi
mkdir "$T/dir" && touch "$T/dir/a" "$T/dir/b" && echo hi > "$T/dir/c"
replay_same ls ls -la --time-style=+%s "$T/dir"
# The preload records statx and friends inside the process. With it turned
# off, every call stops for tapedeck as before; both ways replay.
if "$TD" dump "$T/r-ls" | grep -q 'statx(AT_FDCWD, ".*(in process)'; then
  ok "ls: statx calls recorded inside the process by the preload"
else
  bad "ls: no calls recorded by the preload"
fi
# Calls glibc makes internally (readdir's getdents64) go through no function
# the preload can replace. After the first one, tapedeck reroutes that libc
# call site into the preload, so the rest are recorded in process too.
mkdir -p "$T/tree"/{a,b,c,d,e}/{x,y,z} && touch "$T/tree"/{a,b,c,d,e}/{x,y,z}/f
replay_same find find "$T/tree"
if "$TD" dump "$T/r-find" | grep -q 'rerouted to the preload' &&
   "$TD" dump "$T/r-find" | grep -q 'getdents64(.*(in process)'; then
  ok "find: libc's own getdents64 call site rerouted, later calls recorded in process"
else
  bad "find: no rerouted libc site"
fi
export TAPEDECK_NO_BUFFER=1
replay_same ls-unbuffered ls -la --time-style=+%s "$T/dir"
unset TAPEDECK_NO_BUFFER
"$TD" dump "$T/r-ls-unbuffered" | grep -q "(in process)" && bad "TAPEDECK_NO_BUFFER still buffered calls"
# Replay hands buffered calls their answers with no stop (td_replay_stub). With
# that off (one stop per call) the result must be the same, and a jump into
# the middle of a run of buffered calls must land identically both ways.
if TAPEDECK_NO_FEED=1 "$TD" replay "$T/r-ls" 2>&1 > /dev/null | grep -q "replay matched the recording"; then
  ok "replay with a stop per buffered call (TAPEDECK_NO_FEED) matches too"
else
  bad "replay with TAPEDECK_NO_FEED"
fi
if grep -q "fast mode" "$T/env.txt"; then
  mid=$("$TD" dump "$T/r-find" | awk '$1 ~ /^[0-9]+$/ && /in process/ {print $1}' | sed -n '6p')
  "$TD" script "$T/r-find" "event=$mid" restart "event=$mid" > "$T/feed.txt" 2>&1
  a=$(grep '^event=' "$T/feed.txt" | sed -n '1p' | sed 's/  (.*ms)$//')
  b=$(TAPEDECK_NO_FEED=1 "$TD" script "$T/r-find" "event=$mid" 2>&1 | grep '^event=' | sed 's/  (.*ms)$//')
  c=$(grep '^event=' "$T/feed.txt" | sed -n '2p' | sed 's/  (.*ms)$//')  # after a restart
  if [ -n "$mid" ] && [ "$a" = "$b" ] && [ "$a" = "$c" ] && ! grep -q DIVERGED "$T/feed.txt"; then
    ok "a jump into a run of buffered calls lands on the same moment with and without feeding"
  else
    bad "jump into buffered calls: '$a' '$b' '$c'"; cat "$T/feed.txt"
  fi
fi
# Replay answers each emulated call with one stop (PTRACE_SYSEMU). The older
# two-stop path (TAPEDECK_NO_SYSEMU=1) must give the same result.
if TAPEDECK_NO_SYSEMU=1 "$TD" replay "$T/r-ls" 2>&1 > /dev/null | grep -q "replay matched the recording"; then
  ok "replay with two stops per call (TAPEDECK_NO_SYSEMU) matches too"
else
  bad "replay with TAPEDECK_NO_SYSEMU"
fi
if command -v python3 > /dev/null; then
  replay_same python3 python3 -c 'import random, time, os; print(random.random(), time.time(), os.getpid())'
fi

# 9. Replay needs nothing but the trace: delete the input file first.
printf 'banana\napple\ncherry\n' > "$T/fruit.txt"
"$TD" record -q -o "$T/r-sort" -- sort "$T/fruit.txt" > "$T/sort.rec" 2> /dev/null
rm "$T/fruit.txt"
if "$TD" replay "$T/r-sort" 2> /dev/null | cmp -s - "$T/sort.rec"; then
  ok "replay works after the input file is deleted"
else
  bad "replay after deleting the input differs"
fi

# 10. The same recording replays the same way every time.
"$TD" record -q -o "$T/r-many" -- date > "$T/many.rec" 2> /dev/null
same=0
for i in $(seq 1 20); do
  "$TD" replay "$T/r-many" 2> /dev/null | cmp -s - "$T/many.rec" && same=$((same + 1))
done
[ "$same" -eq 20 ] && ok "20 replays in a row are identical" || bad "only $same of 20 replays were identical"

# 11. A changed program is caught: replace the binary after recording it.
cp "$P/loop" "$T/prog"
"$TD" record -q -o "$T/r-changed" -- "$T/prog" > /dev/null 2>&1
cp "$P/hello" "$T/prog"
"$TD" replay "$T/r-changed" > /dev/null 2> "$T/changed.err"; rc=$?
if [ "$rc" -eq 125 ] && grep -q "replay DIVERGED" "$T/changed.err"; then
  ok "divergence detected when the program changes"
else
  bad "a changed program was not detected (exit code $rc)"; cat "$T/changed.err"
fi

# 12. Time travel: reverse-continue, reverse-step, watchpoints, breakpoints, event jumps.
if grep -q "fast mode" "$T/env.txt" && [ -x "$P/td_session_test" ]; then
  base=0x555555554000  # where a PIE program loads with address randomisation off
  bal=$(nm "$P/watch" | awk '$3 == "balance" {print $1}')
  app=$(nm "$P/watch" | awk '$3 == "apply" {print $1}')
  "$TD" record -q -o "$T/r-watch" -- "$P/watch" > /dev/null 2>&1
  if "$P/td_session_test" "$T/r-watch" "$(printf 0x%x $((base + 0x$bal)))" \
       "$(printf 0x%x $((base + 0x$app)))" > "$T/session.txt" 2>&1; then
    ok "time travel: $(grep -c '^PASS' "$T/session.txt") checks (reverse-continue, reverse-step, watchpoints, breakpoints)"
  else
    bad "time travel"; cat "$T/session.txt"
  fi
fi

# 12b. The demo: walk back from the crash with a watchpoint. The target write
# sits right after two clock reads, which once tripped up the engine.
if grep -q "fast mode" "$T/env.txt" && [ -x "$B/examples/market_maker" ]; then
  mm_src=$(cd "$(dirname "$0")/.." && pwd)/examples/strategy/tape.csv
  "$TD" record -q -o "$T/r-mm" -- "$B/examples/market_maker" "$mm_src" > /dev/null 2>&1
  op=$(nm "$B/examples/market_maker" | awk '$3 == "order_price" {print $1}')
  OP=$(printf '%x' $((0x555555554000 + 0x$op)))
  last=$(( $("$TD" dump "$T/r-mm" | awk '/^events/ {print $2}') - 1 ))
  "$TD" script "$T/r-mm" "watch=$OP:8" "event=$last" rcont rcont > "$T/mm.txt" 2>&1
  if [ "$(grep -c -- '-> watchpoint' "$T/mm.txt")" -eq 2 ] && ! grep -q DIVERGED "$T/mm.txt"; then
    ok "demo: from the crash, two reverse-continues stop on the last two writes of order_price"
  else
    bad "demo reverse watchpoint"; cat "$T/mm.txt"
  fi
fi

# 13. gdb drives a recording through the gdb remote protocol, both directions.
if grep -q "fast mode" "$T/env.txt" && command -v gdb > /dev/null; then
  timeout 120 "$TD" gdb "$T/r-watch" -- -batch -nx \
    -ex 'break apply' -ex 'continue' -ex 'print balance' -ex 'continue' -ex 'print balance' \
    -ex 'reverse-continue' -ex 'print balance' -ex 'delete' -ex 'watch balance' -ex 'continue' \
    -ex 'continue' -ex 'reverse-continue' -ex 'bt' -ex 'delete' -ex 'continue' -ex 'kill' > "$T/gdb.txt" 2>&1
  if grep -q '^\$1 = 1000' "$T/gdb.txt" && grep -q '^\$2 = 1001' "$T/gdb.txt" && grep -q '^\$3 = 1000' "$T/gdb.txt" &&
     grep -A3 'Old value = 1003' "$T/gdb.txt" | grep -q 'apply (amount=2)' &&
     grep -q 'in main () at .*watch.c:14' "$T/gdb.txt" &&
     grep -q 'No more reverse-execution history' "$T/gdb.txt" && [ "$(grep -c '^final 1084' "$T/gdb.txt")" -eq 1 ]; then
    ok "gdb: breakpoints, watchpoints and reverse-continue through tapedeck gdb"
  else
    bad "gdb session"; cat "$T/gdb.txt"
  fi
  "$TD" record -q -o "$T/r-crash" -- "$P/crash" > /dev/null 2>&1
  timeout 60 "$TD" gdb "$T/r-crash" -- -batch -nx -ex 'continue' -ex 'print o' -ex 'kill' > "$T/gdbc.txt" 2>&1
  if grep -q 'Program received signal SIGSEGV' "$T/gdbc.txt" && grep -q 'struct order \*) 0x0' "$T/gdbc.txt"; then
    ok "gdb: a recorded crash stops at the fault with the null pointer visible"
  else
    bad "gdb crash session"; cat "$T/gdbc.txt"
  fi
fi

# 14. Timeline export (Trace Event JSON for ui.perfetto.dev): valid JSON, one
# lane per thread, markers in execution order.
if command -v python3 > /dev/null; then
  trace="$T/r-hello"
  want=1
  if [ -d "$T/r-pingpong" ]; then trace="$T/r-pingpong"; want=4; fi
  if "$TD" export "$trace" -o "$T/timeline.json" > /dev/null 2>&1 &&
     python3 - "$T/timeline.json" "$want" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1]))
ev = d["traceEvents"]
lanes = sum(1 for e in ev if e.get("name") == "thread_name")
ts = [e["ts"] for e in ev if e["ph"] == "i"]
ok = lanes == int(sys.argv[2]) and ts and all(a < b for a, b in zip(ts, ts[1:])) and \
     any(e["name"] == "exit_group" for e in ev)
sys.exit(0 if ok else 1)
EOF
  then
    ok "export: a timeline for ui.perfetto.dev with one lane per thread ($want)"
  else
    bad "export: timeline JSON"
  fi
fi

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
