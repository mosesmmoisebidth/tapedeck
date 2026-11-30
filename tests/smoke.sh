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

# 7. A program that does not exist fails cleanly.
"$TD" record -- /nonexistent/program > /dev/null 2>&1; rc=$?
[ "$rc" -eq 127 ] && ok "missing program exits with 127" || bad "missing program exited with $rc"

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
