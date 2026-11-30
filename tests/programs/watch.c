// A balance changes 20 times, with a system call (a write) every 5 changes.
// The time-travel tests put a watchpoint on `balance` and a breakpoint on
// apply(), and check that going backwards visits the same moments as going
// forwards, in reverse order.
#include <stdio.h>

volatile long balance = 1000;

__attribute__((noinline)) void apply(long amount) { balance += amount; }

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);  // one write per printf, so events sit between the changes
  for (int i = 1; i <= 20; ++i) {
    apply(i % 3 == 0 ? -i : i);
    if (i % 5 == 0) printf("after %d changes: %ld\n", i, balance);
  }
  printf("final %ld\n", balance);
  return 0;
}
