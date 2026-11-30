// Reads the CPU clock five times. Under tapedeck every read traps and is recorded.
#include <stdio.h>
#include <x86intrin.h>

int main(void) {
  unsigned long long t[5];
  for (int i = 0; i < 5; ++i) t[i] = __rdtsc();
  int ok = 1;
  for (int i = 1; i < 5; ++i) {
    if (t[i] < t[i - 1]) ok = 0;
  }
  printf("rdtsc %s\n", ok ? "ok" : "went backwards");
  return 0;
}
