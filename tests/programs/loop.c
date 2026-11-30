// Pure computation with data-dependent branches, then a few system calls.
// Two recordings must produce identical events, tick counts included.
#include <stdio.h>

int main(void) {
  unsigned long long x = 1469598103934665603ULL;
  for (int i = 0; i < 2000000; ++i) {
    x ^= (unsigned)i;
    x *= 1099511628211ULL;
    if (x & 1) x += (unsigned)i;
  }
  printf("%llx\n", x);
  fflush(stdout);
  FILE* f = fopen("/dev/null", "w");
  if (f) {
    fprintf(f, "%llx", x);
    fclose(f);
  }
  return 0;
}
