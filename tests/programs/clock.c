// Reads the clock thousands of times through the vDSO. A replay must print the same numbers.
#include <stdio.h>
#include <sys/time.h>
#include <time.h>

int main(void) {
  struct timespec ts;
  unsigned long long sum = 0;
  for (int i = 0; i < 2000; ++i) {
    clock_gettime(i % 2 ? CLOCK_MONOTONIC : CLOCK_REALTIME, &ts);
    sum += (unsigned long long)ts.tv_nsec;
  }
  struct timeval tv;
  gettimeofday(&tv, NULL);
  time_t t = time(NULL);
  printf("%llu %ld %ld\n", sum, (long)tv.tv_usec, (long)t);
  return 0;
}
