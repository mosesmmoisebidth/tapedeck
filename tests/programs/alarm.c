// A timer interrupts a tight loop every 2 ms. The loop mixes the number of
// signals seen so far into its result, so the printed value depends on the
// exact instruction where each signal landed. A replay must print the same.
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

static volatile sig_atomic_t hits = 0;

static void on_alarm(int sig) {
  (void)sig;
  hits = hits + 1;
}

int main(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_alarm;
  sa.sa_flags = SA_RESTART;
  sigaction(SIGALRM, &sa, NULL);

  struct itimerval every_2ms = {{0, 2000}, {0, 2000}};
  setitimer(ITIMER_REAL, &every_2ms, NULL);

  unsigned long long x = 0;
  long iterations = 0;
  while (hits < 20 && iterations < 4000000000L) {
    x = x * 6364136223846793005ULL + (unsigned long long)hits + 1;
    ++iterations;
  }
  struct itimerval off = {{0, 0}, {0, 0}};
  setitimer(ITIMER_REAL, &off, NULL);
  printf("%d signals, %ld iterations, %llx\n", (int)hits, iterations, x);
  return 0;
}
