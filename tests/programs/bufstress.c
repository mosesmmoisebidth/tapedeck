// Calls recorded inside the process (the preload, Phase 8) under fire.
//
//   bufstress signals   one thread in a tight clock_gettime/statx loop while
//                       a 1 ms timer interrupts it; the handler makes the
//                       same call, so a signal can land in the middle of a
//                       buffered call, and a buffered call can start inside
//                       another one
//   bufstress threads   three threads doing the same loop, so time slices end
//                       in the middle of buffered calls
//
// The printed hashes depend on every clock value read, so a replay that gets
// a single value or ordering wrong prints something else.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>

static volatile unsigned long in_handler;
static volatile int handled;

static void on_alarm(int sig) {
  (void)sig;
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  in_handler = in_handler * 31 + (unsigned long)ts.tv_nsec;
  handled++;
}

static void* worker(void* arg) {
  long id = (long)arg;
  unsigned long h = 0;
  struct timespec ts;
  struct statx sx;
  for (int i = 0; i < 20000; ++i) {
    clock_gettime(CLOCK_MONOTONIC, &ts);
    h = h * 31 + (unsigned long)ts.tv_nsec;
    if (i % 500 == 0 && statx(AT_FDCWD, "/", 0, STATX_BASIC_STATS, &sx) == 0) h += sx.stx_ino;
  }
  printf("worker %ld: %04lx\n", id, h & 0xffff);
  return NULL;
}

int main(int argc, char** argv) {
  int threads = argc > 1 && strcmp(argv[1], "threads") == 0;
  if (!threads) {
    signal(SIGALRM, on_alarm);
    struct itimerval it = {{0, 1000}, {0, 1000}};
    setitimer(ITIMER_REAL, &it, NULL);
    worker((void*)0);
    struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &off, NULL);
    printf("handler ran %s, %04lx\n", handled > 0 ? "at least once" : "never", in_handler & 0xffff);
    return 0;
  }
  pthread_t t[2];
  for (long i = 0; i < 2; ++i) pthread_create(&t[i], NULL, worker, (void*)(i + 1));
  worker((void*)0);
  for (int i = 0; i < 2; ++i) pthread_join(t[i], NULL);
  return 0;
}
