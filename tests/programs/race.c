// Two threads increment a shared counter without a lock: a data race. Each
// run loses a different number of updates. A replay must lose exactly the
// same ones, because the threads must interleave exactly as recorded.
#include <pthread.h>
#include <stdio.h>

static volatile long counter = 0;
enum { kPerThread = 400000 };

static void* worker(void* arg) {
  (void)arg;
  for (int i = 0; i < kPerThread; ++i) counter = counter + 1;  // read, add, write: not atomic
  return NULL;
}

int main(void) {
  pthread_t a, b;
  pthread_create(&a, NULL, worker, NULL);
  pthread_create(&b, NULL, worker, NULL);
  pthread_join(a, NULL);
  pthread_join(b, NULL);
  printf("counter = %ld, lost %ld updates\n", counter, 2L * kPerThread - counter);
  return 0;
}
