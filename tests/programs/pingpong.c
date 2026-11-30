// A producer and two consumers share a small queue under a mutex and two
// condition variables, so threads block in futex waits and wake each other.
// Which consumer takes which item depends on scheduling; the printed
// signature records it. A replay must print the same signature.
#include <pthread.h>
#include <stdio.h>

enum { kItems = 2000, kCap = 4 };
static int queue[kCap];
static int head = 0, count = 0, done = 0;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t not_empty = PTHREAD_COND_INITIALIZER;
static pthread_cond_t not_full = PTHREAD_COND_INITIALIZER;
static unsigned long long signature[2];
static int taken[2];

static void* producer(void* arg) {
  (void)arg;
  for (int i = 1; i <= kItems; ++i) {
    pthread_mutex_lock(&mu);
    while (count == kCap) pthread_cond_wait(&not_full, &mu);
    queue[(head + count) % kCap] = i;
    count++;
    pthread_cond_signal(&not_empty);
    pthread_mutex_unlock(&mu);
  }
  pthread_mutex_lock(&mu);
  done = 1;
  pthread_cond_broadcast(&not_empty);
  pthread_mutex_unlock(&mu);
  return NULL;
}

static void* consumer(void* arg) {
  int id = (int)(long)arg;
  for (;;) {
    pthread_mutex_lock(&mu);
    while (count == 0 && !done) pthread_cond_wait(&not_empty, &mu);
    if (count == 0 && done) {
      pthread_mutex_unlock(&mu);
      return NULL;
    }
    int item = queue[head];
    head = (head + 1) % kCap;
    count--;
    pthread_cond_signal(&not_full);
    pthread_mutex_unlock(&mu);
    signature[id] = signature[id] * 1099511628211ULL + (unsigned)item;
    taken[id]++;
  }
}

int main(void) {
  pthread_t p, c0, c1;
  pthread_create(&c0, NULL, consumer, (void*)0L);
  pthread_create(&c1, NULL, consumer, (void*)1L);
  pthread_create(&p, NULL, producer, NULL);
  pthread_join(p, NULL);
  pthread_join(c0, NULL);
  pthread_join(c1, NULL);
  printf("consumer 0 took %d (%016llx), consumer 1 took %d (%016llx)\n", taken[0], signature[0], taken[1],
         signature[1]);
  return 0;
}
