// Crashes with SIGSEGV through a null pointer. A replay must crash at the same instruction.
#include <stdio.h>
#include <stdlib.h>

struct order {
  double price;
  int qty;
};

// The store goes through a volatile pointer, so the compiler cannot drop it
// as dead or use "null is never dereferenced" to remove the crash.
static void fill(volatile struct order* o) { o->qty = 10; }

int main(int argc, char** argv) {
  (void)argv;
  struct order* o = NULL;
  if (argc > 5) o = malloc(sizeof *o);
  printf("sending order\n");
  fflush(stdout);
  fill(o);
  printf("sent\n");
  return 0;
}
