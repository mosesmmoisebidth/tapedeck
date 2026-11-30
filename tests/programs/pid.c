// Prints its own process ids. A replay must print the recorded ones.
#include <stdio.h>
#include <unistd.h>

int main(void) {
  printf("%d %d\n", (int)getpid(), (int)getppid());
  return 0;
}
