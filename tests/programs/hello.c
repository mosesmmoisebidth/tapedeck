// Writes one line and exits with code 7, so tests can check both pass through.
#include <unistd.h>

int main(void) {
  static const char msg[] = "hello from tapedeck\n";
  if (write(1, msg, sizeof msg - 1) < 0) return 1;
  return 7;
}
