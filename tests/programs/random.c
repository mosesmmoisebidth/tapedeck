// Prints 8 bytes from /dev/urandom and 8 from getrandom(). A replay must print the same.
#include <fcntl.h>
#include <stdio.h>
#include <sys/random.h>
#include <unistd.h>

int main(void) {
  unsigned char a[8], b[8];
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0 || read(fd, a, sizeof a) != sizeof a) return 1;
  close(fd);
  if (getrandom(b, sizeof b, 0) != sizeof b) return 1;
  for (int i = 0; i < 8; ++i) printf("%02x", a[i]);
  printf(" ");
  for (int i = 0; i < 8; ++i) printf("%02x", b[i]);
  printf("\n");
  return 0;
}
