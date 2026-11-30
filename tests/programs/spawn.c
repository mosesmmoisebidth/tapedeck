// Child processes: fork with a pipe back to the parent, then posix_spawn
// (which uses clone with CLONE_VFORK: the parent waits inside the call until
// the child has exec'd), each waited for.
#define _GNU_SOURCE
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

int main(void) {
  int fd[2];
  if (pipe(fd) != 0) return 1;
  pid_t p = fork();
  if (p == 0) {
    close(fd[0]);
    const char msg[] = "hello from the child";
    if (write(fd[1], msg, sizeof msg - 1) < 0) _exit(1);
    _exit(3);
  }
  close(fd[1]);
  char buf[64];
  ssize_t n = read(fd[0], buf, sizeof buf);
  int st = 0;
  waitpid(p, &st, 0);
  printf("parent read %zd bytes: %.*s; child exited with %d\n", n, (int)(n > 0 ? n : 0), buf, WEXITSTATUS(st));
  fflush(stdout);

  pid_t q;
  char* argv[] = {"echo", "spawned child says hi", NULL};
  if (posix_spawnp(&q, "echo", NULL, NULL, argv, environ) != 0) return 2;
  waitpid(q, &st, 0);
  printf("spawned child exited with %d\n", WEXITSTATUS(st));
  return 0;
}
