// Child processes that die of signals: one crashes (SIGSEGV), one is killed
// by its parent with SIGTERM while it waits in pause(), one with SIGKILL.
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static void report(const char* what, int st) {
  if (WIFSIGNALED(st)) {
    printf("%s: killed by signal %d\n", what, WTERMSIG(st));
  } else {
    printf("%s: exited with %d\n", what, WEXITSTATUS(st));
  }
  fflush(stdout);
}

int main(void) {
  int st = 0;
  pid_t a = fork();
  if (a == 0) {
    volatile int* p = 0;
    *p = 1;  // crash
    _exit(0);
  }
  waitpid(a, &st, 0);
  report("crashing child", st);

  int fd[2];
  if (pipe(fd) != 0) return 1;
  pid_t b = fork();
  if (b == 0) {
    close(fd[0]);
    if (write(fd[1], "r", 1) != 1) _exit(1);  // ready
    pause();
    _exit(0);
  }
  char c;
  if (read(fd[0], &c, 1) != 1) return 1;
  kill(b, SIGTERM);
  waitpid(b, &st, 0);
  report("child sent SIGTERM", st);

  pid_t d = fork();
  if (d == 0) {
    for (;;) pause();
  }
  kill(d, SIGKILL);
  waitpid(d, &st, 0);
  report("child sent SIGKILL", st);
  return 0;
}
