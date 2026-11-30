// tapedeck preload: records the most common system calls inside the program,
// without a ptrace stop for each one (Phase 8, docs/PLAN.md).
//
// tapedeck loads this library into the program with LD_PRELOAD and sets
// TAPEDECK_BUFFER=1. Its constructor installs a seccomp filter that lets
// system calls through untraced only from one instruction (gadget.S); every
// other call still stops for tapedeck. The functions below replace their
// glibc versions: they make the call through that instruction and append
// the call, its result and every byte the kernel returned to a per-thread
// buffer in the program's memory. At its next ptrace stop of the thread,
// tapedeck copies the buffer into the trace as ordinary events and empties
// it (by zeroing the header's count and size).
//
// Replay runs the same code without the filter: each buffered call then
// stops like any other and is answered from the trace, and the header is
// emptied at the same events as in the recording. The program's branch
// count stays identical, which tapedeck checks at every event.
//
// Only calls that never block are buffered, so a thread waiting in one can
// never stall the others.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

// System calls numbered past the kernel's table: they fail with ENOSYS, but
// they stop for tapedeck, which is all they are for.
#define TD_REGISTER 1000  // (buffer address, address after the gadget's syscall)
#define TD_FLUSH 1001     // the buffer is full: empty it now

#define TD_BUF_SIZE (1u << 20)
#define TD_MAX_OUT (TD_BUF_SIZE / 4)  // larger results take the ordinary (traced) path

#define TD_HIDDEN __attribute__((visibility("hidden")))
TD_HIDDEN extern long td_raw_syscall(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
TD_HIDDEN extern long td_raw_traced(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
TD_HIDDEN extern char td_raw_syscall_ret[];
TD_HIDDEN extern char td_hook_entry[];
TD_HIDDEN extern char td_stub_area[];
TD_HIDDEN extern char td_stub_area_end[];
TD_HIDDEN extern char td_replay_stub[];

// The buffer starts with this header; records follow it. A second
// TD_BUF_SIZE after the records is where tapedeck puts recorded answers
// during replay (td_replay_stub in gadget.S); the recording never touches it.
struct td_header {
  uint32_t count;  // records in the buffer
  uint32_t used;   // bytes of records after the header
  uint32_t busy;   // 1 from the call until its record is complete; tapedeck
                   // lets the thread finish the record before it stops it
  uint32_t pad;
  uint64_t feed;   // replay only: the next answer for td_replay_stub
};

#define TD_TLS __thread __attribute__((tls_model("initial-exec")))
TD_HIDDEN TD_TLS unsigned char* td_buf;  // this thread's buffer (gadget.S reads it too)
static TD_TLS int td_depth;              // inside td_do (a signal handler may call in again)
static int td_active;                    // the seccomp filter is installed

// This thread's buffer, created and announced on first use. The announcement
// also tells tapedeck where it may write the stubs for patched libc sites,
// where they lead, and where the replay stub is (gadget.S).
static unsigned char* td_get_buf(void) {
  if (td_buf) return td_buf;
  long p = td_raw_traced(SYS_mmap, 0, 2 * TD_BUF_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if ((unsigned long)p > -4096UL) return NULL;
  td_raw_traced(TD_REGISTER, p, (long)td_raw_syscall_ret, (long)td_stub_area, td_stub_area_end - td_stub_area,
                (long)td_hook_entry, (long)td_replay_stub);
  td_buf = (unsigned char*)p;
  return td_buf;
}

__attribute__((constructor)) static void td_init(void) {
  const char* on = getenv("TAPEDECK_BUFFER");
  if (!on || on[0] != '1') return;
  uint64_t ip = (uint64_t)td_raw_syscall_ret;
  struct sock_filter filter[] = {
      // instruction_pointer == td_raw_syscall_ret ? ALLOW : TRACE
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(ip >> 32), 0, 3),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)ip, 0, 1),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
  };
  struct sock_fprog prog = {sizeof filter / sizeof filter[0], filter};
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return;
  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) return;
  td_active = 1;
  td_get_buf();  // announcing the buffer tells tapedeck the filter is on
}

// The ordinary way: a call that stops for tapedeck. Returns the kernel's
// value (negative errno on failure).
static long td_traced(long nr, const long a[6]) { return td_raw_traced(nr, a[0], a[1], a[2], a[3], a[4], a[5]); }

// Where the kernel wrote this call's results, given its outcome.
static int td_outputs(long nr, const long a[6], long r, const void** p, size_t* n) {
  int k = 0;
  switch (nr) {
    case SYS_statx:
      if (r == 0) p[k] = (void*)a[4], n[k++] = sizeof(struct statx);
      break;
    case SYS_getxattr:
    case SYS_lgetxattr:
    case SYS_fgetxattr:
      if (r > 0 && a[3] > 0) p[k] = (void*)a[2], n[k++] = (size_t)r;
      break;
    case SYS_listxattr:
    case SYS_llistxattr:
      if (r > 0 && a[2] > 0) p[k] = (void*)a[1], n[k++] = (size_t)r;
      break;
    case SYS_readlink:
      if (r > 0) p[k] = (void*)a[1], n[k++] = (size_t)r;
      break;
    case SYS_readlinkat:
      if (r > 0) p[k] = (void*)a[2], n[k++] = (size_t)r;
      break;
    case SYS_clock_gettime:
      if (r == 0) p[k] = (void*)a[1], n[k++] = sizeof(struct timespec);
      break;
    case SYS_gettimeofday:
      if (r == 0 && a[0]) p[k] = (void*)a[0], n[k++] = sizeof(struct timeval);
      if (r == 0 && a[1]) p[k] = (void*)a[1], n[k++] = sizeof(struct timezone);
      break;
    case SYS_time:
      if (a[0]) p[k] = (void*)a[0], n[k++] = sizeof(time_t);
      break;
    case SYS_newfstatat:
      if (r == 0) p[k] = (void*)a[2], n[k++] = sizeof(struct stat);
      break;
    case SYS_fstat:
      if (r == 0) p[k] = (void*)a[1], n[k++] = sizeof(struct stat);
      break;
    case SYS_fcntl:
      if (r == 0 && (a[1] == F_GETLK || a[1] == F_OFD_GETLK)) p[k] = (void*)a[2], n[k++] = sizeof(struct flock);
      break;
    case SYS_getdents64:
      if (r > 0) p[k] = (void*)a[1], n[k++] = (size_t)r;
      break;
  }
  return k;
}

// Which arguments are strings (paths, attribute names): saved for display.
static int td_strings(long nr, int idx[2]) {
  switch (nr) {
    case SYS_getxattr:
    case SYS_lgetxattr:
      idx[0] = 0, idx[1] = 1;
      return 2;
    case SYS_listxattr:
    case SYS_llistxattr:
    case SYS_readlink:
      idx[0] = 0;
      return 1;
    case SYS_statx:
    case SYS_fgetxattr:
    case SYS_readlinkat:
    case SYS_newfstatat:
    case SYS_openat:
      idx[0] = 1;
      return 1;
  }
  return 0;
}

#define TD_MAX_STR 256

// One instruction, so the compiler cannot turn it into a call to memcpy.
static inline void td_put(unsigned char** w, const void* src, size_t n) {
  unsigned char* d = *w;
  const void* s = src;
  __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
  *w = d;
}

// Makes one call through the gadget and appends it to this thread's buffer.
// `max_out` is the most the kernel can write; above TD_MAX_OUT the call goes
// the ordinary traced way instead, as do calls from a signal handler that
// interrupted another one here.
static long td_do(long nr, long a0, long a1, long a2, long a3, long a4, long a5, size_t max_out) {
  long a[6] = {a0, a1, a2, a3, a4, a5};
  if (!td_active || td_depth || max_out > TD_MAX_OUT) return td_traced(nr, a);
  td_depth = 1;
  unsigned char* b = td_get_buf();
  if (!b) {
    td_depth = 0;
    return td_traced(nr, a);
  }
  volatile struct td_header* h = (volatile struct td_header*)b;
  size_t worst = 8 * 8 + 4 + 2 * 12 + max_out + 4 + 2 * (8 + TD_MAX_STR);
  if (sizeof(struct td_header) + h->used + worst > TD_BUF_SIZE) td_raw_traced(TD_FLUSH, 0, 0, 0, 0, 0, 0);

  h->busy = 1;
  __asm__ volatile("" ::: "memory");
  long r = td_raw_syscall(nr, a0, a1, a2, a3, a4, a5);
  const void* p[2];
  size_t n[2];
  uint32_t k = (uint32_t)td_outputs(nr, a, r, p, n);
  unsigned char* w = b + sizeof(struct td_header) + h->used;
  int64_t v = nr;
  td_put(&w, &v, 8);
  for (int i = 0; i < 6; ++i) {
    v = a[i];
    td_put(&w, &v, 8);
  }
  v = r;
  td_put(&w, &v, 8);
  td_put(&w, &k, 4);
  for (uint32_t i = 0; i < k; ++i) {
    uint64_t addr = (uint64_t)p[i];
    uint32_t len = (uint32_t)n[i];
    td_put(&w, &addr, 8);
    td_put(&w, &len, 4);
    td_put(&w, p[i], len);
  }
  int si[2];
  uint32_t ns = (uint32_t)td_strings(nr, si);
  td_put(&w, &ns, 4);
  for (uint32_t i = 0; i < ns; ++i) {
    const char* s = (const char*)a[si[i]];
    uint32_t len = 0;
    while (s && len < TD_MAX_STR && s[len]) ++len;
    uint32_t arg = (uint32_t)si[i];
    td_put(&w, &arg, 4);
    td_put(&w, &len, 4);
    td_put(&w, s, len);
  }
  h->used = (uint32_t)(w - (b + sizeof(struct td_header)));
  h->count = h->count + 1;
  __asm__ volatile("" ::: "memory");
  h->busy = 0;
  td_depth = 0;
  return r;
}

#define TD_RET(r)                        \
  do {                                   \
    long td_r = (r);                     \
    if ((unsigned long)td_r > -4096UL) { \
      errno = (int)-td_r;                \
      return -1;                         \
    }                                    \
    return td_r;                         \
  } while (0)

int statx(int dirfd, const char* path, int flags, unsigned int mask, struct statx* buf) {
  TD_RET(td_do(SYS_statx, dirfd, (long)path, flags, mask, (long)buf, 0, sizeof *buf));
}

ssize_t getxattr(const char* path, const char* name, void* value, size_t size) {
  TD_RET(td_do(SYS_getxattr, (long)path, (long)name, (long)value, (long)size, 0, 0, size));
}

ssize_t lgetxattr(const char* path, const char* name, void* value, size_t size) {
  TD_RET(td_do(SYS_lgetxattr, (long)path, (long)name, (long)value, (long)size, 0, 0, size));
}

ssize_t fgetxattr(int fd, const char* name, void* value, size_t size) {
  TD_RET(td_do(SYS_fgetxattr, fd, (long)name, (long)value, (long)size, 0, 0, size));
}

ssize_t listxattr(const char* path, char* list, size_t size) {
  TD_RET(td_do(SYS_listxattr, (long)path, (long)list, (long)size, 0, 0, 0, size));
}

ssize_t llistxattr(const char* path, char* list, size_t size) {
  TD_RET(td_do(SYS_llistxattr, (long)path, (long)list, (long)size, 0, 0, 0, size));
}

ssize_t readlink(const char* restrict path, char* restrict buf, size_t size) {
  TD_RET(td_do(SYS_readlink, (long)path, (long)buf, (long)size, 0, 0, 0, size));
}

ssize_t readlinkat(int dirfd, const char* restrict path, char* restrict buf, size_t size) {
  TD_RET(td_do(SYS_readlinkat, dirfd, (long)path, (long)buf, (long)size, 0, 0, size));
}

int clock_gettime(clockid_t clock, struct timespec* ts) {
  TD_RET(td_do(SYS_clock_gettime, clock, (long)ts, 0, 0, 0, 0, sizeof *ts));
}

int gettimeofday(struct timeval* restrict tv, void* restrict tz) {
  TD_RET(td_do(SYS_gettimeofday, (long)tv, (long)tz, 0, 0, 0, 0, sizeof *tv + sizeof(struct timezone)));
}

time_t time(time_t* t) { return (time_t)td_do(SYS_time, (long)t, 0, 0, 0, 0, 0, sizeof *t); }

// File status. Programs built with large file support call the *64 names,
// which are the same calls on x86-64.
int fstatat(int dirfd, const char* restrict path, struct stat* restrict buf, int flags) {
  TD_RET(td_do(SYS_newfstatat, dirfd, (long)path, (long)buf, flags, 0, 0, sizeof *buf));
}
int fstatat64(int dirfd, const char* restrict path, struct stat64* restrict buf, int flags) {
  TD_RET(td_do(SYS_newfstatat, dirfd, (long)path, (long)buf, flags, 0, 0, sizeof *buf));
}
int stat(const char* restrict path, struct stat* restrict buf) {
  TD_RET(td_do(SYS_newfstatat, AT_FDCWD, (long)path, (long)buf, 0, 0, 0, sizeof *buf));
}
int stat64(const char* restrict path, struct stat64* restrict buf) {
  TD_RET(td_do(SYS_newfstatat, AT_FDCWD, (long)path, (long)buf, 0, 0, 0, sizeof *buf));
}
int lstat(const char* restrict path, struct stat* restrict buf) {
  TD_RET(td_do(SYS_newfstatat, AT_FDCWD, (long)path, (long)buf, AT_SYMLINK_NOFOLLOW, 0, 0, sizeof *buf));
}
int lstat64(const char* restrict path, struct stat64* restrict buf) {
  TD_RET(td_do(SYS_newfstatat, AT_FDCWD, (long)path, (long)buf, AT_SYMLINK_NOFOLLOW, 0, 0, sizeof *buf));
}
int fstat(int fd, struct stat* buf) { TD_RET(td_do(SYS_fstat, fd, (long)buf, 0, 0, 0, 0, sizeof *buf)); }
int fstat64(int fd, struct stat64* buf) { TD_RET(td_do(SYS_fstat, fd, (long)buf, 0, 0, 0, 0, sizeof *buf)); }

// Closing a descriptor and moving a file offset never wait.
int close(int fd) { TD_RET(td_do(SYS_close, fd, 0, 0, 0, 0, 0, 0)); }
off_t lseek(int fd, off_t off, int whence) { TD_RET(td_do(SYS_lseek, fd, off, whence, 0, 0, 0, 0)); }
off64_t lseek64(int fd, off64_t off, int whence) { TD_RET(td_do(SYS_lseek, fd, off, whence, 0, 0, 0, 0)); }

// fcntl, except the lock commands that wait (those stop for tapedeck).
static long td_fcntl(int fd, int cmd, long arg) {
  switch (cmd) {
    case F_DUPFD:
    case F_DUPFD_CLOEXEC:
    case F_GETFD:
    case F_SETFD:
    case F_GETFL:
    case F_SETFL:
    case F_SETLK:
    case F_OFD_SETLK:
    case F_GETPIPE_SZ:
    case F_SETPIPE_SZ:
      return td_do(SYS_fcntl, fd, cmd, arg, 0, 0, 0, 0);
    case F_GETLK:
    case F_OFD_GETLK:
      return td_do(SYS_fcntl, fd, cmd, arg, 0, 0, 0, sizeof(struct flock));
    default: {
      long a[6] = {fd, cmd, arg, 0, 0, 0};
      return td_traced(SYS_fcntl, a);
    }
  }
}
int fcntl(int fd, int cmd, ...) {
  va_list ap;
  va_start(ap, cmd);
  long arg = va_arg(ap, long);
  va_end(ap);
  TD_RET(td_fcntl(fd, cmd, arg));
}
int fcntl64(int fd, int cmd, ...) {
  va_list ap;
  va_start(ap, cmd);
  long arg = va_arg(ap, long);
  va_end(ap);
  TD_RET(td_fcntl(fd, cmd, arg));
}

// Opening a directory, a path handle, or anything without waiting (O_NONBLOCK)
// never blocks; other opens can (a FIFO waits for its other end), so they
// stop for tapedeck as before.
static long td_openat(int dirfd, const char* path, int flags, mode_t mode) {
  int creates = (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE;
  if (!creates && (flags & (O_DIRECTORY | O_NONBLOCK | O_PATH))) {
    return td_do(SYS_openat, dirfd, (long)path, flags, mode, 0, 0, 0);
  }
  long a[6] = {dirfd, (long)path, flags, mode, 0, 0};
  return td_traced(SYS_openat, a);
}
static mode_t td_mode(int flags, va_list ap) {
  return (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE ? va_arg(ap, mode_t) : 0;
}
int openat(int dirfd, const char* path, int flags, ...) {
  va_list ap;
  va_start(ap, flags);
  mode_t mode = td_mode(flags, ap);
  va_end(ap);
  TD_RET(td_openat(dirfd, path, flags, mode));
}
int openat64(int dirfd, const char* path, int flags, ...) {
  va_list ap;
  va_start(ap, flags);
  mode_t mode = td_mode(flags, ap);
  va_end(ap);
  TD_RET(td_openat(dirfd, path, flags, mode));
}
int open(const char* path, int flags, ...) {
  va_list ap;
  va_start(ap, flags);
  mode_t mode = td_mode(flags, ap);
  va_end(ap);
  TD_RET(td_openat(AT_FDCWD, path, flags, mode));
}
int open64(const char* path, int flags, ...) {
  va_list ap;
  va_start(ap, flags);
  mode_t mode = td_mode(flags, ap);
  va_end(ap);
  TD_RET(td_openat(AT_FDCWD, path, flags, mode));
}

// Patched libc system call sites land here (through td_hook_entry in
// gadget.S), with libc's own calls: readdir's getdents64, closedir's close,
// fdopendir's fcntl, and so on. Calls that never block are recorded in
// process; every other call is made the ordinary way. Returns the kernel's
// value, as the `syscall` instruction would have.
TD_HIDDEN __attribute__((used)) long td_hook(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
  switch (nr) {
    case SYS_getdents64: return td_do(nr, a0, a1, a2, 0, 0, 0, (size_t)a2);
    case SYS_newfstatat: return td_do(nr, a0, a1, a2, a3, 0, 0, sizeof(struct stat));
    case SYS_fstat: return td_do(nr, a0, a1, 0, 0, 0, 0, sizeof(struct stat));
    case SYS_statx: return td_do(nr, a0, a1, a2, a3, a4, 0, sizeof(struct statx));
    case SYS_close:
    case SYS_lseek: return td_do(nr, a0, a1, a2, 0, 0, 0, 0);
    case SYS_fcntl: return td_fcntl((int)a0, (int)a1, a2);
    case SYS_openat: return td_openat((int)a0, (const char*)a1, (int)a2, (mode_t)a3);
    case SYS_readlink: return td_do(nr, a0, a1, a2, 0, 0, 0, (size_t)a2);
    case SYS_readlinkat: return td_do(nr, a0, a1, a2, a3, 0, 0, (size_t)a3);
    case SYS_getxattr:
    case SYS_lgetxattr:
    case SYS_fgetxattr: return td_do(nr, a0, a1, a2, a3, 0, 0, (size_t)a3);
    case SYS_listxattr:
    case SYS_llistxattr: return td_do(nr, a0, a1, a2, 0, 0, 0, (size_t)a2);
    case SYS_clock_gettime: return td_do(nr, a0, a1, 0, 0, 0, 0, sizeof(struct timespec));
    default: return td_raw_traced(nr, a0, a1, a2, a3, a4, a5);
  }
}
