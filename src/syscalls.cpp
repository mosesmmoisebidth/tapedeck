#include "syscalls.hpp"

#include <sys/syscall.h>

#include <array>

#include "util.hpp"

namespace td {
namespace {

constexpr size_t kMaxNr = 1024;

struct Table {
  std::array<const char*, kMaxNr> names{};
  std::array<int8_t, kMaxNr> arity{};
  std::array<int8_t, kMaxNr> str0{};
  std::array<int8_t, kMaxNr> str1{};

  Table() {
    arity.fill(-1);
    str0.fill(-1);
    str1.fill(-1);
#define TD_SYSCALL(nr, name) names[nr] = #name;
#include "syscall_names.inc"
#undef TD_SYSCALL

    auto A = [&](long nr, int n) {
      if (nr >= 0 && static_cast<size_t>(nr) < kMaxNr) arity[nr] = static_cast<int8_t>(n);
    };
    auto S = [&](long nr, int a, int b = -1) {
      if (nr >= 0 && static_cast<size_t>(nr) < kMaxNr) {
        str0[nr] = static_cast<int8_t>(a);
        str1[nr] = static_cast<int8_t>(b);
      }
    };

    A(SYS_read, 3); A(SYS_write, 3); A(SYS_open, 3); A(SYS_close, 1);
    A(SYS_stat, 2); A(SYS_fstat, 2); A(SYS_lstat, 2); A(SYS_poll, 3);
    A(SYS_lseek, 3); A(SYS_mmap, 6); A(SYS_mprotect, 3); A(SYS_munmap, 2);
    A(SYS_brk, 1); A(SYS_rt_sigaction, 4); A(SYS_rt_sigprocmask, 4);
    A(SYS_rt_sigreturn, 0); A(SYS_ioctl, 3); A(SYS_pread64, 4); A(SYS_pwrite64, 4);
    A(SYS_readv, 3); A(SYS_writev, 3); A(SYS_access, 2); A(SYS_pipe, 1);
    A(SYS_select, 5); A(SYS_sched_yield, 0); A(SYS_mremap, 5); A(SYS_msync, 3);
    A(SYS_mincore, 3); A(SYS_madvise, 3); A(SYS_dup, 1); A(SYS_dup2, 2);
    A(SYS_pause, 0); A(SYS_nanosleep, 2); A(SYS_getitimer, 2); A(SYS_alarm, 1);
    A(SYS_setitimer, 3); A(SYS_getpid, 0); A(SYS_sendfile, 4); A(SYS_socket, 3);
    A(SYS_connect, 3); A(SYS_accept, 3); A(SYS_sendto, 6); A(SYS_recvfrom, 6);
    A(SYS_sendmsg, 3); A(SYS_recvmsg, 3); A(SYS_shutdown, 2); A(SYS_bind, 3);
    A(SYS_listen, 2); A(SYS_getsockname, 3); A(SYS_getpeername, 3);
    A(SYS_socketpair, 4); A(SYS_setsockopt, 5); A(SYS_getsockopt, 5);
    A(SYS_clone, 5); A(SYS_fork, 0); A(SYS_vfork, 0); A(SYS_execve, 3);
    A(SYS_exit, 1); A(SYS_wait4, 4); A(SYS_kill, 2); A(SYS_uname, 1);
    A(SYS_fcntl, 3); A(SYS_flock, 2); A(SYS_fsync, 1); A(SYS_fdatasync, 1);
    A(SYS_truncate, 2); A(SYS_ftruncate, 2); A(SYS_getdents, 3); A(SYS_getcwd, 2);
    A(SYS_chdir, 1); A(SYS_fchdir, 1); A(SYS_rename, 2); A(SYS_mkdir, 2);
    A(SYS_rmdir, 1); A(SYS_creat, 2); A(SYS_link, 2); A(SYS_unlink, 1);
    A(SYS_symlink, 2); A(SYS_readlink, 3); A(SYS_chmod, 2); A(SYS_fchmod, 2);
    A(SYS_umask, 1); A(SYS_gettimeofday, 2); A(SYS_getrlimit, 2); A(SYS_getrusage, 2);
    A(SYS_sysinfo, 1); A(SYS_times, 1); A(SYS_getuid, 0); A(SYS_getgid, 0);
    A(SYS_setuid, 1); A(SYS_setgid, 1); A(SYS_geteuid, 0); A(SYS_getegid, 0);
    A(SYS_setpgid, 2); A(SYS_getppid, 0); A(SYS_getpgrp, 0); A(SYS_setsid, 0);
    A(SYS_sigaltstack, 2); A(SYS_statfs, 2); A(SYS_fstatfs, 2); A(SYS_prctl, 5);
    A(SYS_arch_prctl, 2); A(SYS_setrlimit, 2); A(SYS_gettid, 0); A(SYS_tkill, 2);
    A(SYS_time, 1); A(SYS_futex, 6); A(SYS_sched_setaffinity, 3);
    A(SYS_sched_getaffinity, 3); A(SYS_set_tid_address, 1); A(SYS_getdents64, 3);
    A(SYS_fadvise64, 4); A(SYS_timer_create, 3); A(SYS_timer_settime, 4);
    A(SYS_clock_gettime, 2); A(SYS_clock_getres, 2); A(SYS_clock_nanosleep, 4);
    A(SYS_exit_group, 1); A(SYS_epoll_wait, 4); A(SYS_epoll_ctl, 4); A(SYS_tgkill, 3);
    A(SYS_openat, 4); A(SYS_mkdirat, 3); A(SYS_newfstatat, 4); A(SYS_unlinkat, 3);
    A(SYS_renameat, 4); A(SYS_readlinkat, 4); A(SYS_fchmodat, 3); A(SYS_faccessat, 3);
    A(SYS_pselect6, 6); A(SYS_ppoll, 5); A(SYS_set_robust_list, 2);
    A(SYS_get_robust_list, 3); A(SYS_epoll_pwait, 6); A(SYS_timerfd_create, 2);
    A(SYS_eventfd2, 2); A(SYS_epoll_create1, 1); A(SYS_dup3, 3); A(SYS_pipe2, 2);
    A(SYS_accept4, 4); A(SYS_timerfd_settime, 4); A(SYS_signalfd4, 4);
    A(SYS_prlimit64, 4); A(SYS_getrandom, 3); A(SYS_memfd_create, 2);
    A(SYS_execveat, 5); A(SYS_membarrier, 3); A(SYS_statx, 5); A(SYS_rseq, 4);
    A(SYS_renameat2, 5); A(SYS_copy_file_range, 6);
#ifdef SYS_clone3
    A(SYS_clone3, 2);
#endif
#ifdef SYS_close_range
    A(SYS_close_range, 3);
#endif
#ifdef SYS_faccessat2
    A(SYS_faccessat2, 4);
    S(SYS_faccessat2, 1);
#endif
#ifdef SYS_openat2
    A(SYS_openat2, 4);
    S(SYS_openat2, 1);
#endif

    S(SYS_open, 0); S(SYS_openat, 1); S(SYS_execve, 0); S(SYS_stat, 0);
    S(SYS_lstat, 0); S(SYS_access, 0); S(SYS_faccessat, 1); S(SYS_newfstatat, 1);
    S(SYS_statx, 1); S(SYS_readlink, 0); S(SYS_readlinkat, 1); S(SYS_unlink, 0);
    S(SYS_unlinkat, 1); S(SYS_mkdir, 0); S(SYS_mkdirat, 1); S(SYS_chdir, 0);
    S(SYS_rmdir, 0); S(SYS_rename, 0, 1); S(SYS_renameat, 1, 3); S(SYS_renameat2, 1, 3);
    S(SYS_creat, 0); S(SYS_truncate, 0); S(SYS_chmod, 0); S(SYS_fchmodat, 1);
    S(SYS_symlink, 0, 1); S(SYS_link, 0, 1); S(SYS_execveat, 1); S(SYS_memfd_create, 0);
    S(SYS_statfs, 0);
  }
};

const Table& table() {
  static const Table t;
  return t;
}

}  // namespace

std::string syscall_name(uint64_t nr) {
  if (nr == 1000) return "tapedeck_register";  // the preload announcing its buffer
  if (nr == 1001) return "tapedeck_flush";     // the preload's buffer is full
  if (nr < kMaxNr && table().names[nr]) return table().names[nr];
  return strprintf("syscall_%llu", static_cast<unsigned long long>(nr));
}

int syscall_arity(uint64_t nr) {
  if (nr < kMaxNr && table().arity[nr] >= 0) return table().arity[nr];
  return 6;
}

int syscall_string_args(uint64_t nr, int idx[2]) {
  if (nr >= kMaxNr) return 0;
  int n = 0;
  if (table().str0[nr] >= 0) idx[n++] = table().str0[nr];
  if (table().str1[nr] >= 0) idx[n++] = table().str1[nr];
  return n;
}

bool syscall_never_returns(uint64_t nr) { return nr == SYS_exit || nr == SYS_exit_group; }

bool syscall_returns_address(uint64_t nr) {
  return nr == SYS_mmap || nr == SYS_brk || nr == SYS_mremap;
}

}  // namespace td
