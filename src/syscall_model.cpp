#include "syscall_model.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/utsname.h>

#include <algorithm>
#include <cerrno>
#include <ctime>
#include <vector>

#include "util.hpp"

namespace td {
namespace {

void save(pid_t tid, Event& e, uint64_t addr, uint64_t len) {
  if (!addr || !len || len > (1ull << 30)) return;
  std::string d(static_cast<size_t>(len), '\0');
  if (read_tracee(tid, addr, d.data(), d.size())) {
    e.blobs.push_back({BlobTag::kMemWrite, addr, std::move(d)});
  }
}

uint32_t read_u32(pid_t tid, uint64_t addr) {
  uint32_t v = 0;
  if (addr) read_tracee(tid, addr, &v, sizeof v);
  return v;
}

// The kernel filled `total` bytes across an iovec array, in order.
void save_iov(pid_t tid, Event& e, uint64_t iov_addr, uint64_t count, uint64_t total) {
  count = std::min<uint64_t>(count, 1024);
  if (!count || !iov_addr) return;
  std::vector<iovec> iov(static_cast<size_t>(count));
  if (!read_tracee(tid, iov_addr, iov.data(), iov.size() * sizeof(iovec))) return;
  for (const iovec& v : iov) {
    if (!total) break;
    uint64_t n = std::min<uint64_t>(total, v.iov_len);
    save(tid, e, reinterpret_cast<uint64_t>(v.iov_base), n);
    total -= n;
  }
}

// A sockaddr buffer plus the socklen_t the kernel updates.
void save_sockaddr(pid_t tid, Event& e, uint64_t addr, uint64_t len_ptr) {
  if (!addr || !len_ptr) return;
  uint32_t len = read_u32(tid, len_ptr);
  save(tid, e, len_ptr, 4);
  save(tid, e, addr, std::min<uint32_t>(len, 128));
}

void save_msghdr(pid_t tid, Event& e, uint64_t msg_addr, int64_t ret) {
  msghdr m{};
  if (!msg_addr || !read_tracee(tid, msg_addr, &m, sizeof m)) return;
  save(tid, e, msg_addr, sizeof m);  // msg_namelen, msg_controllen and msg_flags come back
  if (m.msg_name) save(tid, e, reinterpret_cast<uint64_t>(m.msg_name), std::min<uint64_t>(m.msg_namelen, 128));
  if (ret > 0) save_iov(tid, e, reinterpret_cast<uint64_t>(m.msg_iov), m.msg_iovlen, static_cast<uint64_t>(ret));
  if (m.msg_control) save(tid, e, reinterpret_cast<uint64_t>(m.msg_control), m.msg_controllen);
}

uint64_t fdset_bytes(uint64_t nfds) { return ((std::min<uint64_t>(nfds, 65536) + 63) / 64) * 8; }

bool save_ioctl(pid_t tid, Event& e) {
  uint64_t arg = e.args[2];
  uint32_t req = static_cast<uint32_t>(e.args[1]);
  switch (req) {
    case 0x5401: save(tid, e, arg, 36); return true;  // TCGETS: the kernel's struct termios
    case 0x5413: save(tid, e, arg, 8); return true;   // TIOCGWINSZ
    case 0x540f:                                      // TIOCGPGRP
    case 0x5411:                                      // TIOCOUTQ
    case 0x541b:                                      // FIONREAD
    case 0x5429:                                      // TIOCGSID
      save(tid, e, arg, 4);
      return true;
    case 0x5402: case 0x5403: case 0x5404:           // TCSETS, TCSETSW, TCSETSF
    case 0x5410:                                      // TIOCSPGRP
    case 0x5414:                                      // TIOCSWINSZ
    case 0x5421:                                      // FIONBIO
    case 0x5451: case 0x5450:                         // FIOCLEX, FIONCLEX
      return true;                                    // input only
    default:
      break;
  }
  // Newer ioctls encode direction and size in the request number.
  uint32_t dir = req >> 30;
  uint32_t size = (req >> 16) & 0x3fff;
  if (dir & 2) {  // _IOC_READ: the kernel writes `size` bytes
    save(tid, e, arg, size);
    return true;
  }
  if (dir == 1) return true;             // _IOC_WRITE only
  return ((req >> 8) & 0xff) != 0x54;    // an old terminal ioctl we do not know
}

}  // namespace

ReplayMode replay_mode(uint64_t nr) {
  switch (nr) {
    case SYS_brk:
    case SYS_munmap:
    case SYS_mprotect:
    case SYS_madvise:
    case SYS_arch_prctl:
    case SYS_set_robust_list:
    case SYS_rt_sigaction:
    case SYS_rt_sigprocmask:
    case SYS_rt_sigreturn:
    case SYS_sigaltstack:
    case SYS_exit:
    case SYS_exit_group:
      return ReplayMode::kExecute;
    case SYS_set_tid_address:
      return ReplayMode::kExecuteThenSetResult;
    case SYS_mmap:
      return ReplayMode::kMmap;
    case SYS_mremap:
      return ReplayMode::kMremap;
    case SYS_kill:
    case SYS_tgkill:
    case SYS_tkill:
      return ReplayMode::kSignalSelf;
    case SYS_execve:
    case SYS_execveat:
      return ReplayMode::kExec;
    case SYS_clone:
    case SYS_fork:
    case SYS_vfork:
#ifdef SYS_clone3
    case SYS_clone3:
#endif
      return ReplayMode::kUnsupported;
    default:
      return ReplayMode::kEmulate;
  }
}

bool record_blocks(uint64_t nr) {
#ifdef SYS_io_uring_setup
  if (nr == SYS_io_uring_setup) return true;
#endif
#ifdef SYS_clone3
  // glibc then falls back to plain clone, whose arguments are all in registers.
  if (nr == SYS_clone3) return true;
#endif
  return nr == SYS_rseq;
}

bool capture_outputs(pid_t tid, Event& e) {
  if (e.nr == 1000 || e.nr == 1001) return true;  // the preload's own calls: no outputs
  const uint64_t* a = e.args;
  const int64_t r = e.ret;
  const bool ok = r >= 0;
  const uint64_t ur = ok ? static_cast<uint64_t>(r) : 0;
  switch (e.nr) {
    // Data the kernel returns in a buffer, `ret` bytes long.
    case SYS_read:
    case SYS_pread64:
    case SYS_getdents:
    case SYS_getdents64:
    case SYS_readlink:
    case SYS_listxattr:
    case SYS_llistxattr:
    case SYS_flistxattr:
      if (ok) save(tid, e, a[1], ur);
      return true;
    case SYS_readlinkat:
    case SYS_getxattr:
    case SYS_lgetxattr:
    case SYS_fgetxattr:
    case SYS_sched_getaffinity:
      if (ok) save(tid, e, a[2], ur);
      return true;
    case SYS_getcwd:
    case SYS_getrandom:
      if (ok) save(tid, e, a[0], ur);
      return true;
    case SYS_readv:
    case SYS_preadv:
    case SYS_preadv2:
      if (ok) save_iov(tid, e, a[1], a[2], ur);
      return true;
    case SYS_recvfrom:
      if (ok) {
        save(tid, e, a[1], ur);
        save_sockaddr(tid, e, a[4], a[5]);
      }
      return true;
    case SYS_recvmsg:
      if (ok) save_msghdr(tid, e, a[1], r);
      return true;

    // Fixed-size structures.
    case SYS_stat:
    case SYS_fstat:
    case SYS_lstat:
      if (ok) save(tid, e, a[1], sizeof(struct stat));
      return true;
    case SYS_newfstatat:
      if (ok) save(tid, e, a[2], sizeof(struct stat));
      return true;
    case SYS_statx:
      if (ok) save(tid, e, a[4], sizeof(struct statx));
      return true;
    case SYS_statfs:
    case SYS_fstatfs:
      if (ok) save(tid, e, a[1], sizeof(struct statfs));
      return true;
    case SYS_uname:
      if (ok) save(tid, e, a[0], sizeof(struct utsname));
      return true;
    case SYS_sysinfo:
      if (ok) save(tid, e, a[0], sizeof(struct sysinfo));
      return true;
    case SYS_times:
      if (ok) save(tid, e, a[0], sizeof(struct tms));
      return true;
    case SYS_getrusage:
      if (ok) save(tid, e, a[1], sizeof(struct rusage));
      return true;
    case SYS_gettimeofday:
      if (ok) {
        save(tid, e, a[0], sizeof(struct timeval));
        save(tid, e, a[1], sizeof(struct timezone));
      }
      return true;
    case SYS_clock_gettime:
    case SYS_clock_getres:
      if (ok) save(tid, e, a[1], sizeof(struct timespec));
      return true;
    case SYS_time:
      if (ok) save(tid, e, a[0], sizeof(time_t));
      return true;
    case SYS_getcpu:
      if (ok) {
        save(tid, e, a[0], 4);
        save(tid, e, a[1], 4);
      }
      return true;
    case SYS_nanosleep:
      if (r == -EINTR) save(tid, e, a[1], sizeof(struct timespec));
      return true;
    case SYS_clock_nanosleep:
      if (r == -EINTR) save(tid, e, a[3], sizeof(struct timespec));
      return true;
    case SYS_getrlimit:
      if (ok) save(tid, e, a[1], sizeof(struct rlimit));
      return true;
    case SYS_prlimit64:
      if (ok) save(tid, e, a[3], sizeof(struct rlimit));
      return true;
    case SYS_pipe:
    case SYS_pipe2:
      if (ok) save(tid, e, a[0], 8);
      return true;
    case SYS_socketpair:
      if (ok) save(tid, e, a[3], 8);
      return true;
    case SYS_wait4:
      if (ok) {
        save(tid, e, a[1], 4);
        save(tid, e, a[3], sizeof(struct rusage));
      }
      return true;
    case SYS_getitimer:
      if (ok) save(tid, e, a[1], sizeof(struct itimerval));
      return true;
    case SYS_setitimer:
      if (ok) save(tid, e, a[2], sizeof(struct itimerval));
      return true;
    case SYS_timerfd_settime:
      if (ok) save(tid, e, a[3], sizeof(struct itimerspec));
      return true;
    case SYS_timerfd_gettime:
    case SYS_timer_gettime:
      if (ok) save(tid, e, a[1], sizeof(struct itimerspec));
      return true;
    case SYS_timer_settime:
      if (ok) save(tid, e, a[3], sizeof(struct itimerspec));
      return true;
    case SYS_getresuid:
    case SYS_getresgid:
      if (ok) {
        save(tid, e, a[0], 4);
        save(tid, e, a[1], 4);
        save(tid, e, a[2], 4);
      }
      return true;
    case SYS_getgroups:
      if (ok && a[0] > 0) save(tid, e, a[1], ur * 4);
      return true;
    case SYS_mincore:
      if (ok) save(tid, e, a[2], (a[1] + 4095) / 4096);
      return true;
    case SYS_sendfile:
      if (ok) save(tid, e, a[2], 8);
      return true;
    case SYS_copy_file_range:
      if (ok) {
        save(tid, e, a[1], 8);
        save(tid, e, a[3], 8);
      }
      return true;

    // Arrays and sets the kernel updates in place.
    case SYS_poll:
      if (ok) save(tid, e, a[0], 8 * std::min<uint64_t>(a[1], 65536));
      return true;
    case SYS_ppoll:
      if (ok) {
        save(tid, e, a[0], 8 * std::min<uint64_t>(a[1], 65536));
        save(tid, e, a[2], sizeof(struct timespec));
      }
      return true;
    case SYS_select:
    case SYS_pselect6:
      if (ok) {
        uint64_t n = fdset_bytes(a[0]);
        save(tid, e, a[1], n);
        save(tid, e, a[2], n);
        save(tid, e, a[3], n);
        save(tid, e, a[4], e.nr == SYS_select ? sizeof(struct timeval) : sizeof(struct timespec));
      }
      return true;
    case SYS_epoll_wait:
    case SYS_epoll_pwait:
      if (ok) save(tid, e, a[1], ur * 12);  // struct epoll_event is packed on x86-64
      return true;
    case SYS_accept:
    case SYS_accept4:
    case SYS_getsockname:
    case SYS_getpeername:
      if (ok) save_sockaddr(tid, e, a[1], a[2]);
      return true;
    case SYS_getsockopt:
      if (ok && a[4]) {
        uint32_t len = read_u32(tid, a[4]);
        save(tid, e, a[4], 4);
        save(tid, e, a[3], std::min<uint32_t>(len, 4096));
      }
      return true;
    case SYS_fcntl:
      if (ok && (a[1] == F_GETLK || a[1] == F_OFD_GETLK)) save(tid, e, a[2], sizeof(struct flock));
      return true;
    case SYS_ioctl:
      return !ok || save_ioctl(tid, e);
    case SYS_prctl:
      if (ok && a[1] && a[0] == 16 /* PR_GET_NAME */) save(tid, e, a[1], 16);
      return true;

    // Calls whose only output is the return value.
    case SYS_write: case SYS_pwrite64: case SYS_writev: case SYS_pwritev:
    case SYS_open: case SYS_openat: case SYS_close: case SYS_lseek: case SYS_access:
    case SYS_faccessat: case SYS_mkdir: case SYS_mkdirat: case SYS_rmdir: case SYS_unlink:
    case SYS_unlinkat: case SYS_rename: case SYS_renameat: case SYS_renameat2: case SYS_link:
    case SYS_linkat: case SYS_symlink: case SYS_symlinkat: case SYS_chmod: case SYS_fchmod:
    case SYS_fchmodat: case SYS_chown: case SYS_fchown: case SYS_lchown: case SYS_fchownat:
    case SYS_utimensat: case SYS_truncate: case SYS_ftruncate: case SYS_fsync:
    case SYS_fdatasync: case SYS_sync: case SYS_syncfs: case SYS_flock: case SYS_fadvise64:
    case SYS_fallocate: case SYS_dup: case SYS_dup2: case SYS_dup3: case SYS_chdir:
    case SYS_fchdir: case SYS_umask: case SYS_getpid: case SYS_getppid: case SYS_gettid:
    case SYS_getuid: case SYS_geteuid: case SYS_getgid: case SYS_getegid: case SYS_getpgrp:
    case SYS_getpgid: case SYS_getsid: case SYS_setpgid: case SYS_setsid: case SYS_setuid:
    case SYS_setgid: case SYS_socket: case SYS_connect: case SYS_bind: case SYS_listen:
    case SYS_shutdown: case SYS_sendto: case SYS_sendmsg: case SYS_setsockopt:
    case SYS_epoll_create: case SYS_epoll_create1: case SYS_epoll_ctl: case SYS_eventfd:
    case SYS_eventfd2: case SYS_timerfd_create: case SYS_inotify_init1:
    case SYS_inotify_add_watch: case SYS_inotify_rm_watch: case SYS_memfd_create:
    case SYS_sched_yield: case SYS_futex: case SYS_alarm: case SYS_pause: case SYS_membarrier:
    case SYS_personality: case SYS_getpriority: case SYS_setpriority:
    case SYS_sched_setaffinity: case SYS_mlock: case SYS_munlock: case SYS_mlockall:
    case SYS_munlockall: case SYS_msync: case SYS_readahead: case SYS_rseq:
    case SYS_timer_create: case SYS_timer_delete: case SYS_capset: case SYS_mknod:
    case SYS_mknodat: case SYS_sched_getscheduler: case SYS_ioprio_get: case SYS_ioprio_set:
    case SYS_splice: case SYS_tee: case SYS_signalfd4: case SYS_seccomp:
#ifdef SYS_close_range
    case SYS_close_range:
#endif
#ifdef SYS_faccessat2
    case SYS_faccessat2:
#endif
#ifdef SYS_openat2
    case SYS_openat2:
#endif
#ifdef SYS_io_uring_setup
    case SYS_io_uring_setup:
#endif
      return true;
    default:
      return false;
  }
}

}  // namespace td
