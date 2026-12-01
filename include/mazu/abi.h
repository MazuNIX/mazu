/* SPDX-License-Identifier: MIT */
/*
 * Constants that user headers and assembly programs share with the kernel:
 * error codes, syscall numbers and some of their argument values, signal
 * numbers, scheduler priorities, clock ids, and the user stack size. Argument
 * values that only kernel headers define today, such as futex operations and
 * sysconf names, move here when user code needs them.
 *
 * Preprocessor definitions only.
 */

#ifndef MAZU_ABI_H
#define MAZU_ABI_H

/* Error codes. These are the errno values because these are well-known and seem
 * exhaustive enough. For example, see https://en.wikipedia.org/wiki/Errno.h
 */

#define EPERM 1
#define ENOENT 2
#define ESRCH 3
#define EINTR 4
#define EIO 5
#define ENXIO 6
#define ENOEXEC 8
#define EBADF 9
#define ECHILD 10
#define EAGAIN 11
#define ENOMEM 12
#define EACCES 13
#define EFAULT 14
#define EBUSY 16
#define EEXIST 17
#define ENODEV 19
#define ENOTDIR 20
#define EISDIR 21
#define EINVAL 22
#define ENFILE 23
#define EMFILE 24
#define ENOTTY 25
#define EFBIG 27
#define ENOSPC 28
#define ESPIPE 29
#define EROFS 30
#define EPIPE 32
#define ERANGE 34
#define EDEADLK 35
#define ENAMETOOLONG 36
#define ENOSYS 38
#define ENOTEMPTY 39
#define EMSGSIZE 90
#define EADDRINUSE 98
#define EADDRNOTAVAIL 99
#define ECONNRESET 104
#define ENOBUFS 105
#define ETIMEDOUT 110
#define ECONNREFUSED 111
#define EHOSTUNREACH 113
#define ECANCELED 125 /* operation canceled (POSIX, pthread_cancel) */
#define ENOTSUP 95    /* operation not supported (POSIX) */

/* POSIX robust-mutex semantics: the previous owner died holding the lock
 * (EOWNERDEAD), or the protected state cannot be recovered and the mutex is now
 * permanently unusable (ENOTRECOVERABLE). Numbers match Linux's
 * asm-generic/errno.h so libc wrappers do not need translation.
 */
#define EOWNERDEAD 130
#define ENOTRECOVERABLE 131

/* Syscall numbers. ABI: a7 = syscall number, a0-a5 = arguments, a0 = return
 * value.
 */
#define SYS_OPEN 0
#define SYS_CLOSE 1
#define SYS_READ 2
#define SYS_WRITE 3
#define SYS_STAT 4
#define SYS_EXIT 5
#define SYS_YIELD 6
#define SYS_TIME 7
#define SYS_SPAWN 8
#define SYS_WAIT 9
#define SYS_GETPID 10
#define SYS_GETPPID 11
#define SYS_DUP 12
#define SYS_DUP2 13
#define SYS_LSEEK 14
#define SYS_CHDIR 15
#define SYS_GETCWD 16
#define SYS_FUTEX 17
#define SYS_PIPE 18
#define SYS_SYSCONF 19
#define SYS_SCHED_SETAFFINITY 20
#define SYS_SCHED_GETAFFINITY 21
#define SYS_SCHED_SETATTR 22
#define SYS_SCHED_GETATTR 23
#define SYS_SET_ROBUST_LIST 24
#define SYS_GET_ROBUST_LIST 25

/* PSE51 clock and nanosleep */
#define SYS_CLOCK_GETTIME 26
#define SYS_CLOCK_GETRES 27
#define SYS_NANOSLEEP 28

/* PSE51 memory locking -- no-ops on bare metal */
#define SYS_MLOCKALL 29
#define SYS_MUNLOCKALL 30

/* PSE51 synchronization syscalls */
#define SYS_MUTEX_INIT 31
#define SYS_MUTEX_LOCK 32
#define SYS_MUTEX_TRYLOCK 33
#define SYS_MUTEX_UNLOCK 34
#define SYS_COND_INIT 35
#define SYS_COND_WAIT 36
#define SYS_COND_TIMEDWAIT 37
#define SYS_COND_SIGNAL 38
#define SYS_COND_BROADCAST 39
#define SYS_SEM_INIT 40
#define SYS_SEM_WAIT 41
#define SYS_SEM_TRYWAIT 42
#define SYS_SEM_POST 43
#define SYS_SEM_TIMEDWAIT 44

/* PSE51 scheduling syscalls */
#define SYS_SCHED_GET_PRIORITY_MIN 45
#define SYS_SCHED_GET_PRIORITY_MAX 46
#define SYS_SCHED_YIELD 47
#define SYS_SCHED_SETPARAM 48
#define SYS_SCHED_GETPARAM 49

/* POSIX barriers */
#define SYS_BARRIER_INIT 50
#define SYS_BARRIER_WAIT 51
#define SYS_BARRIER_DESTROY 52

/* POSIX rwlocks */
#define SYS_RWLOCK_INIT 53
#define SYS_RWLOCK_RDLOCK 54
#define SYS_RWLOCK_WRLOCK 55
#define SYS_RWLOCK_TRYRDLOCK 56
#define SYS_RWLOCK_TRYWRLOCK 57
#define SYS_RWLOCK_UNLOCK 58
#define SYS_RWLOCK_TIMEDRDLOCK 59
#define SYS_RWLOCK_TIMEDWRLOCK 60
#define SYS_RWLOCK_DESTROY 61

/* POSIX message queues */
#define SYS_MQ_OPEN 62
#define SYS_MQ_CLOSE 63
#define SYS_MQ_SEND 64
#define SYS_MQ_RECEIVE 65
#define SYS_MQ_TIMEDRECEIVE 66

/* PSE51 thread management */
#define SYS_THREAD_CREATE 67
#define SYS_THREAD_JOIN 68
#define SYS_THREAD_DETACH 69
#define SYS_THREAD_EXIT 70
#define SYS_THREAD_SELF 71

/* Signals */
#define SYS_KILL 72
#define SYS_SIGACTION 73
#define SYS_SIGRETURN 74

/* PSE51 interval timers */
#define SYS_TIMER_CREATE 75
#define SYS_TIMER_SETTIME 76
#define SYS_TIMER_DELETE 77
#define SYS_TIMER_GETTIME 78
#define SYS_TIMER_GETOVERRUN 79

/* PSE51 range memory locking. mlock / munlock are required by PSE51 even when
 * memory is permanently resident; ship them as no-op success after argument
 * validation, mirroring mlockall / munlockall.
 */
#define SYS_MLOCK 80
#define SYS_MUNLOCK 81

/* Synchronized I/O. PSE51 mandates _POSIX_FSYNC. The disk-backed SFS already
 * commits writes synchronously internally; the user-visible syscalls validate
 * their FD and return success.
 */
#define SYS_FSYNC 82
#define SYS_FDATASYNC 83

/* sigprocmask: modify the calling thread's blocked mask and return the old one.
 */
#define SYS_SIGPROCMASK 84

/* Per-thread scheduling parameters
 * (pthread_{setschedparam,pthread_getschedparam}). Take a CAP_TYPE_THREAD
 * handle (0 = self) and a scalar priority. SYS_SCHED_{SETPARAM,GETPARAM}
 * continue to operate on the calling thread only; these add the by-handle form.
 */
#define SYS_THREAD_SETSCHEDPARAM 85
#define SYS_THREAD_GETSCHEDPARAM 86

/* POSIX scheduler-policy accessors (sched_{setscheduler,getscheduler}). Mazu
 * exposes one normal-thread policy: priority-dominated dispatch with
 * quantum-based rotation among equal-priority peers. SCHED_OTHER and SCHED_RR
 * are accepted for compatibility and coerced to SCHED_FIFO at the kernel
 * boundary. SCHED_DEADLINE is rejected here because it has its own ABI via
 * SYS_SCHED_SETATTR.
 */
#define SYS_SCHED_SETSCHEDULER 87
#define SYS_SCHED_GETSCHEDULER 88

/* PSE51 thread-directed signal API.
 *
 * SYS_PTHREAD_KILL: deliver signo directly to the thread named by the given
 * CAP_TYPE_THREAD handle inside the calling proc. Different from SYS_KILL which
 * is process-directed.
 *
 * SYS_PTHREAD_SIGMASK: identical wire shape to SYS_SIGPROCMASK (operates on the
 * calling thread's td_sig.blocked) but exposes the pthread_sigmask name for ABI
 * clarity. Userspace libc maps pthread_sigmask -> this; sigprocmask ->
 * SYS_SIGPROCMASK.
 */
#define SYS_PTHREAD_KILL 89
#define SYS_PTHREAD_SIGMASK 90

/* PSE51 wait-for-signal variants. sigsuspend replaces the calling thread's
 * blocked mask with the supplied set, blocks until any signal arrives that is
 * not in the new mask, then restores the old mask. sigtimedwait blocks until a
 * signal in the supplied set becomes pending or the timeout expires, then
 * dequeues the signal (without invoking its handler) and returns its number.
 * sigwait is the no-timeout variant, expressed by passing a NULL timeout.
 */
#define SYS_SIGSUSPEND 91
#define SYS_SIGTIMEDWAIT 92

/* PSE51 thread cancellation
 * (pthread_{cancel,setcancelstate,setcanceltype,testcancel}). Cancellation is
 * deferred: a thread observes the pending bit at the next cancellation point
 * (any blocking syscall checks for pending signals and cancellation before
 * entering the wait) and exits with code -ECANCELED.
 */
#define SYS_THREAD_CANCEL 93
#define SYS_THREAD_SETCANCELSTATE 94
#define SYS_THREAD_TESTCANCEL 95

/* Capability management. */
#define SYS_CAP_DROP 96
#define SYS_CAP_TRANSFER 97
#define SYS_CAP_REVOKE_DELEGATE 98
#define SYS_CAP_GET_TOKEN 99

/* PSE51 sigqueue(): queued process-directed signal with payload. Appended at
 * the end of the syscall table so the rest of the numbering stays stable.
 */
#define SYS_SIGQUEUE 100
#define SYS_THREAD_CREATE_EXPLICIT 101
#define SYS_CLOCK_NANOSLEEP 102
#define SYS_MUTEX_TIMEDLOCK 103
#define SYS_MQ_TIMEDSEND 104
#define SYS_CLOCK_SETTIME 105

#define SYS_NR 106 /* total number of syscalls */

/* pthread_setcancelstate state values. */
#define PTHREAD_CANCEL_ENABLE 0
#define PTHREAD_CANCEL_DISABLE 1

/* POSIX scheduling policies (subset). SCHED_FIFO names Mazu's single
 * normal-thread policy; SCHED_OTHER and SCHED_RR map onto it.
 */
#define SCHED_OTHER 0
#define SCHED_FIFO 1
#define SCHED_RR 2

/* Minimal open(2) flag subset used by the current kernel ABI. */
#define O_RDONLY 0
#define O_DSYNC 0x1000
#define O_SYNC 0x2000

/* Priority levels: higher numeric value = higher priority. CONFIG_SCHED_NPRIO
 * determines the total number of levels (default 4).
 */
#define SCHED_PRIO_IDLE 0
#define SCHED_PRIO_NORMAL 1
#define SCHED_PRIO_HIGH 2
#define SCHED_PRIO_REALTIME 3

/* Signal numbers (POSIX subset). */
#define SIGHUP 1
#define SIGINT 2
#define SIGQUIT 3
#define SIGILL 4
#define SIGABRT 6
#define SIGFPE 8
#define SIGKILL 9
#define SIGUSR1 10
#define SIGSEGV 11
#define SIGUSR2 12
#define SIGPIPE 13
#define SIGALRM 14
#define SIGTERM 15
#define SIGCHLD 17

/* sigprocmask(2) how arguments. */
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2

/* Clock ids and timer flags. */
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID 3

#define TIMER_ABSTIME 1

/* C only: these depend on the build configuration, which assembly does not
 * include. C code must force-include the generated config.h, as the build does:
 * it supplies PAGE_SIZE and the configured priority count.
 */
#ifndef __ASSEMBLER__

/* Direct defconfig copies may omit implicit Kconfig defaults. Keep scheduler
 * buildable by providing the canonical defaults here.
 */
#ifndef CONFIG_SCHED_NPRIO
#define CONFIG_SCHED_NPRIO 4
#endif

/* Every user stack has this size. */
#define USER_STACK_SIZE (4UL * PAGE_SIZE)

#endif /* __ASSEMBLER__ */

#endif /* MAZU_ABI_H */
