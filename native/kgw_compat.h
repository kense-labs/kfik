#ifndef KGW_COMPAT_H
#define KGW_COMPAT_H

#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <signal.h>
#include <sys/stat.h>

typedef ptrdiff_t ssize_t;
typedef int mode_t;
typedef SOCKET kgw_sock_t;
typedef WSAPOLLFD kgw_pollfd_t;

#define KGW_INVALID_SOCK INVALID_SOCKET
#define SHUT_RD SD_RECEIVE
#define SHUT_WR SD_SEND
#define SHUT_RDWR SD_BOTH

#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0
#endif

#ifndef S_ISREG
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#endif
#ifndef S_ISDIR
#define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#endif

#ifndef ETIMEDOUT
#define ETIMEDOUT 138
#endif
#ifndef ECANCELED
#define ECANCELED 105
#endif

#if defined(_MSC_VER) && !defined(__clang__)
#define KGW_THREAD_LOCAL __declspec(thread)
#else
#define KGW_THREAD_LOCAL _Thread_local
#endif

static INIT_ONCE kgw_wsa_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK kgw_wsa_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    HMODULE winmm = LoadLibraryA("winmm.dll");
    if (winmm) {
        typedef unsigned int (WINAPI *tbp_fn)(unsigned int);
        tbp_fn tbp = (tbp_fn)(void *)GetProcAddress(winmm, "timeBeginPeriod");
        if (tbp) (void)tbp(1);
    }
    return TRUE;
}

static inline void kgw_sock_tune_fast(kgw_sock_t s) {
    if (s == INVALID_SOCKET) return;
    int one = 1;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    int buf = 262144;
    (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf, sizeof(buf));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf, sizeof(buf));
#ifndef SIO_LOOPBACK_FAST_PATH
#define SIO_LOOPBACK_FAST_PATH 0x98000010U
#endif
    DWORD bytes = 0;
    (void)WSAIoctl(s, SIO_LOOPBACK_FAST_PATH, &one, sizeof(one), NULL, 0, &bytes, NULL, NULL);
}

static inline void kgw_wsa_ensure(void) {
    InitOnceExecuteOnce(&kgw_wsa_once, kgw_wsa_init_cb, NULL, NULL);
}

static inline kgw_sock_t kgw_handle_to_sock(int64_t h) {
    return h > 0 ? (SOCKET)(uintptr_t)(h - 1) : INVALID_SOCKET;
}

static inline int64_t kgw_sock_to_handle(kgw_sock_t s) {
    return s == INVALID_SOCKET ? -1 : (int64_t)(uintptr_t)s + 1;
}

static inline int kgw_sock_valid(kgw_sock_t s) {
    return s != INVALID_SOCKET;
}

static inline int kgw_sock_close(kgw_sock_t s) {
    return s != INVALID_SOCKET ? closesocket(s) : 0;
}

static inline int kgw_sock_errno(void) {
    return WSAGetLastError();
}

static inline int kgw_sock_is_wouldblock(int e) {
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
}

static inline int kgw_sock_is_eintr(int e) {
    return e == WSAEINTR;
}

static inline int kgw_sock_set_nonblock(kgw_sock_t s, int on) {
    if (s == INVALID_SOCKET) return 0;
    u_long mode = on ? 1UL : 0UL;
    return ioctlsocket(s, FIONBIO, &mode) == 0 ? 1 : 0;
}

static inline int kgw_poll(kgw_pollfd_t *fds, unsigned long nfds, int timeout_ms) {
    kgw_wsa_ensure();
    if (nfds == 0) {
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
        return 0;
    }
    int any_valid = 0;
    for (unsigned long i = 0; i < nfds; i++) {
        fds[i].revents = 0;
        if (fds[i].fd != INVALID_SOCKET) any_valid = 1;
    }
    if (!any_valid) {
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
        return 0;
    }
    return WSAPoll(fds, nfds, timeout_ms);
}

/* SRWLOCK + CONDITION_VARIABLE pthread compatibility shim */
typedef SRWLOCK pthread_mutex_t;
typedef CONDITION_VARIABLE pthread_cond_t;
typedef INIT_ONCE pthread_once_t;
typedef int pthread_mutexattr_t;
typedef int pthread_condattr_t;
typedef int pthread_attr_t;
typedef HANDLE pthread_t;

#define PTHREAD_MUTEX_INITIALIZER SRWLOCK_INIT
#define PTHREAD_COND_INITIALIZER CONDITION_VARIABLE_INIT
#define PTHREAD_ONCE_INIT INIT_ONCE_STATIC_INIT

static inline int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *attr) {
    (void)attr;
    InitializeSRWLock(m);
    return 0;
}
static inline int pthread_mutex_destroy(pthread_mutex_t *m) { (void)m; return 0; }
static inline int pthread_mutex_lock(pthread_mutex_t *m) { AcquireSRWLockExclusive(m); return 0; }
static inline int pthread_mutex_unlock(pthread_mutex_t *m) { ReleaseSRWLockExclusive(m); return 0; }

static inline int pthread_cond_init(pthread_cond_t *c, const pthread_condattr_t *attr) {
    (void)attr;
    InitializeConditionVariable(c);
    return 0;
}
static inline int pthread_cond_destroy(pthread_cond_t *c) { (void)c; return 0; }
static inline int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m) {
    return SleepConditionVariableSRW(c, m, INFINITE, 0) ? 0 : EINVAL;
}
static inline int pthread_cond_signal(pthread_cond_t *c) { WakeConditionVariable(c); return 0; }
static inline int pthread_cond_broadcast(pthread_cond_t *c) { WakeAllConditionVariable(c); return 0; }

static inline int kgw_cond_timedwait_ms(pthread_cond_t *c, pthread_mutex_t *m, int64_t ms) {
    DWORD wait_ms = ms <= 0 ? 0 : (ms > 0x7fffffffLL ? 0x7fffffffUL : (DWORD)ms);
    if (SleepConditionVariableSRW(c, m, wait_ms, 0)) return 0;
    return GetLastError() == ERROR_TIMEOUT ? ETIMEDOUT : EINVAL;
}

static BOOL CALLBACK kgw_win_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)ctx;
    void (*fn)(void) = (void (*)(void))param;
    fn();
    return TRUE;
}

static inline int pthread_once(pthread_once_t *once, void (*fn)(void)) {
    return InitOnceExecuteOnce(once, kgw_win_once_cb, (PVOID)fn, NULL) ? 0 : EINVAL;
}

struct kgw_win_thread_arg {
    void *(*fn)(void *);
    void *arg;
};

static unsigned __stdcall kgw_win_thread_trampoline(void *p) {
    struct kgw_win_thread_arg *ta = (struct kgw_win_thread_arg *)p;
    void *(*fn)(void *) = ta->fn;
    void *arg = ta->arg;
    free(ta);
    (void)fn(arg);
    return 0;
}

static inline int kgw_spawn_detached(void *(*fn)(void *), void *arg) {
    struct kgw_win_thread_arg *ta = (struct kgw_win_thread_arg *)malloc(sizeof(*ta));
    if (!ta) return -1;
    ta->fn = fn;
    ta->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 0, kgw_win_thread_trampoline, ta, 0, NULL);
    if (h == 0) {
        free(ta);
        return -1;
    }
    CloseHandle((HANDLE)h);
    return 0;
}

static inline int64_t kgw_monotonic_ns(void) {
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER cnt;
    if (!QueryPerformanceCounter(&cnt) || freq.QuadPart <= 0) return -1;
    int64_t secs = cnt.QuadPart / freq.QuadPart;
    int64_t rem = cnt.QuadPart % freq.QuadPart;
    return secs * INT64_C(1000000000) + (rem * INT64_C(1000000000)) / freq.QuadPart;
}

static inline int64_t kgw_realtime_us(void) {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (int64_t)((u.QuadPart - 116444736000000000ULL) / 10ULL);
}

static inline void kgw_gmtime_utc(time_t t, struct tm *out) {
    memset(out, 0, sizeof(*out));
    (void)gmtime_s(out, &t);
}

#else /* POSIX (Linux / macOS) */

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

typedef int kgw_sock_t;
typedef struct pollfd kgw_pollfd_t;

#define KGW_INVALID_SOCK (-1)

#if defined(__STDC_NO_THREADS__)
#define KGW_THREAD_LOCAL
#else
#define KGW_THREAD_LOCAL _Thread_local
#endif

static inline void kgw_wsa_ensure(void) {}

static inline kgw_sock_t kgw_handle_to_sock(int64_t h) {
    return h > 0 ? (int)(h - 1) : -1;
}

static inline int64_t kgw_sock_to_handle(kgw_sock_t s) {
    return s < 0 ? -1 : (int64_t)s + 1;
}

static inline int kgw_sock_valid(kgw_sock_t s) {
    return s >= 0;
}

static inline int kgw_sock_close(kgw_sock_t s) {
    return s >= 0 ? close(s) : 0;
}

static inline int kgw_sock_errno(void) {
    return errno;
}

static inline int kgw_sock_is_wouldblock(int e) {
    return e == EAGAIN || e == EWOULDBLOCK || e == EINPROGRESS;
}

static inline int kgw_sock_is_eintr(int e) {
    return e == EINTR;
}

static inline int kgw_sock_set_nonblock(kgw_sock_t s, int on) {
    if (s < 0) return 0;
    int fl = fcntl(s, F_GETFL, 0);
    if (fl < 0) return 0;
    int nfl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
    if (nfl == fl) return 1;
    return fcntl(s, F_SETFL, nfl) == 0 ? 1 : 0;
}

static inline int kgw_poll(kgw_pollfd_t *fds, nfds_t nfds, int timeout_ms) {
    return poll(fds, nfds, timeout_ms);
}

static inline int64_t kgw_monotonic_ns(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * INT64_C(1000000000) + now.tv_nsec;
}

static inline int64_t kgw_realtime_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)(ts.tv_nsec / 1000LL);
}

static inline void kgw_gmtime_utc(time_t t, struct tm *out) {
    gmtime_r(&t, out);
}

#endif /* _WIN32 */

#endif /* KGW_COMPAT_H */
