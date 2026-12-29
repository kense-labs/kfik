#ifdef __linux__
#define _GNU_SOURCE
#endif
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include "kgw_native.h"
#include "kgw_compat.h"
#ifndef _WIN32
#include <sys/time.h>
#endif
#ifdef __linux__
#include <sched.h>
#include <sys/epoll.h>
#endif

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#include <brotli/encode.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

static KGW_THREAD_LOCAL char kgw_err_buf[512];

uint8_t kgw_linux_musl(void) {
#if defined(__linux__) && !defined(__GLIBC__)
    return 1;
#else
    return 0;
#endif
}

#ifndef _WIN32
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "the signal stop flag must be lock-free");
#else
_Static_assert(sizeof(int) == 4, "32-bit int expected for atomic stop flag on Win64");
#endif
static atomic_int kgw_stop_flag = 0;
static volatile sig_atomic_t kgw_reload_flag = 0;
static _Atomic int64_t kgw_snapshot_generation = 0;
static _Atomic int64_t kgw_stream_drain_deadline_ns = 0;
static pthread_mutex_t kgw_platform_budget_mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_bool kgw_platform_budget_poisoned = 0;

void kgw_platform_budget_enter(void) {
    pthread_mutex_lock(&kgw_platform_budget_mutex);
}

void kgw_platform_budget_leave(void) {
    pthread_mutex_unlock(&kgw_platform_budget_mutex);
}

uint8_t kgw_platform_budget_available(void) {
    return !atomic_load(&kgw_platform_budget_poisoned);
}

void kgw_platform_budget_disable(void) {
    atomic_store(&kgw_platform_budget_poisoned, 1);
}

int64_t kgw_snapshot_generation_get(void) {
    return atomic_load(&kgw_snapshot_generation);
}

void kgw_snapshot_generation_publish(int64_t generation) {
    atomic_store(&kgw_snapshot_generation, generation);
}

int64_t kgw_stream_drain_deadline(void) {
    return atomic_load(&kgw_stream_drain_deadline_ns);
}

void kgw_stream_drain_publish(int64_t deadline_ns) {
    atomic_store(&kgw_stream_drain_deadline_ns, deadline_ns);
}

uint8_t kgw_socket_peer_closed(int64_t handle) {
    if (handle <= 0) return 1;
    kgw_sock_t fd = kgw_handle_to_sock(handle);
#ifdef _WIN32
    kgw_pollfd_t pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int rc = kgw_poll(&pfd, 1, 0);
    if (rc == 0) return 0;
    if (rc < 0) return 1;
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return 1;
    char peek;
    int bytes = recv(fd, &peek, 1, MSG_PEEK);
    return bytes == 0 || (bytes < 0 && !kgw_sock_is_wouldblock(kgw_sock_errno()));
#else
    unsigned char peek;
    ssize_t bytes = recv(fd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
    return bytes == 0 || (bytes < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR);
#endif
}

void kgw_tcp_quick_ack(int64_t handle) {
#if defined(__linux__) && defined(TCP_QUICKACK)
    if (handle > 0 && handle - 1 <= INT_MAX) {
        int enabled = 1;
        (void)setsockopt((int)(handle - 1), IPPROTO_TCP, TCP_QUICKACK, &enabled, sizeof(enabled));
    }
#else
    (void)handle;
#endif
}

struct kgw_dial_cancel {
    pthread_mutex_t lock;
    atomic_bool requested;
    kgw_sock_t fd;
    uint8_t owns_fd;
};

uint64_t kgw_dial_cancel_new(void) {
    struct kgw_dial_cancel *cancel = malloc(sizeof(*cancel));
    if (!cancel) return 0;
    if (pthread_mutex_init(&cancel->lock, NULL) != 0) {
        free(cancel);
        return 0;
    }
    atomic_init(&cancel->requested, 0);
    cancel->fd = KGW_INVALID_SOCK;
    cancel->owns_fd = 0;
    return (uint64_t)(uintptr_t)cancel;
}

static uint8_t kgw_dial_cancel_attach_socket(uint64_t handle, int64_t socket_handle, uint8_t duplicate) {
    struct kgw_dial_cancel *cancel = (void *)(uintptr_t)handle;
    if (!cancel || socket_handle <= 0) return 0;
    kgw_sock_t fd = kgw_handle_to_sock(socket_handle);
    pthread_mutex_lock(&cancel->lock);
    uint8_t attached = 0;
    if (!atomic_load(&cancel->requested)) {
        if (!kgw_sock_valid(cancel->fd)) {
#ifdef _WIN32
            if (duplicate) {
                WSAPROTOCOL_INFOW pi;
                if (WSADuplicateSocketW(fd, GetCurrentProcessId(), &pi) == 0) {
                    cancel->fd = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
                                            &pi, 0, WSA_FLAG_OVERLAPPED);
                    cancel->owns_fd = kgw_sock_valid(cancel->fd) ? 1 : 0;
                }
            } else {
                cancel->fd = fd;
                cancel->owns_fd = 0;
            }
#else
            cancel->fd = duplicate ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : fd;
            cancel->owns_fd = duplicate;
#endif
        }
        attached = kgw_sock_valid(cancel->fd) && (duplicate ? cancel->owns_fd : (!cancel->owns_fd && cancel->fd == fd));
    }
    pthread_mutex_unlock(&cancel->lock);
    return attached;
}

uint8_t kgw_dial_cancel_attach(uint64_t handle, int64_t socket_handle) {
    return kgw_dial_cancel_attach_socket(handle, socket_handle, 1);
}

uint8_t kgw_dial_cancel_attach_borrowed(uint64_t handle, int64_t socket_handle) {
    // The caller detaches the descriptor before closing it or transferring ownership.
    return kgw_dial_cancel_attach_socket(handle, socket_handle, 0);
}

uint8_t kgw_dial_cancel_requested(uint64_t handle) {
    struct kgw_dial_cancel *cancel = (void *)(uintptr_t)handle;
    return cancel && atomic_load(&cancel->requested);
}

void kgw_dial_cancel_detach(uint64_t handle) {
    struct kgw_dial_cancel *cancel = (void *)(uintptr_t)handle;
    if (!cancel) return;
    pthread_mutex_lock(&cancel->lock);
    if (kgw_sock_valid(cancel->fd) && cancel->owns_fd) kgw_sock_close(cancel->fd);
    cancel->fd = KGW_INVALID_SOCK;
    cancel->owns_fd = 0;
    pthread_mutex_unlock(&cancel->lock);
}

void kgw_dial_cancel_request(uint64_t handle) {
    struct kgw_dial_cancel *cancel = (void *)(uintptr_t)handle;
    if (!cancel) return;
    pthread_mutex_lock(&cancel->lock);
    atomic_store(&cancel->requested, 1);
    if (kgw_sock_valid(cancel->fd)) (void)shutdown(cancel->fd, SHUT_RDWR);
    pthread_mutex_unlock(&cancel->lock);
}

void kgw_dial_cancel_free(uint64_t handle) {
    struct kgw_dial_cancel *cancel = (void *)(uintptr_t)handle;
    if (!cancel) return;
    // The owner joins the worker before dropping its owned duplicate.
    if (kgw_sock_valid(cancel->fd) && cancel->owns_fd) kgw_sock_close(cancel->fd);
    pthread_mutex_destroy(&cancel->lock);
    free(cancel);
}

static void kgw_handle_sig(int sig) {
    (void)sig;
    atomic_store_explicit(&kgw_stop_flag, 1, memory_order_relaxed);
}

static void kgw_handle_hup(int sig) {
    (void)sig;
    kgw_reload_flag = 1;
}

void kgw_set_error(const char *msg) {
    if (!msg) {
        kgw_err_buf[0] = '\0';
        return;
    }
    size_t n = strlen(msg);
    if (n >= sizeof(kgw_err_buf)) {
        n = sizeof(kgw_err_buf) - 1;
    }
    memcpy(kgw_err_buf, msg, n);
    kgw_err_buf[n] = '\0';
}

void kgw_last_error(k_rref out) {
    size_t n = strlen(kgw_err_buf);
    if (n > 0) {
        k_bld_append(out, kgw_err_buf, (int64_t)n);
    }
}

static uint8_t kgw_copy_cstr(kgw_slice s, char *buf, size_t cap) {
    if (s.len < 0 || (size_t)s.len >= cap) {
        kgw_set_error("path or string exceeds buffer limit");
        return 0;
    }
    for (int64_t i = 0; i < s.len; i++) {
        if (s.data[i] == '\0') {
            kgw_set_error("unexpected NUL byte in C string argument");
            return 0;
        }
    }
    if (s.len > 0) {
        memcpy(buf, s.data, (size_t)s.len);
    }
    buf[s.len] = '\0';
    return 1;
}

static int64_t kgw_connect_clock_ns(void) {
    return kgw_monotonic_ns();
}

static int64_t kgw_connect_remaining_ns(int64_t deadline_ns) {
    if (!deadline_ns) return INT64_MAX;
    int64_t now = kgw_connect_clock_ns();
    return now < 0 ? 0 : deadline_ns - now;
}

static int64_t kgw_connect_deadline_ns(int64_t now, int64_t timeout_ms) {
    int64_t max_ms = (INT64_MAX - now) / INT64_C(1000000);
    return now + (timeout_ms < max_ms ? timeout_ms : max_ms) * INT64_C(1000000);
}

enum { KGW_MAX_DNS_LOOKUPS = 32, KGW_STOP_POLL_MS = 80, KGW_TCP_FAMILY_FALLBACK_MS = 300 };

struct kgw_dns_lookup {
    char name[512];
    char service[16];
    pthread_cond_t completed;
    struct addrinfo *addresses;
    int finished;
    int abandoned;
};

static const struct addrinfo kgw_tcp_address_hints = {
    .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV,
};
static pthread_once_t kgw_dns_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t kgw_dns_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_condattr_t kgw_dns_cond_attr;
static pthread_attr_t kgw_dns_thread_attr;
static pthread_cond_t kgw_dns_capacity;
static unsigned kgw_dns_active;
static int kgw_dns_available;

static void kgw_dns_init(void) {
    kgw_wsa_ensure();
#ifdef _WIN32
    kgw_dns_available = pthread_cond_init(&kgw_dns_capacity, NULL) == 0;
#else
    if (pthread_condattr_init(&kgw_dns_cond_attr) != 0) return;
#ifndef __APPLE__
    if (pthread_condattr_setclock(&kgw_dns_cond_attr, CLOCK_MONOTONIC) != 0) return;
#endif
    if (pthread_attr_init(&kgw_dns_thread_attr) != 0) return;
    if (pthread_attr_setdetachstate(&kgw_dns_thread_attr, PTHREAD_CREATE_DETACHED) != 0) return;
    kgw_dns_available = pthread_cond_init(&kgw_dns_capacity, &kgw_dns_cond_attr) == 0;
#endif
}

static int kgw_connect_interrupted(int stop_on_signal, const struct kgw_dial_cancel *cancel) {
    return (stop_on_signal && kgw_stop_requested()) || (cancel && atomic_load(&cancel->requested));
}

static int kgw_dns_wait_until(pthread_cond_t *cond, int64_t deadline_ns, int stop_on_signal,
                              const struct kgw_dial_cancel *cancel) {
    for (;;) {
        if (kgw_connect_interrupted(stop_on_signal, cancel)) return ECANCELED;
        int64_t now = kgw_connect_clock_ns();
        if (now < 0 || (deadline_ns && now >= deadline_ns)) return ETIMEDOUT;
        int64_t wake_at = deadline_ns;
        if (stop_on_signal || cancel) {
            int64_t poll_at = kgw_connect_deadline_ns(now, KGW_STOP_POLL_MS);
            if (!wake_at || poll_at < wake_at) wake_at = poll_at;
        }
        int status;
#ifdef _WIN32
        int64_t rem_ms = wake_at ? (wake_at - now + 999999LL) / 1000000LL : KGW_STOP_POLL_MS;
        status = kgw_cond_timedwait_ms(cond, &kgw_dns_mutex, rem_ms);
#elif defined(__APPLE__)
        int64_t remaining = wake_at - now;
        struct timespec interval = {remaining / INT64_C(1000000000), remaining % INT64_C(1000000000)};
        status = pthread_cond_timedwait_relative_np(cond, &kgw_dns_mutex, &interval);
#else
        struct timespec deadline = {wake_at / INT64_C(1000000000), wake_at % INT64_C(1000000000)};
        status = pthread_cond_timedwait(cond, &kgw_dns_mutex, &deadline);
#endif
        // A relative wait may return just before its monotonic deadline.
        if (status != ETIMEDOUT) return status;
    }
}

static void kgw_dns_lookup_free(struct kgw_dns_lookup *lookup) {
    if (lookup->addresses) freeaddrinfo(lookup->addresses);
    pthread_cond_destroy(&lookup->completed);
    free(lookup);
}

static void *kgw_dns_worker(void *arg) {
    struct kgw_dns_lookup *lookup = arg;
    struct addrinfo *addresses = NULL;
    (void)getaddrinfo(lookup->name, lookup->service, &kgw_tcp_address_hints, &addresses);

    pthread_mutex_lock(&kgw_dns_mutex);
    kgw_dns_active--;
    pthread_cond_broadcast(&kgw_dns_capacity);
    lookup->addresses = addresses;
    int abandoned = lookup->abandoned;
    if (!abandoned) {
        lookup->finished = 1;
        pthread_cond_signal(&lookup->completed);
    }
    pthread_mutex_unlock(&kgw_dns_mutex);

    if (abandoned) kgw_dns_lookup_free(lookup);
    return NULL;
}

static struct addrinfo *kgw_resolve_tcp_until(const char *name, const char *service,
                                             int64_t deadline_ns, int stop_on_signal,
                                             const struct kgw_dial_cancel *cancel) {
    kgw_wsa_ensure();
    unsigned char address[16];
    if (inet_pton(AF_INET, name, address) == 1 || inet_pton(AF_INET6, name, address) == 1) {
        struct addrinfo hints = kgw_tcp_address_hints;
        struct addrinfo *addresses = NULL;
        hints.ai_flags |= AI_NUMERICHOST;
        (void)getaddrinfo(name, service, &hints, &addresses);
        return addresses;
    }

    if (pthread_once(&kgw_dns_once, kgw_dns_init) != 0 || !kgw_dns_available) return NULL;
    pthread_mutex_lock(&kgw_dns_mutex);
    while (kgw_dns_active == KGW_MAX_DNS_LOOKUPS) {
        if (kgw_dns_wait_until(&kgw_dns_capacity, deadline_ns, stop_on_signal, cancel) != 0) {
            pthread_mutex_unlock(&kgw_dns_mutex);
            return NULL;
        }
    }
    if (kgw_connect_remaining_ns(deadline_ns) <= 0 || kgw_connect_interrupted(stop_on_signal, cancel)) {
        pthread_mutex_unlock(&kgw_dns_mutex);
        return NULL;
    }

    struct kgw_dns_lookup *lookup = calloc(1, sizeof(*lookup));
    if (!lookup || pthread_cond_init(&lookup->completed, &kgw_dns_cond_attr) != 0) {
        free(lookup);
        pthread_mutex_unlock(&kgw_dns_mutex);
        return NULL;
    }
    strcpy(lookup->name, name);
    strcpy(lookup->service, service);

#ifdef _WIN32
    if (kgw_spawn_detached(kgw_dns_worker, lookup) != 0) {
        pthread_mutex_unlock(&kgw_dns_mutex);
        kgw_dns_lookup_free(lookup);
        return NULL;
    }
#else
    pthread_t worker;
    if (pthread_create(&worker, &kgw_dns_thread_attr, kgw_dns_worker, lookup) != 0) {
        pthread_mutex_unlock(&kgw_dns_mutex);
        kgw_dns_lookup_free(lookup);
        return NULL;
    }
#endif
    kgw_dns_active++;
    while (!lookup->finished) {
        if (kgw_dns_wait_until(&lookup->completed, deadline_ns, stop_on_signal, cancel) != 0 && !lookup->finished) {
            // getaddrinfo may still be running. The worker now owns the lookup.
            lookup->abandoned = 1;
            pthread_mutex_unlock(&kgw_dns_mutex);
            return NULL;
        }
    }
    pthread_mutex_unlock(&kgw_dns_mutex);

    struct addrinfo *addresses = lookup->addresses;
    lookup->addresses = NULL;
    kgw_dns_lookup_free(lookup);
    return addresses;
}

struct kgw_tcp_family {
    const struct addrinfo *next;
    int family;
    kgw_sock_t fd;
    int64_t per_address_ns;
    int64_t expires_ns;
};

static kgw_sock_t kgw_start_tcp_socket(const struct addrinfo *address, int *connected) {
    kgw_sock_t fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
    if (!kgw_sock_valid(fd)) return KGW_INVALID_SOCK;
    if (!kgw_sock_set_nonblock(fd, 1)) {
        kgw_sock_close(fd);
        return KGW_INVALID_SOCK;
    }
#ifdef _WIN32
    kgw_sock_tune_fast(fd);
#else
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        kgw_sock_close(fd);
        return KGW_INVALID_SOCK;
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
#endif
#ifdef SO_NOSIGPIPE
    int enabled = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&enabled, sizeof(enabled));
#endif
    *connected = connect(fd, address->ai_addr, (int)address->ai_addrlen) == 0;
    int err = kgw_sock_errno();
    if (*connected || kgw_sock_is_wouldblock(err) || kgw_sock_is_eintr(err)) return fd;
    kgw_sock_close(fd);
    return KGW_INVALID_SOCK;
}

static int64_t kgw_connect_tcp_addresses(const struct addrinfo *addresses, int64_t started_ns,
                                         int64_t connect_timeout_ms, int64_t deadline_ns,
                                         int timeout_result, int stop_on_signal,
                                         const struct kgw_dial_cancel *cancel) {
    const int preferred = addresses->ai_family;
    const int alternate = preferred == AF_INET6 ? AF_INET : AF_INET6;
    int64_t counts[2] = {0, 0};
    for (const struct addrinfo *addr = addresses; addr; addr = addr->ai_next) {
        if (addr->ai_family == preferred) counts[0]++;
        else if (addr->ai_family == alternate) counts[1]++;
    }
    struct kgw_tcp_family families[2] = {
        {.next = addresses, .family = preferred, .fd = KGW_INVALID_SOCK},
        {.next = counts[1] ? addresses : NULL, .family = alternate, .fd = KGW_INVALID_SOCK},
    };
    int64_t budget_ns = connect_timeout_ms > 0
        ? kgw_connect_deadline_ns(started_ns, connect_timeout_ms) - started_ns : INT64_MAX;
    for (int i = 0; i < 2; i++) {
        families[i].per_address_ns = counts[i] && budget_ns != INT64_MAX
            ? budget_ns / counts[i] : INT64_MAX;
    }
    // Keep the resolver's order within each family. Start the alternate family
    // after the delay or as soon as the preferred family is exhausted.
    const int64_t alternate_at = kgw_connect_deadline_ns(started_ns, KGW_TCP_FAMILY_FALLBACK_MS);
    const int64_t end_ns = deadline_ns ? deadline_ns : INT64_MAX;
    int winner = -1;
    int timed_out = 0;
    int64_t remaining;
    for (;;) {
        int64_t now = kgw_connect_clock_ns();
        if (now < 0 || now >= end_ns || kgw_connect_interrupted(stop_on_signal, cancel)) break;
        int64_t wake = end_ns;
        int advance = 0;
        kgw_pollfd_t sockets[2] = {{KGW_INVALID_SOCK, POLLOUT, 0}, {KGW_INVALID_SOCK, POLLOUT, 0}};
        for (int i = 0; i < 2; i++) {
            struct kgw_tcp_family *family = &families[i];
            if (i == 1 && family->next && !kgw_sock_valid(family->fd) && now < alternate_at &&
                (kgw_sock_valid(families[0].fd) || families[0].next)) {
                if (alternate_at < wake) wake = alternate_at;
                continue;
            }
            if (kgw_sock_valid(family->fd) && now >= family->expires_ns) {
                kgw_sock_close(family->fd);
                family->fd = KGW_INVALID_SOCK;
                timed_out = 1;
            }
            if (!kgw_sock_valid(family->fd)) {
                while (family->next && family->next->ai_family != family->family)
                    family->next = family->next->ai_next;
                if (!family->next) continue;
                const struct addrinfo *address = family->next;
                family->next = address->ai_next;
                int connected = 0;
                family->fd = kgw_start_tcp_socket(address, &connected);
                if (connected) {
                    winner = i;
                    goto done;
                }
                if (!kgw_sock_valid(family->fd)) {
                    advance = 1;
                    continue;
                }
                family->expires_ns = family->per_address_ns < end_ns - now
                    ? now + family->per_address_ns : end_ns;
            }
            sockets[i].fd = family->fd;
            if (family->expires_ns < wake) wake = family->expires_ns;
        }
        if (advance) continue;
        if (!kgw_sock_valid(sockets[0].fd) && !kgw_sock_valid(sockets[1].fd)) break;

        remaining = kgw_connect_remaining_ns(wake);
        if (remaining <= 0) continue;
        int64_t millis = remaining / INT64_C(1000000) + (remaining % INT64_C(1000000) != 0);
        int max_wait = (stop_on_signal || cancel) ? KGW_STOP_POLL_MS : INT_MAX;
        kgw_pollfd_t active[2];
        int map[2];
        int n_active = 0;
        for (int i = 0; i < 2; i++) {
            if (kgw_sock_valid(sockets[i].fd)) {
                active[n_active] = sockets[i];
                map[n_active] = i;
                n_active++;
            }
        }
        int ready = kgw_poll(active, (unsigned long)n_active, millis > max_wait ? max_wait : (int)millis);
        if (ready == 0 || (ready < 0 && kgw_sock_is_eintr(kgw_sock_errno()))) continue;
        if (ready < 0) break;
        for (int k = 0; k < n_active; k++) sockets[map[k]].revents = active[k].revents;
        for (int i = 0; i < 2; i++) {
            if (sockets[i].revents == 0) continue;
            int error = 0;
            socklen_t length = sizeof(error);
            if (getsockopt(sockets[i].fd, SOL_SOCKET, SO_ERROR, (char *)&error, &length) == 0 && error == 0) {
                winner = i;
                goto done;
            }
            kgw_sock_close(families[i].fd);
            families[i].fd = KGW_INVALID_SOCK;
        }
    }

done:
    remaining = kgw_connect_remaining_ns(deadline_ns);
    const int interrupted = kgw_connect_interrupted(stop_on_signal, cancel);
    if (remaining <= 0 || interrupted) winner = -1;
    for (int i = 0; i < 2; i++) {
        if (i != winner && kgw_sock_valid(families[i].fd)) kgw_sock_close(families[i].fd);
    }
    if (winner >= 0) return kgw_sock_to_handle(families[winner].fd);
    if (remaining <= 0) return timeout_result;
    return timed_out && !interrupted ? -4 : -1;
}

/* Positive nonblocking handle, -4 connect timeout, -5 request timeout, -6 DNS failure, -1 dial failure. */
static int64_t kgw_tcp_connect(kgw_slice host, int32_t port, int64_t connect_timeout_ms,
                               int64_t request_deadline_ns, int stop_on_signal,
                               const struct kgw_dial_cancel *cancel) {
    char name[512], service[16];
    if (!kgw_copy_cstr(host, name, sizeof(name)) || !name[0] || port <= 0 || port > 65535) return -1;
    int64_t now = kgw_connect_clock_ns();
    if (now < 0 || kgw_connect_interrupted(stop_on_signal, cancel)) return -1;
    int64_t resolve_deadline = request_deadline_ns > 0 ? request_deadline_ns
        : connect_timeout_ms > 0 ? kgw_connect_deadline_ns(now, connect_timeout_ms) : 0;
    int resolve_timeout = request_deadline_ns > 0 ? -5 : -4;
    if (resolve_deadline && now >= resolve_deadline) return resolve_timeout;
    snprintf(service, sizeof(service), "%d", port);
    struct addrinfo *addresses = kgw_resolve_tcp_until(name, service, resolve_deadline, stop_on_signal, cancel);
    now = kgw_connect_clock_ns();
    if (now < 0 || (resolve_deadline && now >= resolve_deadline)) {
        if (addresses) freeaddrinfo(addresses);
        return resolve_timeout;
    }
    if (kgw_connect_interrupted(stop_on_signal, cancel)) {
        if (addresses) freeaddrinfo(addresses);
        return -1;
    }
    if (!addresses) return -6;

    // HTTP first-response budgets include DNS; the TCP connect budget starts after resolution.
    int64_t deadline_ns = resolve_deadline;
    int connect_timeout = resolve_timeout;
    if (request_deadline_ns > 0) {
        int64_t tcp_deadline = kgw_connect_deadline_ns(now, connect_timeout_ms);
        if (tcp_deadline < deadline_ns) {
            deadline_ns = tcp_deadline;
            connect_timeout = -4;
        }
    }
    int64_t result = kgw_connect_tcp_addresses(addresses, now, connect_timeout_ms, deadline_ns,
                                               connect_timeout, stop_on_signal, cancel);
    freeaddrinfo(addresses);
    return result;
}

int64_t kgw_tcp_connect_until(kgw_slice host, int32_t port, int64_t connect_timeout_ms, int64_t request_deadline_ns) {
    if (connect_timeout_ms <= 0) return -1;
    return kgw_tcp_connect(host, port, connect_timeout_ms, request_deadline_ns, 0, NULL);
}

int64_t kgw_tcp_connect_cancellable(kgw_slice host, int32_t port, int64_t connect_timeout_ms,
                                    int64_t request_deadline_ns, uint64_t cancel_handle) {
    if (connect_timeout_ms <= 0) return -1;
    return kgw_tcp_connect(host, port, connect_timeout_ms, request_deadline_ns, 0,
                           (void *)(uintptr_t)cancel_handle);
}

int64_t kgw_tcp_connect_interruptible(kgw_slice host, int32_t port) {
    return kgw_tcp_connect(host, port, 0, 0, 1, NULL);
}

int64_t kgw_openssl_version_num(void) {
    return (int64_t)OpenSSL_version_num();
}

static int kgw_network_rule(kgw_slice rule, unsigned char address[16], unsigned *bits) {
    char text[INET6_ADDRSTRLEN + 5];
    if (!kgw_copy_cstr(rule, text, sizeof(text))) return 0;
    char *prefix = strchr(text, '/');
    if (prefix) *prefix++ = '\0';
    int family = strchr(text, ':') ? AF_INET6 : AF_INET;
    if (inet_pton(family, text, address) != 1) return 0;
    *bits = family == AF_INET ? 32 : 128;
    if (prefix) {
        unsigned value = 0;
        if (!*prefix) return 0;
        while (*prefix) {
            if (*prefix < '0' || *prefix > '9') return 0;
            value = value * 10 + (unsigned)(*prefix++ - '0');
            if (value > *bits) return 0;
        }
        *bits = value;
    }
    return family;
}

uint8_t kgw_ip_rule_valid(kgw_slice rule) {
    unsigned char address[16];
    unsigned bits;
    return kgw_network_rule(rule, address, &bits) != 0;
}

uint8_t kgw_ip_rule_matches(kgw_slice peer, kgw_slice rule) {
    char text[INET6_ADDRSTRLEN];
    unsigned char network[16], address[16];
    unsigned bits;
    int family = kgw_network_rule(rule, network, &bits);
    if (!family || !kgw_copy_cstr(peer, text, sizeof(text)) ||
        inet_pton(family, text, address) != 1) return 0;
    unsigned whole = bits / 8, part = bits % 8;
    if (memcmp(network, address, whole) != 0) return 0;
    return part == 0 || ((network[whole] ^ address[whole]) >> (8 - part)) == 0;
}

int32_t kgw_sqlite_version_num(void) {
    return (int32_t)sqlite3_libversion_number();
}

#ifdef _WIN32
static BOOL WINAPI kgw_win_ctrl_handler(DWORD ctrl_type) {
    (void)ctrl_type;
    atomic_store_explicit(&kgw_stop_flag, 1, memory_order_relaxed);
    return TRUE;
}
#endif

void kgw_install_signal_handlers(void) {
    kgw_wsa_ensure();
#ifdef _WIN32
    signal(SIGINT, kgw_handle_sig);
    signal(SIGTERM, kgw_handle_sig);
    (void)SetConsoleCtrlHandler(kgw_win_ctrl_handler, TRUE);
#else
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = kgw_handle_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    struct sigaction sh;
    memset(&sh, 0, sizeof(sh));
    sh.sa_handler = kgw_handle_hup;
    sigemptyset(&sh.sa_mask);
    sigaction(SIGHUP, &sh, NULL);

    signal(SIGPIPE, SIG_IGN);
#endif
}

uint8_t kgw_stop_requested(void) {
    return atomic_load_explicit(&kgw_stop_flag, memory_order_relaxed) != 0;
}

uint8_t kgw_reload_requested(void) {
    if (!kgw_reload_flag) return 0;
    kgw_reload_flag = 0;
    return 1;
}

uint8_t kgw_peer_ip(int64_t net_handle, k_rref out) {
    if (net_handle <= 0) return 0;
    kgw_sock_t fd = kgw_handle_to_sock(net_handle);
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &slen) != 0) return 0;
    char ip[INET6_ADDRSTRLEN];
    const void *addr = NULL;
    if (ss.ss_family == AF_INET) {
        addr = &((struct sockaddr_in *)&ss)->sin_addr;
    } else if (ss.ss_family == AF_INET6) {
        addr = &((struct sockaddr_in6 *)&ss)->sin6_addr;
    } else {
        return 0;
    }
    if (!inet_ntop(ss.ss_family, addr, ip, sizeof(ip))) return 0;
    k_bld_append(out, ip, (int64_t)strlen(ip));
    return 1;
}

int64_t kgw_now_unix_us(void) {
    return kgw_realtime_us();
}

void kgw_format_rfc3339(int64_t unix_us, k_rref out) {
    int64_t secs = unix_us / 1000000LL;
    int64_t us = unix_us % 1000000LL;
    if (us < 0) {
        secs -= 1;
        us += 1000000LL;
    }
    time_t t = (time_t)secs;
    struct tm tm_utc;
    kgw_gmtime_utc(t, &tm_utc);
    char buf[40];
    int len = 0;
    if (us == 0) {
        len = snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d+00:00",
                       tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                       tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    } else {
        len = snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%06lld+00:00",
                       tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                       tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, (long long)us);
    }
    if (len > 0) {
        k_bld_append(out, buf, (int64_t)len);
    }
}

static void kgw_format_uuid_bytes(const uint8_t b[16], k_rref out) {
    static const char HEX[] = "0123456789abcdef";
    char buf[36];
    int p = 0;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            buf[p++] = '-';
        }
        buf[p++] = HEX[(b[i] >> 4) & 0xf];
        buf[p++] = HEX[b[i] & 0xf];
    }
    k_bld_append(out, buf, 36);
}

uint8_t kgw_uuid_v4(k_rref out) {
    uint8_t b[16];
    if (RAND_bytes(b, 16) != 1) {
        kgw_set_error("RAND_bytes failed");
        return 0;
    }
    b[6] = (uint8_t)((b[6] & 0x0fU) | 0x40U);
    b[8] = (uint8_t)((b[8] & 0x3fU) | 0x80U);
    kgw_format_uuid_bytes(b, out);
    return 1;
}

static int kgw_hex_nibble(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

uint8_t kgw_uuid_v5(kgw_slice namespace_uuid, kgw_slice name, k_rref out) {
    if (namespace_uuid.len != 36 || !namespace_uuid.data) return 0;
    uint8_t ns[16];
    int bi = 0;
    for (int i = 0; i < 36;) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (namespace_uuid.data[i] != '-') return 0;
            i++;
            continue;
        }
        int hi = kgw_hex_nibble(namespace_uuid.data[i]);
        int lo = kgw_hex_nibble(namespace_uuid.data[i + 1]);
        if (hi < 0 || lo < 0 || bi >= 16) return 0;
        ns[bi++] = (uint8_t)((hi << 4) | lo);
        i += 2;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return 0;
    uint8_t digest[20];
    unsigned int dlen = 0;
    int ok = EVP_DigestInit_ex(ctx, EVP_sha1(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, ns, 16) == 1 &&
             (name.len == 0 || EVP_DigestUpdate(ctx, name.data, (size_t)name.len) == 1) &&
             EVP_DigestFinal_ex(ctx, digest, &dlen) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok || dlen != 20) return 0;
    digest[6] = (uint8_t)((digest[6] & 0x0fU) | 0x50U);
    digest[8] = (uint8_t)((digest[8] & 0x3fU) | 0x80U);
    kgw_format_uuid_bytes(digest, out);
    return 1;
}

uint8_t kgw_chmod_private(kgw_slice path) {
    char cpath[4096];
    if (!kgw_copy_cstr(path, cpath, sizeof(cpath))) return 0;
#ifdef _WIN32
    DWORD attrs = GetFileAttributesA(cpath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        kgw_set_error("path does not exist");
        return 0;
    }
    return 1;
#else
    struct stat st;
    if (stat(cpath, &st) != 0) {
        kgw_set_error(strerror(errno));
        return 0;
    }
    mode_t mode = S_ISDIR(st.st_mode) ? 0700 : 0600;
    if (chmod(cpath, mode) != 0) {
        kgw_set_error(strerror(errno));
        return 0;
    }
    return 1;
#endif
}

uint8_t kgw_hard_link(kgw_slice src, kgw_slice dst) {
    char csrc[4096], cdst[4096];
    if (!kgw_copy_cstr(src, csrc, sizeof(csrc)) ||
        !kgw_copy_cstr(dst, cdst, sizeof(cdst))) {
        return 0;
    }
#ifdef _WIN32
    if (!CreateHardLinkA(cdst, csrc, NULL)) {
        kgw_set_error("CreateHardLinkA failed");
        return 0;
    }
    return 1;
#else
    if (link(csrc, cdst) != 0) {
        kgw_set_error(strerror(errno));
        return 0;
    }
    return 1;
#endif
}

uint8_t kgw_sync_path(kgw_slice path) {
    char cpath[4096];
    if (!kgw_copy_cstr(path, cpath, sizeof(cpath))) return 0;
#ifdef _WIN32
    DWORD attrs = GetFileAttributesA(cpath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        kgw_set_error("path does not exist");
        return 0;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) return 1;
    HANDLE h = CreateFileA(cpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        kgw_set_error("failed to open file for sync");
        return 0;
    }
    BOOL ok = FlushFileBuffers(h);
    CloseHandle(h);
    return ok ? 1 : 0;
#else
    int fd = open(cpath, O_RDONLY);
    if (fd < 0) {
        kgw_set_error(strerror(errno));
        return 0;
    }
    int rc = fsync(fd);
    int saved = errno;
    close(fd);
    if (rc != 0) {
        kgw_set_error(strerror(saved));
        return 0;
    }
    return 1;
#endif
}

uint8_t kgw_file_sha256_hex(kgw_slice path, k_rref out) {
    char name[4096];
    if (!kgw_copy_cstr(path, name, sizeof(name))) return 0;
#ifdef _WIN32
    HANDLE h = CreateFileA(name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    uint8_t buffer[65536];
    while (ok) {
        DWORD got = 0;
        if (!ReadFile(h, buffer, (DWORD)sizeof(buffer), &got, NULL)) { ok = 0; break; }
        if (got == 0) break;
        ok = EVP_DigestUpdate(ctx, buffer, (size_t)got) == 1;
    }
    uint8_t digest[32];
    unsigned int length = 0;
    if (ok) ok = EVP_DigestFinal_ex(ctx, digest, &length) == 1 && length == sizeof(digest);
    EVP_MD_CTX_free(ctx);
    CloseHandle(h);
#else
    int fd = open(name, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat info;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
             EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
    uint8_t buffer[65536];
    while (ok) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count == 0) break;
        ok = count > 0 && EVP_DigestUpdate(ctx, buffer, (size_t)count) == 1;
    }
    uint8_t digest[32];
    unsigned int length = 0;
    if (ok) ok = EVP_DigestFinal_ex(ctx, digest, &length) == 1 && length == sizeof(digest);
    EVP_MD_CTX_free(ctx);
    close(fd);
#endif
    if (!ok) return 0;
    static const char hex_chars[] = "0123456789abcdef";
    char hex[64];
    for (size_t index = 0; index < sizeof(digest); index++) {
        hex[2 * index] = hex_chars[digest[index] >> 4];
        hex[2 * index + 1] = hex_chars[digest[index] & 15];
    }
    k_bld_append(out, hex, sizeof(hex));
    return 1;
}

uint8_t kgw_make_private_temp_dir(kgw_slice parent, k_rref out) {
    char directory[4096], staging[4128];
    if (!kgw_copy_cstr(parent, directory, sizeof(directory))) return 0;
#ifdef _WIN32
    for (int attempt = 0; attempt < 64; attempt++) {
        uint8_t rnd[6];
        if (RAND_bytes(rnd, sizeof(rnd)) != 1) return 0;
        int length = snprintf(staging, sizeof(staging), "%s/.kgateway-recovery.%02x%02x%02x%02x%02x%02x",
                              directory, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]);
        if (length <= 0 || (size_t)length >= sizeof(staging)) return 0;
        if (CreateDirectoryA(staging, NULL)) {
            k_bld_append(out, staging, length);
            return 1;
        }
    }
    return 0;
#else
    int length = snprintf(staging, sizeof(staging), "%s/.kgateway-recovery.XXXXXX", directory);
    if (length <= 0 || (size_t)length >= sizeof(staging) || !mkdtemp(staging)) return 0;
    k_bld_append(out, staging, length);
    return 1;
#endif
}

int64_t kgw_private_writer_open(kgw_slice path) {
    char name[4096];
    if (!kgw_copy_cstr(path, name, sizeof(name))) return 0;
#ifdef _WIN32
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    return h == INVALID_HANDLE_VALUE ? 0 : (int64_t)(uintptr_t)h;
#else
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    return fd < 0 ? 0 : (int64_t)fd + 1;
#endif
}

uint8_t kgw_private_writer_write(int64_t handle, kgw_slice data) {
#ifdef _WIN32
    if (handle <= 0) return 0;
    HANDLE h = (HANDLE)(uintptr_t)handle;
    int64_t offset = 0;
    while (offset < data.len) {
        int64_t rem = data.len - offset;
        DWORD chunk = rem > 0x7fffffffLL ? 0x7fffffffUL : (DWORD)rem;
        DWORD put = 0;
        if (!WriteFile(h, data.data + offset, chunk, &put, NULL) || put == 0) return 0;
        offset += (int64_t)put;
    }
    return 1;
#else
    if (handle <= 0 || handle > (int64_t)INT_MAX + 1) return 0;
    int fd = (int)(handle - 1);
    int64_t offset = 0;
    while (offset < data.len) {
        ssize_t written = write(fd, data.data + offset, (size_t)(data.len - offset));
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) return 0;
        offset += written;
    }
    return 1;
#endif
}

uint8_t kgw_private_writer_close(int64_t handle, uint8_t durable) {
#ifdef _WIN32
    if (handle <= 0) return 0;
    HANDLE h = (HANDLE)(uintptr_t)handle;
    int synced = !durable || FlushFileBuffers(h) != 0;
    return CloseHandle(h) != 0 && synced;
#else
    if (handle <= 0 || handle > (int64_t)INT_MAX + 1) return 0;
    int fd = (int)(handle - 1);
    int synced = !durable || fsync(fd) == 0;
    return close(fd) == 0 && synced;
#endif
}

/* 1 = read, 0 = absent, -1 = invalid or unavailable. */
static int32_t kgw_read_regular_state(kgw_slice path, int64_t limit, k_rref out, mode_t forbidden) {
    char name[4096];
    if (!kgw_copy_cstr(path, name, sizeof(name)) || limit <= 0) return -1;
#ifdef _WIN32
    (void)forbidden;
    HANDLE h = CreateFileA(name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) ? 0 : -1;
    }
    LARGE_INTEGER sz;
    int rc = -1;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart >= 0 && sz.QuadPart <= limit) {
        char chunk[8192];
        int64_t consumed = 0;
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(h, chunk, (DWORD)sizeof(chunk), &got, NULL)) break;
            if ((int64_t)got > limit - consumed) break;
            if (got == 0) { rc = 1; break; }
            k_bld_append(out, chunk, (int64_t)got);
            consumed += (int64_t)got;
        }
    }
    CloseHandle(h);
    return rc;
#else
    int fd = open(name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat st;
    int rc = -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & forbidden) == 0 &&
        st.st_size >= 0 && st.st_size <= limit) {
        char chunk[8192];
        int64_t consumed = 0;
        for (;;) {
            ssize_t n = read(fd, chunk, sizeof(chunk));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 || n > limit - consumed) break;
            if (n == 0) { rc = 1; break; }
            k_bld_append(out, chunk, n);
            consumed += n;
        }
    }
    close(fd);
    return rc;
#endif
}

int32_t kgw_read_private_state(kgw_slice path, int64_t limit, k_rref out) {
    return kgw_read_regular_state(path, limit, out, 077);
}

/* Older Rust ACME stores can contain 0644 metadata and account keys. */
int32_t kgw_acme_read_state(kgw_slice path, int64_t limit, k_rref out) {
    return kgw_read_regular_state(path, limit, out, 022);
}

/* 1 = durable, 0 = unpublished, -1 = published with uncertain durability. */
static int32_t kgw_write_regular_state(kgw_slice path, kgw_slice data, mode_t forbidden) {
    char name[4096], staging[4128];
    if (!kgw_copy_cstr(path, name, sizeof(name)) || name[0] == '\0') return 0;
#ifdef _WIN32
    (void)forbidden;
    uint8_t rnd[6];
    if (RAND_bytes(rnd, sizeof(rnd)) != 1) return 0;
    snprintf(staging, sizeof(staging), "%s.%02x%02x%02x%02x%02x%02x",
             name, rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]);
    HANDLE h = CreateFileA(staging, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int64_t written = 0;
    while (written < data.len) {
        int64_t rem = data.len - written;
        DWORD chunk = rem > 0x7fffffffLL ? 0x7fffffffUL : (DWORD)rem;
        DWORD put = 0;
        if (!WriteFile(h, data.data + written, chunk, &put, NULL) || put == 0) break;
        written += (int64_t)put;
    }
    int ok = written == data.len && FlushFileBuffers(h) != 0;
    if (!CloseHandle(h)) ok = 0;
    if (ok && MoveFileExA(staging, name, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return 1;
    DeleteFileA(staging);
    return 0;
#else
    char parent[4096];
    struct stat st;
    if (lstat(name, &st) == 0) {
        if (!S_ISREG(st.st_mode) || (st.st_mode & forbidden) != 0) return 0;
    } else if (errno != ENOENT) {
        return 0;
    }
    strcpy(parent, name);
    char *slash = strrchr(parent, '/');
    if (slash == parent) slash[1] = '\0';
    else if (slash) *slash = '\0';
    else strcpy(parent, ".");
    int directory = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory < 0) return 0;
    snprintf(staging, sizeof(staging), "%s.XXXXXX", name);
    int fd = mkstemp(staging);
    if (fd < 0) {
        close(directory);
        return 0;
    }
    int64_t written = 0;
    while (written < data.len) {
        ssize_t n = write(fd, data.data + written, (size_t)(data.len - written));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        written += n;
    }
    int ok = written == data.len && fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    int32_t result = 0;
    if (ok && rename(staging, name) == 0) result = fsync(directory) == 0 ? 1 : -1;
    else unlink(staging);
    close(directory);
    return result;
#endif
}

int32_t kgw_write_private_state(kgw_slice path, kgw_slice data) {
    return kgw_write_regular_state(path, data, 077);
}

int32_t kgw_acme_write_state(kgw_slice path, kgw_slice data) {
    return kgw_write_regular_state(path, data, 022);
}

/* 1 = durable, 0 = unchanged, -1 = unavailable or durability uncertain. */
int32_t kgw_append_private_state(kgw_slice path, int64_t offset, kgw_slice data) {
    char name[4096];
    if (!kgw_copy_cstr(path, name, sizeof(name)) || offset < 0 || data.len < 0) return -1;
#ifdef _WIN32
    HANDLE h = CreateFileA(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    LARGE_INTEGER sz;
    int32_t result = -1;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart == offset) {
        LARGE_INTEGER pos;
        pos.QuadPart = offset;
        if (SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) {
            int64_t written = 0;
            while (written < data.len) {
                int64_t rem = data.len - written;
                DWORD chunk = rem > 0x7fffffffLL ? 0x7fffffffUL : (DWORD)rem;
                DWORD put = 0;
                if (!WriteFile(h, data.data + written, chunk, &put, NULL) || put == 0) break;
                written += (int64_t)put;
            }
            if (written == data.len && FlushFileBuffers(h)) result = 1;
            else if (SetFilePointerEx(h, pos, NULL, FILE_BEGIN) && SetEndOfFile(h) && FlushFileBuffers(h)) result = 0;
        }
    }
    if (!CloseHandle(h)) return -1;
    return result;
#else
    int fd = open(name, O_WRONLY | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    int32_t result = -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 077) == 0 &&
        st.st_size == offset) {
        int64_t written = 0;
        while (written < data.len) {
            ssize_t n = write(fd, data.data + written, (size_t)(data.len - written));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            written += n;
        }
        if (written == data.len && fsync(fd) == 0) result = 1;
        else if (ftruncate(fd, (off_t)offset) == 0 && fsync(fd) == 0) result = 0;
    }
    if (close(fd) != 0) return -1;
    return result;
#endif
}

uint8_t kgw_zlib_compress(kgw_slice data, uint8_t is_gzip, int32_t level, k_rref out) {
    if (data.len < 0) return 0;
    int lvl = level;
    if (lvl < 1) lvl = 6;
    if (lvl > 9) lvl = 9;
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int wbits = is_gzip ? (15 + 16) : 15;
    if (deflateInit2(&zs, lvl, Z_DEFLATED, wbits, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        kgw_set_error("zlib deflateInit2 failed");
        return 0;
    }
    zs.next_in = (Bytef *)(uintptr_t)(data.data ? data.data : (const uint8_t *)"");
    zs.avail_in = (uInt)data.len;

    uint8_t buf[8192];
    int rc = Z_OK;
    do {
        zs.next_out = buf;
        zs.avail_out = (uInt)sizeof(buf);
        rc = deflate(&zs, Z_FINISH);
        if (rc == Z_STREAM_ERROR) {
            deflateEnd(&zs);
            kgw_set_error("zlib deflate failed");
            return 0;
        }
        size_t have = sizeof(buf) - zs.avail_out;
        if (have > 0) k_bld_append(out, buf, (int64_t)have);
    } while (zs.avail_out == 0);
    deflateEnd(&zs);
    return rc == Z_STREAM_END ? 1 : 0;
}

uint8_t kgw_brotli_compress(kgw_slice data, int32_t quality, k_rref out) {
    if (data.len < 0 || (data.len > 0 && !data.data)) return 0;
    int q = quality;
    if (q < 0) q = 5;
    if (q > BROTLI_MAX_QUALITY) q = BROTLI_MAX_QUALITY;
    size_t bound = BrotliEncoderMaxCompressedSize((size_t)data.len);
    if (bound == 0 && data.len != 0) {
        kgw_set_error("brotli compressed size overflow");
        return 0;
    }
    uint8_t *buf = (uint8_t *)malloc(bound > 0 ? bound : 1);
    if (!buf) {
        kgw_set_error("brotli allocation failed");
        return 0;
    }
    size_t encoded = bound;
    const uint8_t empty = 0;
    const uint8_t *src = data.data ? data.data : &empty;
    const BROTLI_BOOL ok = BrotliEncoderCompress(q, BROTLI_DEFAULT_WINDOW,
        BROTLI_MODE_GENERIC, (size_t)data.len, src, &encoded, buf);
    if (ok) k_bld_append(out, buf, (int64_t)encoded);
    free(buf);
    if (!ok) kgw_set_error("brotli compression failed");
    return ok ? 1 : 0;
}

uint8_t kgw_zlib_decompress(kgw_slice data, uint8_t is_gzip, k_rref out) {
    if (data.len <= 0 || !data.data) return 0;
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    int wbits = is_gzip ? (15 + 16) : 15;
    if (inflateInit2(&zs, wbits) != Z_OK) {
        kgw_set_error("zlib inflateInit2 failed");
        return 0;
    }
    zs.next_in = (Bytef *)(uintptr_t)data.data;
    zs.avail_in = (uInt)data.len;

    uint8_t buf[8192];
    size_t total_out = 0;
    const size_t max_out = 32u * 1024u * 1024u;
    int rc = Z_OK;
    do {
        zs.next_out = buf;
        zs.avail_out = (uInt)sizeof(buf);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            kgw_set_error("zlib inflate failed");
            return 0;
        }
        size_t have = sizeof(buf) - zs.avail_out;
        if (total_out + have > max_out) {
            inflateEnd(&zs);
            kgw_set_error("zlib decompressed payload exceeds 32MB");
            return 0;
        }
        if (have > 0) {
            k_bld_append(out, buf, (int64_t)have);
            total_out += have;
        }
    } while (rc != Z_STREAM_END && zs.avail_out == 0);
    inflateEnd(&zs);
    return rc == Z_STREAM_END ? 1 : 0;
}

static int kgw_udp_resolve(kgw_slice host, int32_t port, struct sockaddr_storage *out_ss, socklen_t *out_len) {
    char hbuf[256];
    if (host.len == 0) {
        memcpy(hbuf, "0.0.0.0", 8);
    } else {
        if (!kgw_copy_cstr(host, hbuf, sizeof(hbuf))) return 0;
    }
    if (port < 0 || port > 65535) return 0;

    memset(out_ss, 0, sizeof(*out_ss));
    struct sockaddr_in *sin = (struct sockaddr_in *)out_ss;
    if (inet_pton(AF_INET, hbuf, &sin->sin_addr) == 1) {
        sin->sin_family = AF_INET;
        sin->sin_port = htons((uint16_t)port);
        *out_len = (socklen_t)sizeof(*sin);
        return 1;
    }
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out_ss;
    if (inet_pton(AF_INET6, hbuf, &sin6->sin6_addr) == 1) {
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons((uint16_t)port);
        *out_len = (socklen_t)sizeof(*sin6);
        return 1;
    }

    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%d", (int)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) {
        hints.ai_family = AF_UNSPEC;
        if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) {
            kgw_set_error("udp host resolution failed");
            return 0;
        }
    }
    if ((size_t)res->ai_addrlen > sizeof(*out_ss)) {
        freeaddrinfo(res);
        return 0;
    }
    memcpy(out_ss, res->ai_addr, res->ai_addrlen);
    *out_len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 1;
}

static int64_t kgw_udp_endpoint(kgw_slice host, int32_t port, int upstream) {
    kgw_wsa_ensure();
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    if (!kgw_udp_resolve(host, port, &ss, &slen)) return -1;
    kgw_sock_t fd = socket(ss.ss_family, SOCK_DGRAM, 0);
    if (!kgw_sock_valid(fd)) {
        kgw_set_error(strerror(errno));
        return -1;
    }
    int status = 0;
#ifdef _WIN32
    (void)kgw_sock_set_nonblock(fd, 1);
#else
    status = fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
    if (status == 0) {
        int sock_buf = 4 * 1024 * 1024;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&sock_buf, sizeof(sock_buf));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char *)&sock_buf, sizeof(sock_buf));
        status = upstream ? connect(fd, (struct sockaddr *)&ss, (int)slen)
                          : bind(fd, (struct sockaddr *)&ss, (int)slen);
    }
    if (status != 0) {
        int saved = errno;
        kgw_sock_close(fd);
        kgw_set_error(strerror(saved));
        return -1;
    }
    return kgw_sock_to_handle(fd);
}

int64_t kgw_udp_bind(kgw_slice host, int32_t port) {
    return kgw_udp_endpoint(host, port, 0);
}

int64_t kgw_udp_connect(kgw_slice host, int32_t port) {
    return kgw_udp_endpoint(host, port, 1);
}

int32_t kgw_udp_local_port(int64_t handle) {
    if (handle <= 0) return -1;
    kgw_sock_t fd = kgw_handle_to_sock(handle);
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &slen) != 0) return -1;
    if (ss.ss_family == AF_INET) {
        return (int32_t)ntohs(((struct sockaddr_in *)&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return (int32_t)ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    }
    return -1;
}

int64_t kgw_udp_open(uint8_t ipv6) {
    kgw_wsa_ensure();
    kgw_sock_t fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (!kgw_sock_valid(fd)) {
        kgw_set_error(strerror(errno));
        return -1;
    }
#ifdef _WIN32
    (void)kgw_sock_set_nonblock(fd, 1);
#endif
    return kgw_sock_to_handle(fd);
}

int32_t kgw_udp_poll_read(int64_t handle, int32_t timeout_ms) {
    if (handle <= 0) return -1;
    kgw_pollfd_t pfd;
    pfd.fd = kgw_handle_to_sock(handle);
    pfd.events = POLLIN;
    pfd.revents = 0;
    int rc = kgw_poll(&pfd, 1, timeout_ms);
    if (rc < 0) {
        if (kgw_sock_is_eintr(kgw_sock_errno())) return 0;
        return -1;
    }
    if (rc == 0) return 0;
    return (pfd.revents & (POLLIN | POLLERR | POLLHUP)) ? 1 : 0;
}

int32_t kgw_socket_poll_wait(kgw_socket_handles handles, kgw_slice interests, kgw_socket_events ready, int32_t timeout_ms) {
    if (handles.len <= 0 || handles.len != ready.len || handles.len > INT_MAX ||
        (interests.len && interests.len != handles.len) ||
        (uint64_t)handles.len > SIZE_MAX / sizeof(kgw_pollfd_t)) return -1;
#ifdef _WIN32
    memset(ready.data, 0, (size_t)ready.len);
    kgw_pollfd_t stack_fds[256];
    int64_t stack_idx[256];
    kgw_pollfd_t *fds = handles.len <= 256 ? stack_fds : malloc((size_t)handles.len * sizeof(*fds));
    int64_t *idx_map = handles.len <= 256 ? stack_idx : malloc((size_t)handles.len * sizeof(*idx_map));
    if (!fds || !idx_map) {
        if (fds != stack_fds) free(fds);
        if (idx_map != stack_idx) free(idx_map);
        return -1;
    }
    unsigned long active = 0;
    for (int64_t i = 0; i < handles.len; i++) {
        if (handles.data[i] <= 0) continue;
        uint8_t interest = interests.len ? interests.data[i] : 1;
        short events = interest == 2 ? POLLOUT
                     : interest == 3 ? (POLLIN | POLLOUT)
                     : interest == 4 ? 0
                     : POLLIN;
        if (events == 0) continue;
        fds[active] = (kgw_pollfd_t){.fd = kgw_handle_to_sock(handles.data[i]), .events = events, .revents = 0};
        idx_map[active] = i;
        active++;
    }
    int status = 0;
    if (active == 0) {
        if (timeout_ms > 0) Sleep((DWORD)timeout_ms);
    } else {
        status = kgw_poll(fds, active, timeout_ms);
        if (status < 0 && kgw_sock_is_eintr(kgw_sock_errno())) status = 0;
        if (status > 0) {
            for (unsigned long k = 0; k < active; k++) {
                if (fds[k].revents != 0) ready.data[idx_map[k]] = 1;
            }
        }
    }
    if (fds != stack_fds) free(fds);
    if (idx_map != stack_idx) free(idx_map);
    return status;
#else
    kgw_pollfd_t stack_fds[256];
    kgw_pollfd_t *fds = handles.len <= 256 ? stack_fds : malloc((size_t)handles.len * sizeof(*fds));
    if (!fds) return -1;
    for (int64_t i = 0; i < handles.len; i++) {
        uint8_t interest = interests.len ? interests.data[i] : 1;
#ifdef POLLRDHUP
        short events = interest == 2 ? POLLOUT
                     : interest == 3 ? (POLLIN | POLLOUT)
                     : interest == 4 ? POLLRDHUP
                     : POLLIN;
#else
        short events = interest == 2 ? POLLOUT
                     : interest == 3 ? (POLLIN | POLLOUT)
                     : interest == 4 ? 0
                     : POLLIN;
#endif
        fds[i] = (kgw_pollfd_t){.fd = kgw_handle_to_sock(handles.data[i]), .events = events, .revents = 0};
    }
    int status = kgw_poll(fds, (unsigned long)handles.len, timeout_ms);
    if (status < 0 && kgw_sock_is_eintr(kgw_sock_errno())) status = 0;
    for (int64_t i = 0; i < handles.len; i++) {
        ready.data[i] = status > 0 && fds[i].revents != 0;
    }
    if (fds != stack_fds) free(fds);
    return status;
#endif
}

int32_t kgw_socket_poll_read_ready(kgw_socket_handles handles, kgw_socket_events ready, int32_t timeout_ms) {
    return kgw_socket_poll_wait(handles, (kgw_slice){0}, ready, timeout_ms);
}

uint8_t kgw_edge_wakeup_open(int64_t *reader, int64_t *writer) {
#ifdef _WIN32
    kgw_wsa_ensure();
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (l == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(l, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(l, 1) != 0) {
        closesocket(l);
        return 0;
    }
    int slen = sizeof(sa);
    if (getsockname(l, (struct sockaddr *)&sa, &slen) != 0) {
        closesocket(l);
        return 0;
    }
    SOCKET w = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (w == INVALID_SOCKET || connect(w, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        if (w != INVALID_SOCKET) closesocket(w);
        closesocket(l);
        return 0;
    }
    SOCKET r = accept(l, NULL, NULL);
    closesocket(l);
    if (r == INVALID_SOCKET) {
        closesocket(w);
        return 0;
    }
    kgw_sock_tune_fast(r);
    kgw_sock_tune_fast(w);
    (void)kgw_sock_set_nonblock(r, 1);
    (void)kgw_sock_set_nonblock(w, 1);
    *reader = kgw_sock_to_handle(r);
    *writer = kgw_sock_to_handle(w);
    return 1;
#else
    int ends[2];
    if (pipe(ends) < 0) return 0;
    for (int i = 0; i < 2; ++i) {
        if (fcntl(ends[i], F_SETFL, O_NONBLOCK) < 0 || fcntl(ends[i], F_SETFD, FD_CLOEXEC) < 0) {
            close(ends[0]);
            close(ends[1]);
            return 0;
        }
    }
    *reader = (int64_t)ends[0] + 1;
    *writer = (int64_t)ends[1] + 1;
    return 1;
#endif
}

void kgw_edge_wakeup_notify(int64_t writer) {
    if (writer <= 0) return;
    unsigned char byte = 1;
#ifdef _WIN32
    (void)send(kgw_handle_to_sock(writer), (const char *)&byte, 1, 0);
#else
    ssize_t count;
    do {
        count = write((int)(writer - 1), &byte, sizeof(byte));
    } while (count < 0 && errno == EINTR);
#endif
}

void kgw_edge_wakeup_drain(int64_t reader) {
    if (reader <= 0) return;
    unsigned char bytes[256];
#ifdef _WIN32
    SOCKET s = kgw_handle_to_sock(reader);
    while (recv(s, (char *)bytes, (int)sizeof(bytes), 0) > 0) {}
#else
    ssize_t count;
    do {
        count = read((int)(reader - 1), bytes, sizeof(bytes));
    } while (count > 0 || (count < 0 && errno == EINTR));
#endif
}

enum {
    KGW_WORKER_OUTPUT = 1,
    KGW_WORKER_COMPLETING = 2,
    KGW_WORKER_COMPLETE = 4,
    KGW_WORKER_INPUT_CLOSED = 8,
};

enum {
    KGW_WORKER_UPLOAD_CAPACITY = 8,
    KGW_WORKER_OUTPUT_CAPACITY = 32,
    KGW_WORKER_OUTPUT_LIMIT = 1024 * 1024,
    KGW_WORKER_OUTPUT_INLINE = 256,
};

struct kgw_worker_message {
    uint8_t *heap;
    uint32_t length;
    uint8_t small[KGW_WORKER_OUTPUT_INLINE];
};

static void kgw_worker_message_clear(struct kgw_worker_message *message) {
    free(message->heap);
    message->heap = NULL;
    message->length = 0;
}

static int kgw_worker_message_set(struct kgw_worker_message *message, kgw_slice data) {
    if (data.len <= 0 || data.len > KGW_WORKER_OUTPUT_LIMIT) return 0;
    uint8_t *destination = message->small;
    if (data.len > KGW_WORKER_OUTPUT_INLINE) {
        message->heap = malloc((size_t)data.len);
        if (!message->heap) return 0;
        destination = message->heap;
    }
    memcpy(destination, data.data, (size_t)data.len);
    message->length = (uint32_t)data.len;
    return 1;
}

static void kgw_worker_message_take(struct kgw_worker_message *message, k_rref out) {
    k_bld_append(out, message->heap ? message->heap : message->small, message->length);
    kgw_worker_message_clear(message);
}

struct kgw_worker_inbox {
    pthread_mutex_t lock;
    pthread_cond_t ready;
    // Readiness for the relay of the job currently assigned to this worker.
    _Atomic uint32_t events;
    _Atomic int64_t returned_credit;
    // Only the worker publishes frames. Its current connection consumes them.
    // The edge worker produces DATA and trailing HEADERS. Only the RPC
    // worker consumes them. Each job owns this ring until completion.
    _Atomic uint32_t upload_read, upload_write;
    struct kgw_worker_message upload[KGW_WORKER_UPLOAD_CAPACITY];
    _Atomic uint32_t output_read;
    _Atomic uint32_t output_write;
    struct kgw_worker_message output[KGW_WORKER_OUTPUT_CAPACITY];
    // Published with KGW_WORKER_COMPLETE and read before the next assignment.
    struct kgw_worker_message result;
    uint8_t *data;
    int64_t length;
    uint8_t closed;
};

uint64_t kgw_worker_inbox_open(void) {
    struct kgw_worker_inbox *inbox = calloc(1, sizeof(*inbox));
    if (!inbox) return 0;
    if (pthread_mutex_init(&inbox->lock, NULL) != 0) {
        free(inbox);
        return 0;
    }
    if (pthread_cond_init(&inbox->ready, NULL) != 0) {
        pthread_mutex_destroy(&inbox->lock);
        free(inbox);
        return 0;
    }
    atomic_init(&inbox->events, 0);
    atomic_init(&inbox->returned_credit, 0);
    atomic_init(&inbox->upload_read, 0);
    atomic_init(&inbox->upload_write, 0);
    atomic_init(&inbox->output_read, 0);
    atomic_init(&inbox->output_write, 0);
    return (uint64_t)(uintptr_t)inbox;
}

// A completed or joined worker no longer uses the previous job's queue.
static void kgw_worker_clear_output(struct kgw_worker_inbox *inbox) {
    uint32_t first = atomic_load_explicit(&inbox->upload_read, memory_order_relaxed);
    uint32_t last = atomic_load_explicit(&inbox->upload_write, memory_order_relaxed);
    while (first != last) {
        kgw_worker_message_clear(&inbox->upload[first % KGW_WORKER_UPLOAD_CAPACITY]);
        first++;
    }
    atomic_store_explicit(&inbox->upload_read, last, memory_order_relaxed);
    uint32_t read = atomic_load_explicit(&inbox->output_read, memory_order_relaxed);
    uint32_t end = atomic_load_explicit(&inbox->output_write, memory_order_relaxed);
    while (read != end) {
        kgw_worker_message_clear(&inbox->output[read % KGW_WORKER_OUTPUT_CAPACITY]);
        read++;
    }
    atomic_store_explicit(&inbox->output_read, end, memory_order_relaxed);
}

uint8_t kgw_worker_inbox_send(uint64_t handle, kgw_slice data) {
    if (data.len <= 0 || (uint64_t)data.len > SIZE_MAX) return 0;
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    uint8_t *copy = malloc((size_t)data.len);
    if (!copy) return 0;
    memcpy(copy, data.data, (size_t)data.len);
    pthread_mutex_lock(&inbox->lock);
    if (inbox->closed || inbox->data) {
        pthread_mutex_unlock(&inbox->lock);
        free(copy);
        return 0;
    }
    kgw_worker_clear_output(inbox);
    kgw_worker_message_clear(&inbox->result);
    atomic_store_explicit(&inbox->events, 0, memory_order_relaxed);
    atomic_store_explicit(&inbox->returned_credit, 0, memory_order_relaxed);
    inbox->data = copy;
    inbox->length = data.len;
    pthread_cond_signal(&inbox->ready);
    pthread_mutex_unlock(&inbox->lock);
    return 1;
}

uint8_t kgw_worker_inbox_recv(uint64_t handle, k_rref out) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    pthread_mutex_lock(&inbox->lock);
    while (!inbox->data && !inbox->closed) pthread_cond_wait(&inbox->ready, &inbox->lock);
    uint8_t *data = inbox->data;
    int64_t length = inbox->length;
    inbox->data = NULL;
    inbox->length = 0;
    pthread_mutex_unlock(&inbox->lock);
    if (!data) return 0;
    k_bld_append(out, data, length);
    free(data);
    return 1;
}

uint32_t kgw_worker_inbox_events(uint64_t handle) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    return atomic_load_explicit(&inbox->events, memory_order_acquire);
}

uint8_t kgw_worker_inbox_take_output(uint64_t handle) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    if (!(atomic_load_explicit(&inbox->events, memory_order_acquire) & KGW_WORKER_OUTPUT)) return 0;
    atomic_fetch_and_explicit(&inbox->events, ~(uint32_t)KGW_WORKER_OUTPUT, memory_order_acq_rel);
    return 1;
}

uint8_t kgw_worker_upload_writable(uint64_t handle) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    uint32_t write = atomic_load_explicit(&inbox->upload_write, memory_order_relaxed);
    return write - atomic_load_explicit(&inbox->upload_read, memory_order_acquire) < KGW_WORKER_UPLOAD_CAPACITY;
}

int32_t kgw_worker_upload_send(uint64_t handle, kgw_slice data) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    if (!kgw_worker_upload_writable(handle)) return 0;
    uint32_t write = atomic_load_explicit(&inbox->upload_write, memory_order_relaxed);
    if (!kgw_worker_message_set(&inbox->upload[write % KGW_WORKER_UPLOAD_CAPACITY], data)) return -1;
    atomic_store_explicit(&inbox->upload_write, write + 1, memory_order_release);
    return 1;
}

int32_t kgw_worker_upload_recv(uint64_t handle, k_rref out) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    uint32_t read = atomic_load_explicit(&inbox->upload_read, memory_order_relaxed);
    if (read == atomic_load_explicit(&inbox->upload_write, memory_order_acquire)) return 0;
    kgw_worker_message_take(&inbox->upload[read % KGW_WORKER_UPLOAD_CAPACITY], out);
    atomic_store_explicit(&inbox->upload_read, read + 1, memory_order_release);
    return 1;
}

int32_t kgw_worker_inbox_send_output(uint64_t handle, kgw_slice data, int64_t wakeup) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    if (data.len <= 0 || data.len > KGW_WORKER_OUTPUT_LIMIT) return -1;
    uint32_t write = atomic_load_explicit(&inbox->output_write, memory_order_relaxed);
    uint32_t read = atomic_load_explicit(&inbox->output_read, memory_order_acquire);
    if (write - read >= KGW_WORKER_OUTPUT_CAPACITY) return 0;

    struct kgw_worker_message *frame = &inbox->output[write % KGW_WORKER_OUTPUT_CAPACITY];
    if (!kgw_worker_message_set(frame, data)) return -1;
    atomic_store_explicit(&inbox->output_write, write + 1, memory_order_release);
    uint32_t previous = atomic_fetch_or_explicit(&inbox->events, KGW_WORKER_OUTPUT, memory_order_release);
    if (!(previous & KGW_WORKER_OUTPUT)) kgw_edge_wakeup_notify(wakeup);
    return 1;
}

int32_t kgw_worker_inbox_recv_output(uint64_t handle, k_rref out) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    // Read completion first so an empty queue after completion has no unseen frames.
    uint32_t events = atomic_load_explicit(&inbox->events, memory_order_acquire);
    uint32_t read = atomic_load_explicit(&inbox->output_read, memory_order_relaxed);
    if (read == atomic_load_explicit(&inbox->output_write, memory_order_acquire)) {
        return events & KGW_WORKER_COMPLETING ? -1 : 0;
    }
    kgw_worker_message_take(&inbox->output[read % KGW_WORKER_OUTPUT_CAPACITY], out);
    atomic_store_explicit(&inbox->output_read, read + 1, memory_order_release);
    return 1;
}

void kgw_worker_inbox_notify_completion(uint64_t handle, int64_t wakeup) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    atomic_fetch_or_explicit(&inbox->events, KGW_WORKER_OUTPUT | KGW_WORKER_COMPLETING, memory_order_release);
    kgw_edge_wakeup_notify(wakeup);
    // The caller can reuse the worker or reclaim its wakeup descriptor after this store.
    atomic_fetch_or_explicit(&inbox->events, KGW_WORKER_COMPLETE, memory_order_release);
}

void kgw_worker_inbox_grant_credit(uint64_t handle, int64_t credit) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    atomic_fetch_add_explicit(&inbox->returned_credit, credit, memory_order_release);
}

int64_t kgw_worker_inbox_take_credit(uint64_t handle) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    if (atomic_load_explicit(&inbox->events, memory_order_acquire) & KGW_WORKER_INPUT_CLOSED) return -1;
    if (atomic_load_explicit(&inbox->returned_credit, memory_order_relaxed) == 0) return 0;
    return atomic_exchange_explicit(&inbox->returned_credit, 0, memory_order_acquire);
}

uint8_t kgw_worker_inbox_send_result(uint64_t handle, kgw_slice data) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    if (inbox->result.length != 0) return 0;
    return kgw_worker_message_set(&inbox->result, data);
}

uint8_t kgw_worker_inbox_take_result(uint64_t handle, k_rref out) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    if (!(atomic_load_explicit(&inbox->events, memory_order_acquire) & KGW_WORKER_COMPLETE) ||
        inbox->result.length == 0) return 0;
    kgw_worker_message_take(&inbox->result, out);
    return 1;
}

void kgw_worker_inbox_close_input(uint64_t handle) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    atomic_fetch_or_explicit(&inbox->events, KGW_WORKER_INPUT_CLOSED, memory_order_release);
}

void kgw_worker_inbox_close(uint64_t handle) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    pthread_mutex_lock(&inbox->lock);
    inbox->closed = 1;
    pthread_cond_signal(&inbox->ready);
    pthread_mutex_unlock(&inbox->lock);
}

void kgw_worker_inbox_free(uint64_t handle) {
    struct kgw_worker_inbox *inbox = (void *)(uintptr_t)handle;
    kgw_worker_clear_output(inbox);
    kgw_worker_message_clear(&inbox->result);
    pthread_cond_destroy(&inbox->ready);
    pthread_mutex_destroy(&inbox->lock);
    free(inbox->data);
    free(inbox);
}

static pthread_mutex_t kgw_edge_parking_mutex = PTHREAD_MUTEX_INITIALIZER;

void kgw_edge_parking_lock(void) { pthread_mutex_lock(&kgw_edge_parking_mutex); }
void kgw_edge_parking_unlock(void) { pthread_mutex_unlock(&kgw_edge_parking_mutex); }

#define KGW_UPSTREAM_CACHE_SHARDS 16

struct kgw_upstream_cache_entry {
    int64_t revision, service, socket, stored_us;
    uint64_t url_hash, ssl, ctx;
};

struct kgw_upstream_cache_shard {
    pthread_mutex_t lock;
    int count, capacity;
    struct kgw_upstream_cache_entry *entries;
};

struct kgw_upstream_cache {
    struct kgw_upstream_cache_shard shards[KGW_UPSTREAM_CACHE_SHARDS];
};

static inline int kgw_upstream_cache_shard_index(uint64_t url_hash) {
    return (int)((url_hash ^ (url_hash >> 16)) & (KGW_UPSTREAM_CACHE_SHARDS - 1));
}

uint64_t kgw_upstream_cache_new(int32_t capacity) {
    if (capacity < 1 || capacity > 4096) return 0;
    struct kgw_upstream_cache *cache = calloc(1, sizeof(*cache));
    if (!cache) return 0;
    int shard_cap = (capacity + KGW_UPSTREAM_CACHE_SHARDS - 1) / KGW_UPSTREAM_CACHE_SHARDS;
    if (shard_cap < 4) shard_cap = 4;
    for (int s = 0; s < KGW_UPSTREAM_CACHE_SHARDS; ++s) {
        if (pthread_mutex_init(&cache->shards[s].lock, NULL)) {
            for (int j = 0; j < s; ++j) {
                pthread_mutex_destroy(&cache->shards[j].lock);
                free(cache->shards[j].entries);
            }
            free(cache);
            return 0;
        }
        cache->shards[s].entries = calloc((size_t)shard_cap, sizeof(struct kgw_upstream_cache_entry));
        if (!cache->shards[s].entries) {
            pthread_mutex_destroy(&cache->shards[s].lock);
            for (int j = 0; j < s; ++j) {
                pthread_mutex_destroy(&cache->shards[j].lock);
                free(cache->shards[j].entries);
            }
            free(cache);
            return 0;
        }
        cache->shards[s].capacity = shard_cap;
    }
    return (uint64_t)(uintptr_t)cache;
}

static struct kgw_upstream_cache_entry kgw_upstream_cache_remove(struct kgw_upstream_cache_shard *shard, int index) {
    struct kgw_upstream_cache_entry entry = shard->entries[index];
    --shard->count;
    shard->entries[index] = shard->entries[shard->count];
    return entry;
}

static void kgw_upstream_cache_close(struct kgw_upstream_cache_entry entry) {
    // Cached TLS sessions have no work in flight. Release them without blocking on SSL_shutdown.
    kgw_tls_discard(entry.ssl);
    if (entry.socket > 0) kgw_sock_close(kgw_handle_to_sock(entry.socket));
    kgw_tls_ctx_free(entry.ctx);
}

uint8_t kgw_upstream_cache_take(uint64_t handle, int64_t revision, int64_t service, uint64_t url_hash, int64_t now,
                                int64_t *socket, uint64_t *ssl, uint64_t *ctx) {
    struct kgw_upstream_cache *cache = (void *)(uintptr_t)handle;
    struct kgw_upstream_cache_shard *shard = &cache->shards[kgw_upstream_cache_shard_index(url_hash)];
    pthread_mutex_lock(&shard->lock);
    for (int i = shard->count - 1; i >= 0; --i) {
        struct kgw_upstream_cache_entry entry = shard->entries[i];
        if (now - entry.stored_us > 30000000) {
            kgw_upstream_cache_close(kgw_upstream_cache_remove(shard, i));
            continue;
        }
        if (entry.revision == revision && entry.service == service && entry.url_hash == url_hash) {
            kgw_upstream_cache_remove(shard, i);
            pthread_mutex_unlock(&shard->lock);
            *socket = entry.socket;
            *ssl = entry.ssl;
            *ctx = entry.ctx;
            return 1;
        }
    }
    pthread_mutex_unlock(&shard->lock);
    return 0;
}

void kgw_upstream_cache_put(uint64_t handle, int64_t revision, int64_t service, uint64_t url_hash,
                            int64_t socket, uint64_t ssl, uint64_t ctx, int64_t now) {
    struct kgw_upstream_cache *cache = (void *)(uintptr_t)handle;
    struct kgw_upstream_cache_shard *shard = &cache->shards[kgw_upstream_cache_shard_index(url_hash)];
    pthread_mutex_lock(&shard->lock);
    if (shard->count >= shard->capacity) {
        int oldest = 0;
        for (int i = 1; i < shard->count; ++i) {
            if (shard->entries[i].stored_us < shard->entries[oldest].stored_us) oldest = i;
        }
        kgw_upstream_cache_close(kgw_upstream_cache_remove(shard, oldest));
    }
    shard->entries[shard->count++] = (struct kgw_upstream_cache_entry){revision, service, socket, now, url_hash, ssl, ctx};
    pthread_mutex_unlock(&shard->lock);
}

static void kgw_upstream_cache_sweep(uint64_t handle, int64_t revision, int64_t cutoff_us, int by_age) {
    struct kgw_upstream_cache *cache = (void *)(uintptr_t)handle;
    for (int s = 0; s < KGW_UPSTREAM_CACHE_SHARDS; ++s) {
        struct kgw_upstream_cache_shard *shard = &cache->shards[s];
        pthread_mutex_lock(&shard->lock);
        for (int i = shard->count - 1; i >= 0; --i) {
            if (by_age ? shard->entries[i].stored_us < cutoff_us
                       : (revision < 0 || shard->entries[i].revision == revision)) {
                kgw_upstream_cache_close(kgw_upstream_cache_remove(shard, i));
            }
        }
        pthread_mutex_unlock(&shard->lock);
    }
}

void kgw_upstream_cache_remove_before(uint64_t handle, int64_t cutoff_us) {
    kgw_upstream_cache_sweep(handle, 0, cutoff_us, 1);
}

void kgw_upstream_cache_purge(uint64_t handle, int64_t revision) {
    kgw_upstream_cache_sweep(handle, revision, 0, 0);
}

void kgw_upstream_cache_free(uint64_t handle) {
    struct kgw_upstream_cache *cache = (void *)(uintptr_t)handle;
    if (!cache) return;
    kgw_upstream_cache_purge(handle, -1);
    for (int s = 0; s < KGW_UPSTREAM_CACHE_SHARDS; ++s) {
        pthread_mutex_destroy(&cache->shards[s].lock);
        free(cache->shards[s].entries);
    }
    free(cache);
}

int64_t kgw_udp_recvfrom(
    int64_t handle,
    k_rref out_data,
    int64_t max_bytes,
    k_rref out_peer_ip,
    int32_t *out_peer_port
) {
    if (handle <= 0 || max_bytes <= 0) return -1;
    kgw_sock_t fd = kgw_handle_to_sock(handle);
    size_t cap = (max_bytes > 65535) ? 65535u : (size_t)max_bytes;
    uint8_t buf[65535];

    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    ssize_t n = recvfrom(fd, (char *)buf, (int)cap, MSG_DONTWAIT, (struct sockaddr *)&ss, &slen);
    if (n < 0) {
        int saved = kgw_sock_errno();
        if (kgw_sock_is_wouldblock(saved) || kgw_sock_is_eintr(saved)) return -2;
        kgw_set_error(strerror(errno));
        return -1;
    }
    if (n > 0) {
        k_bld_append(out_data, buf, (int64_t)n);
    }

    char ip[INET6_ADDRSTRLEN];
    int32_t pport = 0;
    const void *addr = NULL;
    if (ss.ss_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
        addr = &sin->sin_addr;
        pport = (int32_t)ntohs(sin->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
        addr = &sin6->sin6_addr;
        pport = (int32_t)ntohs(sin6->sin6_port);
    }
    if (addr && inet_ntop(ss.ss_family, addr, ip, sizeof(ip))) {
        k_bld_append(out_peer_ip, ip, (int64_t)strlen(ip));
    }
    if (out_peer_port) *out_peer_port = pport;
    return (int64_t)n;
}

int64_t kgw_udp_recv(int64_t handle, k_rref out_data) {
    if (handle <= 0) return -1;
    uint8_t buf[65535];
    ssize_t n = recv(kgw_handle_to_sock(handle), (char *)buf, (int)sizeof(buf), MSG_DONTWAIT);
    if (n > 0) k_bld_append(out_data, buf, (int64_t)n);
    if (n < 0) {
        int err = kgw_sock_errno();
        if (kgw_sock_is_wouldblock(err) || kgw_sock_is_eintr(err)) return -2;
    }
    return (int64_t)n;
}

int64_t kgw_udp_send(int64_t handle, kgw_slice data) {
    if (handle <= 0 || data.len < 0) return -1;
    const char *ptr = data.data ? (const char *)data.data : "";
    return (int64_t)send(kgw_handle_to_sock(handle), ptr, (int)data.len, 0);
}

int64_t kgw_udp_sendto(int64_t handle, kgw_slice host, int32_t port, kgw_slice data) {
    if (handle <= 0 || data.len < 0) return -1;
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    if (!kgw_udp_resolve(host, port, &ss, &slen)) return -1;
    kgw_sock_t fd = kgw_handle_to_sock(handle);
    const char *ptr = data.data ? (const char *)data.data : "";
    ssize_t sent = sendto(fd, ptr, (int)data.len, 0, (struct sockaddr *)&ss, (int)slen);
    if (sent < 0) {
        kgw_set_error(strerror(errno));
        return -1;
    }
    return (int64_t)sent;
}

void kgw_udp_close(int64_t handle) {
    if (handle > 0) {
        kgw_sock_close(kgw_handle_to_sock(handle));
    }
}

#define KGW_UDP_BATCH_MAX 64
#define KGW_UDP_PKT_CAP 65536
#define KGW_UDP_BIN_KEY_LEN 19

typedef struct {
    uint8_t *bufs;
    struct sockaddr_storage addrs[KGW_UDP_BATCH_MAX];
    int32_t lens[KGW_UDP_BATCH_MAX];
    int32_t count;
#ifdef __linux__
    int32_t msgs_dirty_rx;
    int32_t msgs_dirty_reply;
    struct mmsghdr msgs[KGW_UDP_BATCH_MAX];
    struct iovec iovs[KGW_UDP_BATCH_MAX];
#endif
} kgw_udp_batch;

static int kgw_udp_sockaddr_to_key(const struct sockaddr_storage *ss, uint8_t key[KGW_UDP_BIN_KEY_LEN]) {
    memset(key, 0, KGW_UDP_BIN_KEY_LEN);
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        key[0] = 4;
        memcpy(key + 1, &sin->sin_addr, 4);
        memcpy(key + 17, &sin->sin_port, 2);
        return 1;
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        key[0] = 6;
        memcpy(key + 1, &sin6->sin6_addr, 16);
        memcpy(key + 17, &sin6->sin6_port, 2);
        return 1;
    }
    return 0;
}

static int kgw_udp_key_to_sockaddr(const uint8_t *key, int64_t len, struct sockaddr_storage *ss, socklen_t *slen) {
    if (!key || len != KGW_UDP_BIN_KEY_LEN) return 0;
    memset(ss, 0, sizeof(*ss));
    if (key[0] == 4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_addr, key + 1, 4);
        memcpy(&sin->sin_port, key + 17, 2);
        *slen = (socklen_t)sizeof(*sin);
        return 1;
    }
    if (key[0] == 6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, key + 1, 16);
        memcpy(&sin6->sin6_port, key + 17, 2);
        *slen = (socklen_t)sizeof(*sin6);
        return 1;
    }
    return 0;
}

uint64_t kgw_udp_batch_new(void) {
    kgw_udp_batch *b = calloc(1, sizeof(*b));
    if (!b) return 0;
    b->bufs = malloc((size_t)KGW_UDP_BATCH_MAX * KGW_UDP_PKT_CAP);
    if (!b->bufs) {
        free(b);
        return 0;
    }
#ifdef __linux__
    b->msgs_dirty_rx = KGW_UDP_BATCH_MAX;
    b->msgs_dirty_reply = KGW_UDP_BATCH_MAX;
    for (int i = 0; i < KGW_UDP_BATCH_MAX; i++) {
        b->iovs[i].iov_base = b->bufs + (size_t)i * KGW_UDP_PKT_CAP;
        b->iovs[i].iov_len = KGW_UDP_PKT_CAP;
        b->msgs[i].msg_hdr.msg_iov = &b->iovs[i];
        b->msgs[i].msg_hdr.msg_iovlen = 1;
    }
#endif
    return (uint64_t)(uintptr_t)b;
}

void kgw_udp_batch_free(uint64_t handle) {
    kgw_udp_batch *b = (kgw_udp_batch *)(uintptr_t)handle;
    if (!b) return;
    free(b->bufs);
    free(b);
}

int32_t kgw_udp_batch_recv(uint64_t batch_handle, int64_t listener_handle) {
    if (!batch_handle || listener_handle <= 0) return -1;
    kgw_udp_batch *b = (kgw_udp_batch *)(uintptr_t)batch_handle;
    kgw_sock_t fd = kgw_handle_to_sock(listener_handle);
    b->count = 0;
#ifdef __linux__
    int reset_n = b->msgs_dirty_rx > KGW_UDP_BATCH_MAX ? KGW_UDP_BATCH_MAX : b->msgs_dirty_rx;
    for (int i = 0; i < reset_n; i++) {
        b->iovs[i].iov_len = KGW_UDP_PKT_CAP;
        b->msgs[i].msg_hdr.msg_name = &b->addrs[i];
        b->msgs[i].msg_hdr.msg_namelen = sizeof(b->addrs[i]);
        b->msgs[i].msg_hdr.msg_control = NULL;
        b->msgs[i].msg_hdr.msg_controllen = 0;
        b->msgs[i].msg_hdr.msg_flags = 0;
        b->msgs[i].msg_len = 0;
    }
    if (reset_n > b->msgs_dirty_reply) b->msgs_dirty_reply = reset_n;
    int n;
    do {
        n = recvmmsg(fd, b->msgs, KGW_UDP_BATCH_MAX, MSG_DONTWAIT, NULL);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        b->msgs_dirty_rx = 0;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    b->msgs_dirty_rx = n;
    if (n > b->msgs_dirty_reply) b->msgs_dirty_reply = n;
    for (int i = 0; i < n; i++) {
        b->lens[i] = (int32_t)b->msgs[i].msg_len;
    }
    b->count = n;
    return n;
#else
    int n = 0;
    while (n < KGW_UDP_BATCH_MAX) {
        socklen_t slen = sizeof(b->addrs[n]);
        ssize_t r = recvfrom(fd, (char *)(b->bufs + (size_t)n * KGW_UDP_PKT_CAP), KGW_UDP_PKT_CAP, MSG_DONTWAIT,
                             (struct sockaddr *)&b->addrs[n], &slen);
        if (r < 0) {
            int err = kgw_sock_errno();
            if (kgw_sock_is_eintr(err)) continue;
            if (kgw_sock_is_wouldblock(err) || n > 0) break;
            return -1;
        }
        b->lens[n] = (int32_t)r;
        n++;
    }
    b->count = n;
    return n;
#endif
}

uint8_t kgw_udp_batch_key(uint64_t batch_handle, int32_t idx, k_rref out_key) {
    if (!batch_handle) return 0;
    kgw_udp_batch *b = (kgw_udp_batch *)(uintptr_t)batch_handle;
    if (idx < 0 || idx >= b->count) return 0;
    uint8_t key[KGW_UDP_BIN_KEY_LEN];
    if (!kgw_udp_sockaddr_to_key(&b->addrs[idx], key)) return 0;
    k_bld_append(out_key, key, KGW_UDP_BIN_KEY_LEN);
    return 1;
}

int32_t kgw_udp_batch_send(uint64_t batch_handle, int32_t idx, int64_t upstream_handle) {
    if (!batch_handle || upstream_handle <= 0) return -1;
    kgw_udp_batch *b = (kgw_udp_batch *)(uintptr_t)batch_handle;
    if (idx < 0 || idx >= b->count) return -1;
    kgw_sock_t fd = kgw_handle_to_sock(upstream_handle);
    int sflags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    sflags |= MSG_NOSIGNAL;
#endif
    ssize_t s;
    do {
        s = send(fd, (const char *)(b->bufs + (size_t)idx * KGW_UDP_PKT_CAP), (int)b->lens[idx], sflags);
    } while (s < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
    if (s < 0) {
        if (kgw_sock_is_wouldblock(kgw_sock_errno())) return 0;
        return -1;
    }
    return 1;
}

int32_t kgw_udp_relay_reply_batch(uint64_t batch_handle, int64_t listener_handle, int64_t upstream_handle, kgw_slice key) {
    if (!batch_handle || listener_handle <= 0 || upstream_handle <= 0) return -1;
    struct sockaddr_storage dst_ss;
    socklen_t dst_len = 0;
    if (!kgw_udp_key_to_sockaddr(key.data, key.len, &dst_ss, &dst_len)) return -1;
    kgw_udp_batch *b = (kgw_udp_batch *)(uintptr_t)batch_handle;
    kgw_sock_t lfd = kgw_handle_to_sock(listener_handle);
    kgw_sock_t ufd = kgw_handle_to_sock(upstream_handle);
    int sflags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    sflags |= MSG_NOSIGNAL;
#endif
    int32_t total = 0;
#ifdef __linux__
    for (int round = 0; round < 2; round++) {
        int reset_n = b->msgs_dirty_reply > KGW_UDP_BATCH_MAX ? KGW_UDP_BATCH_MAX : b->msgs_dirty_reply;
        for (int i = 0; i < reset_n; i++) {
            b->iovs[i].iov_len = KGW_UDP_PKT_CAP;
            b->msgs[i].msg_hdr.msg_name = NULL;
            b->msgs[i].msg_hdr.msg_namelen = 0;
            b->msgs[i].msg_hdr.msg_control = NULL;
            b->msgs[i].msg_hdr.msg_controllen = 0;
            b->msgs[i].msg_hdr.msg_flags = 0;
            b->msgs[i].msg_len = 0;
        }
        if (reset_n > b->msgs_dirty_rx) b->msgs_dirty_rx = reset_n;
        int n;
        do {
            n = recvmmsg(ufd, b->msgs, KGW_UDP_BATCH_MAX, MSG_DONTWAIT, NULL);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            b->msgs_dirty_reply = 0;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            return total > 0 ? total : -1;
        }
        b->msgs_dirty_reply = n;
        if (n > b->msgs_dirty_rx) b->msgs_dirty_rx = n;
        if (n == 0) break;
        for (int i = 0; i < n; i++) {
            b->iovs[i].iov_len = b->msgs[i].msg_len;
            b->msgs[i].msg_hdr.msg_name = &dst_ss;
            b->msgs[i].msg_hdr.msg_namelen = dst_len;
            b->msgs[i].msg_hdr.msg_control = NULL;
            b->msgs[i].msg_hdr.msg_controllen = 0;
            b->msgs[i].msg_hdr.msg_flags = 0;
        }
        int sent;
        do {
            sent = sendmmsg(lfd, b->msgs, (unsigned int)n, sflags);
        } while (sent < 0 && errno == EINTR);
        if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            return -1;
        }
        total += sent;
        if (n < KGW_UDP_BATCH_MAX) break;
    }
    return total;
#else
    for (int i = 0; i < KGW_UDP_BATCH_MAX; i++) {
        ssize_t r;
        do {
            r = recv(ufd, (char *)b->bufs, KGW_UDP_PKT_CAP, MSG_DONTWAIT);
        } while (r < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
        if (r < 0) {
            if (kgw_sock_is_wouldblock(kgw_sock_errno())) break;
            return total > 0 ? total : -1;
        }
        ssize_t s;
        do {
            s = sendto(lfd, (const char *)b->bufs, (int)r, sflags, (struct sockaddr *)&dst_ss, (int)dst_len);
        } while (s < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
        if (s < 0) {
            if (kgw_sock_is_wouldblock(kgw_sock_errno())) break;
            return -1;
        }
        total++;
    }
    return total;
#endif
}

// One writer per gateway. Workers only copy the snapshot when the revision changes.
typedef struct {
    pthread_mutex_t lock;
    _Atomic int64_t revision;
    uint8_t *data;
    int64_t len;
} kgw_policy_store;

uint64_t kgw_policy_open(void) {
    kgw_policy_store *s = calloc(1, sizeof(*s));
    if (!s) return 0;
    if (pthread_mutex_init(&s->lock, NULL)) { free(s); return 0; }
    atomic_init(&s->revision, -1);
    return (uint64_t)(uintptr_t)s;
}

void kgw_policy_close(uint64_t handle) {
    kgw_policy_store *s = (kgw_policy_store *)(uintptr_t)handle;
    if (!s) return;
    pthread_mutex_destroy(&s->lock);
    free(s->data);
    free(s);
}

uint8_t kgw_policy_publish(uint64_t handle, int64_t revision, kgw_slice json) {
    kgw_policy_store *s = (kgw_policy_store *)(uintptr_t)handle;
    if (!s || revision < 0 || json.len <= 0) return 0;
    uint8_t *copy = malloc((size_t)json.len);
    if (!copy) return 0;
    memcpy(copy, json.data, (size_t)json.len);
    pthread_mutex_lock(&s->lock);
    if (revision <= atomic_load(&s->revision)) {
        pthread_mutex_unlock(&s->lock);
        free(copy);
        return 0;
    }
    free(s->data);
    s->data = copy;
    s->len = json.len;
    atomic_store(&s->revision, revision);
    pthread_mutex_unlock(&s->lock);
    return 1;
}

int64_t kgw_policy_revision(uint64_t handle) {
    kgw_policy_store *s = (kgw_policy_store *)(uintptr_t)handle;
    return atomic_load(&s->revision);
}

int64_t kgw_policy_read(uint64_t handle, k_rref out) {
    kgw_policy_store *s = (kgw_policy_store *)(uintptr_t)handle;
    pthread_mutex_lock(&s->lock);
    int64_t revision = atomic_load(&s->revision);
    k_bld_append(out, s->data, s->len);
    pthread_mutex_unlock(&s->lock);
    return revision;
}

int64_t kgw_available_cpus(void) {
#ifdef _WIN32
    DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    return n > 0 ? (int64_t)n : 4;
#elif defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) == 0) {
        int count = CPU_COUNT(&set);
        if (count > 0) return (int64_t)count;
    }
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int64_t)n : 4;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int64_t)n : 4;
#endif
}

enum { KGW_EDGE_STATS_LEN = 21 };

typedef struct {
    _Atomic int64_t counters[KGW_EDGE_STATS_LEN];
} kgw_edge_stats;

uint64_t kgw_edge_stats_new(void) {
    kgw_edge_stats *s = calloc(1, sizeof(*s));
    if (!s) return 0;
    for (int i = 0; i < KGW_EDGE_STATS_LEN; i++) atomic_init(&s->counters[i], 0);
    return (uint64_t)(uintptr_t)s;
}

void kgw_edge_stats_free(uint64_t handle) {
    kgw_edge_stats *s = (kgw_edge_stats *)(uintptr_t)handle;
    free(s);
}

void kgw_edge_stats_add(uint64_t handle, kgw_socket_handles deltas) {
    kgw_edge_stats *s = (kgw_edge_stats *)(uintptr_t)handle;
    if (!s || !deltas.data) return;
    int64_t n = deltas.len < KGW_EDGE_STATS_LEN ? deltas.len : KGW_EDGE_STATS_LEN;
    for (int64_t i = 0; i < n; i++) {
        int64_t v = deltas.data[i];
        if (v != 0) atomic_fetch_add_explicit(&s->counters[i], v, memory_order_relaxed);
    }
}

void kgw_edge_stats_drain(uint64_t handle, kgw_i64_mut out) {
    kgw_edge_stats *s = (kgw_edge_stats *)(uintptr_t)handle;
    if (!s || !out.data) return;
    int64_t n = out.len < KGW_EDGE_STATS_LEN ? out.len : KGW_EDGE_STATS_LEN;
    for (int64_t i = 0; i < n; i++) {
        out.data[i] = atomic_exchange_explicit(&s->counters[i], 0, memory_order_relaxed);
    }
}

uint64_t kgw_raw_buf_new(int64_t size) {
    if (size <= 0 || size > 4 * 1024 * 1024) return 0;
    void *p = malloc((size_t)size);
    return (uint64_t)(uintptr_t)p;
}

void kgw_raw_buf_free(uint64_t handle) {
    free((void *)(uintptr_t)handle);
}

int32_t kgw_tcp_forward_chunk(int64_t src_handle, int64_t dst_handle, uint64_t buf_handle, int64_t max_bytes, k_rref overflow, int32_t *out_written) {
    if (out_written) *out_written = 0;
    if (src_handle <= 0 || dst_handle <= 0 || !buf_handle || max_bytes <= 0) return -1;
    kgw_sock_t src = kgw_handle_to_sock(src_handle);
    kgw_sock_t dst = kgw_handle_to_sock(dst_handle);
    uint8_t *buf = (uint8_t *)(uintptr_t)buf_handle;
    int want = max_bytes > 0x7fffffffLL ? 0x7fffffff : (int)max_bytes;
    ssize_t n;
    do {
        n = recv(src, (char *)buf, want, MSG_DONTWAIT);
    } while (n < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
    if (n < 0) {
        if (kgw_sock_is_wouldblock(kgw_sock_errno())) return 0;
        return -1;
    }
    if (n == 0) return -2;
    int sflags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    sflags |= MSG_NOSIGNAL;
#endif
    ssize_t sent;
    do {
        sent = send(dst, (const char *)buf, (int)n, sflags);
    } while (sent < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
    if (sent < 0) {
        if (kgw_sock_is_wouldblock(kgw_sock_errno())) {
            sent = 0;
        } else {
            return -1;
        }
    }
    if (out_written) *out_written = (int32_t)n;
    if (sent < n) {
        k_bld_append(overflow, buf + sent, (int64_t)(n - sent));
        return 2;
    }
    return 1;
}

uint8_t kgw_splice_pipe_open(int64_t *r_handle, int64_t *w_handle) {
    if (!r_handle || !w_handle) return 0;
    *r_handle = 0;
    *w_handle = 0;
#ifdef __linux__
    int ends[2];
    if (pipe2(ends, O_NONBLOCK | O_CLOEXEC) < 0) return 0;
#ifdef F_SETPIPE_SZ
    if (fcntl(ends[0], F_SETPIPE_SZ, 262144) < 0) {
        if (fcntl(ends[0], F_SETPIPE_SZ, 131072) < 0) {
            (void)fcntl(ends[0], F_SETPIPE_SZ, 65536);
        }
    }
#endif
    *r_handle = (int64_t)ends[0] + 1;
    *w_handle = (int64_t)ends[1] + 1;
    return 1;
#else
    return 0;
#endif
}

int32_t kgw_tcp_splice_chunk(int64_t src_handle, int64_t dst_handle, int64_t pipe_r, int64_t pipe_w,
                             uint64_t buf_handle, int64_t max_bytes, k_rref overflow, int32_t *out_written) {
#ifdef __linux__
    if (out_written) *out_written = 0;
    if (src_handle <= 0 || dst_handle <= 0 || pipe_r <= 0 || pipe_w <= 0 || !buf_handle || max_bytes <= 0) {
        return kgw_tcp_forward_chunk(src_handle, dst_handle, buf_handle, max_bytes, overflow, out_written);
    }
    int src = (int)(src_handle - 1);
    int dst = (int)(dst_handle - 1);
    int pr = (int)(pipe_r - 1);
    int pw = (int)(pipe_w - 1);
    uint8_t *buf = (uint8_t *)(uintptr_t)buf_handle;
    int64_t total_moved = 0;
    int64_t budget = max_bytes > 262144 ? 262144 : max_bytes;
    for (int iter = 0; iter < 8 && total_moved < budget; iter++) {
        int64_t chunk_cap = budget - total_moved;
        if (chunk_cap > 131072) chunk_cap = 131072;
        ssize_t n;
        do {
            n = splice(src, NULL, pw, NULL, (size_t)chunk_cap, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (out_written) *out_written = (int32_t)total_moved;
                return total_moved > 0 ? 1 : 0;
            }
            return total_moved > 0 ? 1 : -1;
        }
        if (n == 0) {
            if (out_written) *out_written = (int32_t)total_moved;
            return total_moved > 0 ? 1 : -2;
        }
        total_moved += n;
        ssize_t rem = n;
        int dst_err = 0;
        while (rem > 0) {
            ssize_t s;
            do {
                s = splice(pr, NULL, dst, NULL, (size_t)rem, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            } while (s < 0 && errno == EINTR);
            if (s > 0) {
                rem -= s;
                continue;
            }
            if (s < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            }
            dst_err = 1;
            break;
        }
        if (rem > 0) {
            /* Always drain the shared worker pipe completely before returning. */
            ssize_t drained = 0;
            while (drained < rem) {
                ssize_t r;
                do {
                    r = read(pr, buf + drained, (size_t)(rem - drained));
                } while (r < 0 && errno == EINTR);
                if (r <= 0) break;
                drained += r;
            }
            if (dst_err) return -1;
            if (out_written) *out_written = (int32_t)total_moved;
            if (drained > 0) k_bld_append(overflow, buf, (int64_t)drained);
            return 2;
        }
    }
    if (out_written) *out_written = (int32_t)total_moved;
    return total_moved > 0 ? 1 : 0;
#else
    (void)pipe_r;
    (void)pipe_w;
    return kgw_tcp_forward_chunk(src_handle, dst_handle, buf_handle, max_bytes, overflow, out_written);
#endif
}

int64_t kgw_epoll_new(void) {
#ifdef __linux__
    int fd = epoll_create1(EPOLL_CLOEXEC);
    return fd >= 0 ? (int64_t)fd + 1 : 0;
#else
    return 0;
#endif
}

void kgw_epoll_close(int64_t ep_handle) {
#ifdef __linux__
    if (ep_handle > 0) close((int)(ep_handle - 1));
#else
    (void)ep_handle;
#endif
}

uint8_t kgw_epoll_ctl(int64_t ep_handle, int32_t op, int64_t fd_handle, uint32_t events, int64_t data) {
#ifdef __linux__
    if (ep_handle <= 0 || fd_handle <= 0) return 0;
    int ep = (int)(ep_handle - 1);
    int fd = (int)(fd_handle - 1);
    int eop = op == 1 ? EPOLL_CTL_ADD : op == 2 ? EPOLL_CTL_MOD : EPOLL_CTL_DEL;
    struct epoll_event ev;
    ev.events = 0;
    if (events & 1u) ev.events |= EPOLLIN;
    if (events & 2u) ev.events |= EPOLLOUT;
    if (events & 4u) ev.events |= EPOLLRDHUP;
    ev.data.u64 = (uint64_t)data;
    return epoll_ctl(ep, eop, fd, eop == EPOLL_CTL_DEL ? NULL : &ev) == 0 ? 1 : 0;
#else
    (void)ep_handle; (void)op; (void)fd_handle; (void)events; (void)data;
    return 0;
#endif
}

int32_t kgw_epoll_wait(int64_t ep_handle, kgw_i64_mut out_data, kgw_socket_events out_events, int32_t timeout_ms) {
#ifdef __linux__
    if (ep_handle <= 0 || out_data.len <= 0 || out_data.len != out_events.len) return -1;
    int cap = out_data.len > 256 ? 256 : (int)out_data.len;
    struct epoll_event evs[256];
    int n = epoll_wait((int)(ep_handle - 1), evs, cap, timeout_ms);
    if (n < 0) return errno == EINTR ? 0 : -1;
    for (int i = 0; i < n; i++) {
        out_data.data[i] = (int64_t)evs[i].data.u64;
        uint8_t mask = 0;
        if (evs[i].events & (EPOLLIN | EPOLLERR | EPOLLHUP)) mask |= 1u;
        if (evs[i].events & EPOLLOUT) mask |= 2u;
        if (evs[i].events & (EPOLLRDHUP | EPOLLERR | EPOLLHUP)) mask |= 4u;
        out_events.data[i] = mask;
    }
    return n;
#else
    (void)ep_handle; (void)out_data; (void)out_events; (void)timeout_ms;
    return -1;
#endif
}

int32_t kgw_splice_flush(int64_t dst_handle, int64_t pipe_r, int64_t *pipe_pending, int32_t *out_sent) {
    if (out_sent) *out_sent = 0;
#ifdef __linux__
    if (dst_handle <= 0 || pipe_r <= 0 || !pipe_pending) return -1;
    int dst = (int)(dst_handle - 1);
    int pr = (int)(pipe_r - 1);
    int64_t total_sent = 0;
    while (*pipe_pending > 0) {
        ssize_t s;
        do {
            s = splice(pr, NULL, dst, NULL, (size_t)(*pipe_pending), SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        } while (s < 0 && errno == EINTR);
        if (s > 0) {
            *pipe_pending -= s;
            total_sent += s;
            continue;
        }
        if (s < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (out_sent) *out_sent = (int32_t)total_sent;
            return 0;
        }
        return -1;
    }
    if (out_sent) *out_sent = (int32_t)total_sent;
    return 1;
#else
    (void)dst_handle; (void)pipe_r; (void)pipe_pending;
    return -1;
#endif
}

int32_t kgw_splice_in_out(int64_t src_handle, int64_t dst_handle, int64_t pipe_r, int64_t pipe_w,
                          int64_t *pipe_pending, int64_t max_bytes, int32_t *out_moved) {
    if (out_moved) *out_moved = 0;
#ifdef __linux__
    if (src_handle <= 0 || dst_handle <= 0 || pipe_r <= 0 || pipe_w <= 0 || !pipe_pending || max_bytes <= 0) return -1;
    if (*pipe_pending > 0) {
        int32_t flushed = 0;
        int32_t fr = kgw_splice_flush(dst_handle, pipe_r, pipe_pending, &flushed);
        if (fr < 0) return -1;
        if (fr == 0) return 2;
    }
    int src = (int)(src_handle - 1);
    int dst = (int)(dst_handle - 1);
    int pr = (int)(pipe_r - 1);
    int pw = (int)(pipe_w - 1);
    int64_t total_moved = 0;
    int64_t budget = max_bytes > 262144 ? 262144 : max_bytes;
    for (int iter = 0; iter < 4 && total_moved < budget; iter++) {
        int64_t chunk_cap = budget - total_moved;
        if (chunk_cap > 262144) chunk_cap = 262144;
        ssize_t n;
        do {
            n = splice(src, NULL, pw, NULL, (size_t)chunk_cap, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (out_moved) *out_moved = (int32_t)total_moved;
                return total_moved > 0 ? 1 : 0;
            }
            if ((errno == EINVAL || errno == ENOSYS) && total_moved == 0) return -3;
            return total_moved > 0 ? 1 : -1;
        }
        if (n == 0) {
            if (out_moved) *out_moved = (int32_t)total_moved;
            return total_moved > 0 ? 1 : -2;
        }
        total_moved += n;
        int64_t rem = n;
        while (rem > 0) {
            ssize_t s;
            do {
                s = splice(pr, NULL, dst, NULL, (size_t)rem, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            } while (s < 0 && errno == EINTR);
            if (s > 0) {
                rem -= s;
                continue;
            }
            if (s < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                *pipe_pending = rem;
                if (out_moved) *out_moved = (int32_t)total_moved;
                return 2;
            }
            return -1;
        }
        if (n < chunk_cap) break;
    }
    if (out_moved) *out_moved = (int32_t)total_moved;
    return total_moved > 0 ? 1 : 0;
#else
    (void)src_handle; (void)dst_handle; (void)pipe_r; (void)pipe_w; (void)pipe_pending; (void)max_bytes;
    return -3;
#endif
}

typedef struct {
    _Atomic int64_t value;
} kgw_atomic_counter;

uint64_t kgw_counter_new(void) {
    kgw_atomic_counter *c = calloc(1, sizeof(*c));
    if (!c) return 0;
    atomic_init(&c->value, 0);
    return (uint64_t)(uintptr_t)c;
}

void kgw_counter_free(uint64_t handle) {
    free((void *)(uintptr_t)handle);
}

int64_t kgw_counter_add(uint64_t handle, int64_t delta) {
    kgw_atomic_counter *c = (kgw_atomic_counter *)(uintptr_t)handle;
    if (!c) return 0;
    return atomic_fetch_add_explicit(&c->value, delta, memory_order_relaxed) + delta;
}

int64_t kgw_counter_get(uint64_t handle) {
    kgw_atomic_counter *c = (kgw_atomic_counter *)(uintptr_t)handle;
    if (!c) return 0;
    return atomic_load_explicit(&c->value, memory_order_relaxed);
}

void kgw_raw_buf_slice(uint64_t handle, int64_t off, int64_t len, k_rref out) {
    if (!handle || off < 0 || len <= 0) return;
    const uint8_t *buf = (const uint8_t *)(uintptr_t)handle;
    k_bld_append(out, buf + off, len);
}

int32_t kgw_epoll_wait_fast(int64_t ep_handle, kgw_i64_mut out_data, kgw_socket_events out_events,
                            int32_t timeout_ms, int32_t spin_iters) {
#ifdef __linux__
    if (ep_handle <= 0 || out_data.len <= 0 || out_data.len != out_events.len) return -1;
    int cap = out_data.len > 256 ? 256 : (int)out_data.len;
    struct epoll_event evs[256];
    int ep = (int)(ep_handle - 1);
    int n = 0;
    if (spin_iters < 0) {
        int64_t coalesce_ns = (int64_t)(-spin_iters) * 1000LL;
        n = epoll_wait(ep, evs, cap, timeout_ms);
        if (n > 0 && n < 6) {
            int has_ctrl = 0;
            for (int i = 0; i < n; i++) {
                if ((int64_t)evs[i].data.u64 < 0) { has_ctrl = 1; break; }
            }
            if (!has_ctrl) {
                struct timespec ts0, ts1;
                clock_gettime(CLOCK_MONOTONIC, &ts0);
                int64_t start_ns = (int64_t)ts0.tv_sec * 1000000000LL + (int64_t)ts0.tv_nsec;
                int64_t mid_ns = start_ns + (coalesce_ns >> 1);
                int64_t end_ns = start_ns + coalesce_ns;
                int checked_mid = 0;
                for (;;) {
                    for (int p = 0; p < 128; p++) {
#if defined(__aarch64__)
                        __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__)
                        __asm__ __volatile__("pause" ::: "memory");
#endif
                    }
                    clock_gettime(CLOCK_MONOTONIC, &ts1);
                    int64_t now_ns = (int64_t)ts1.tv_sec * 1000000000LL + (int64_t)ts1.tv_nsec;
                    if (!checked_mid && now_ns >= mid_ns) {
                        checked_mid = 1;
                        int m = epoll_wait(ep, evs, cap, 0);
                        if (m >= 6) { n = m; break; }
                        if (m > n) n = m;
                    }
                    if (now_ns >= end_ns) {
                        int m = epoll_wait(ep, evs, cap, 0);
                        if (m > 0) n = m;
                        break;
                    }
                }
            }
        }
    } else {
        for (int s = 0; s < spin_iters; s++) {
            n = epoll_wait(ep, evs, cap, 0);
            if (n != 0) break;
            for (int p = 0; p < 16; p++) {
#if defined(__aarch64__)
                __asm__ __volatile__("yield" ::: "memory");
#elif defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }
        if (n == 0) {
            n = epoll_wait(ep, evs, cap, timeout_ms);
        }
    }
    if (n < 0) return errno == EINTR ? 0 : -1;
    for (int i = 0; i < n; i++) {
        out_data.data[i] = (int64_t)evs[i].data.u64;
        uint8_t mask = 0;
        if (evs[i].events & (EPOLLIN | EPOLLERR | EPOLLHUP)) mask |= 1u;
        if (evs[i].events & EPOLLOUT) mask |= 2u;
        if (evs[i].events & (EPOLLRDHUP | EPOLLERR | EPOLLHUP)) mask |= 4u;
        out_events.data[i] = mask;
    }
    return n;
#else
    (void)spin_iters;
    return kgw_epoll_wait(ep_handle, out_data, out_events, timeout_ms);
#endif
}

static inline void kgw_tunnel_forward_one(int32_t i, kgw_socket_handles src_fds, kgw_socket_handles dst_fds,
                                          uint8_t *base, uint8_t *fast_buf, int sflags,
                                          kgw_socket_events out_rc, kgw_i64_mut out_lens) {
    int64_t sh = src_fds.data[i];
    int64_t dh = dst_fds.data[i];
    if (sh <= 0 || dh <= 0) {
        out_rc.data[i] = 4;
        return;
    }
    ssize_t n;
    do {
        n = recv(kgw_handle_to_sock(sh), (char *)fast_buf, 4096, MSG_DONTWAIT);
    } while (n < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
    if (n <= 0) {
        if (n == 0) out_rc.data[i] = 3;
        else if (kgw_sock_is_wouldblock(kgw_sock_errno())) out_rc.data[i] = 0;
        else out_rc.data[i] = 4;
        return;
    }
    ssize_t sent;
    do {
        sent = send(kgw_handle_to_sock(dh), (const char *)fast_buf, (int)n, sflags);
    } while (sent < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
    if (sent < 0) {
        if (kgw_sock_is_wouldblock(kgw_sock_errno())) {
            sent = 0;
        } else {
            out_rc.data[i] = 4;
            return;
        }
    }
    if (sent < n) {
        memcpy(base + (size_t)i * 4096, fast_buf + sent, (size_t)(n - sent));
        out_rc.data[i] = 2;
        out_lens.data[i] = ((int64_t)0 << 32) | (int64_t)(n - sent);
    } else {
        out_rc.data[i] = n >= 4096 ? 5 : 1;
        out_lens.data[i] = (int64_t)n;
    }
}

void kgw_tunnel_forward_batch(int32_t count, kgw_socket_handles src_fds, kgw_socket_handles dst_fds,
                              kgw_slice dirs, uint8_t reply_first, uint64_t buf_handle,
                              kgw_socket_events out_rc, kgw_i64_mut out_lens) {
    if (!buf_handle || count <= 0) return;
    if (count > 128) count = 128;
    if (count > src_fds.len || count > dst_fds.len || count > dirs.len || count > out_rc.len || count > out_lens.len) return;
    uint8_t *base = (uint8_t *)(uintptr_t)buf_handle;
    int sflags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    sflags |= MSG_NOSIGNAL;
#endif
    /* K chooses the batch size and order. Reuse one hot scratch buffer and
     * retain only unsent suffixes for the nonblocking write path. */
    uint8_t fast_buf[4096];
    int32_t req_idx[128];
    int32_t req_cnt = 0;
    for (int32_t i = 0; i < count; i++) {
        out_rc.data[i] = 0;
        out_lens.data[i] = 0;
        if (reply_first && dirs.data[i] == 0) {
            req_idx[req_cnt++] = i;
            continue;
        }
        kgw_tunnel_forward_one(i, src_fds, dst_fds, base, fast_buf, sflags, out_rc, out_lens);
    }
    for (int32_t r = 0; r < req_cnt; r++) {
        kgw_tunnel_forward_one(req_idx[r], src_fds, dst_fds, base, fast_buf, sflags, out_rc, out_lens);
    }
}

#ifdef __linux__
static pthread_once_t kgw_affinity_once = PTHREAD_ONCE_INIT;
static cpu_set_t kgw_base_affinity;
static int kgw_base_affinity_ok = 0;

static void kgw_init_base_affinity(void) {
    CPU_ZERO(&kgw_base_affinity);
    if (sched_getaffinity(0, sizeof(kgw_base_affinity), &kgw_base_affinity) == 0) {
        kgw_base_affinity_ok = 1;
    }
}
#endif

void kgw_pin_tunnel_worker_pair(int32_t worker_idx) {
#ifdef __linux__
    /* Nonnegative indexes select disjoint parity subsets. A negative index
     * selects a single CPU for each busy worker when at least four CPUs are
     * available, otherwise it restores the inherited mask. */
    pthread_once(&kgw_affinity_once, kgw_init_base_affinity);
    if (!kgw_base_affinity_ok) return;
    if (worker_idx < 0) {
        int solo_idx = -(worker_idx + 1);
        int allowed_solo[256];
        int ns = 0;
        for (int c = 0; c < CPU_SETSIZE && ns < 256; c++) {
            if (CPU_ISSET(c, &kgw_base_affinity)) allowed_solo[ns++] = c;
        }
        if (ns >= 4 && solo_idx >= 0 && solo_idx < ns) {
            cpu_set_t solo;
            CPU_ZERO(&solo);
            CPU_SET(allowed_solo[solo_idx], &solo);
            (void)pthread_setaffinity_np(pthread_self(), sizeof(solo), &solo);
        } else {
            (void)pthread_setaffinity_np(pthread_self(), sizeof(kgw_base_affinity), &kgw_base_affinity);
        }
        return;
    }
    if (worker_idx > 3) return;
    int allowed[256];
    int n = 0;
    for (int c = 0; c < CPU_SETSIZE && n < 256; c++) {
        if (CPU_ISSET(c, &kgw_base_affinity)) allowed[n++] = c;
    }
    if (n < 2) return;
    int parity = worker_idx & 1;
    cpu_set_t set;
    CPU_ZERO(&set);
    for (int i = parity; i < n; i += 2) {
        CPU_SET(allowed[i], &set);
    }
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
#else
    (void)worker_idx;
#endif
}

uint8_t kgw_set_listener_nonblock(int64_t handle) {
    if (handle <= 0) return 0;
    return (uint8_t)kgw_sock_set_nonblock(kgw_handle_to_sock(handle), 1);
}

int64_t kgw_accept_nonblock(int64_t listen_handle) {
    if (listen_handle <= 0) return -1;
    kgw_sock_t lfd = kgw_handle_to_sock(listen_handle);
    kgw_sock_t cfd;
#ifdef __linux__
    do {
        cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    } while (cfd < 0 && errno == EINTR);
#else
    do {
        cfd = accept(lfd, NULL, NULL);
    } while (!kgw_sock_valid(cfd) && kgw_sock_is_eintr(kgw_sock_errno()));
    if (kgw_sock_valid(cfd)) {
        (void)kgw_sock_set_nonblock(cfd, 1);
#ifndef _WIN32
        (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
#endif
    }
#endif
    if (!kgw_sock_valid(cfd)) {
        if (kgw_sock_is_wouldblock(kgw_sock_errno())) return 0;
        return -1;
    }
#ifdef _WIN32
    kgw_sock_tune_fast(cfd);
#else
    int one = 1;
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
#endif
#ifdef SO_NOSIGPIPE
    (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof(one));
#endif
    return kgw_sock_to_handle(cfd);
}

/* ============================================================================
 * Unified Cross-Platform TCP Socket Primitives (POSIX fd+1 & Windows SOCKET+1)
 * ============================================================================ */

int64_t kgw_net_listen_tcp(kgw_slice host, int32_t port) {
    kgw_wsa_ensure();
    char hbuf[256], pbuf[16];
    if (host.len == 0) {
        memcpy(hbuf, "0.0.0.0", 8);
    } else if (!kgw_copy_cstr(host, hbuf, sizeof(hbuf))) {
        return -1;
    }
    if (port < 0 || port > 65535) return -1;
    snprintf(pbuf, sizeof(pbuf), "%d", (int)port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;

    kgw_sock_t lfd = KGW_INVALID_SOCK;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        kgw_sock_t s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (!kgw_sock_valid(s)) continue;
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#ifdef SO_REUSEPORT
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&one, sizeof(one));
#endif
#ifdef SO_NOSIGPIPE
        (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof(one));
#endif
#ifndef _WIN32
        (void)fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
        if (p->ai_family == AF_INET6 && strcmp(hbuf, "::") == 0) {
            int zero = 0;
            (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&zero, sizeof(zero));
        }
        if (bind(s, p->ai_addr, (int)p->ai_addrlen) == 0 && listen(s, 1024) == 0) {
            lfd = s;
            break;
        }
        kgw_sock_close(s);
    }
    freeaddrinfo(res);
    return kgw_sock_to_handle(lfd);
}

int64_t kgw_net_accept(int64_t listener, int32_t timeout_ms) {
    if (listener <= 0) return -1;
    kgw_sock_t lfd = kgw_handle_to_sock(listener);
    if (timeout_ms >= 0) {
        kgw_pollfd_t pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int rc = kgw_poll(&pfd, 1, timeout_ms);
        if (rc == 0) return 0;
        if (rc < 0) return kgw_sock_is_eintr(kgw_sock_errno()) ? 0 : -1;
    }
    kgw_sock_t cfd;
    do {
        cfd = accept(lfd, NULL, NULL);
    } while (!kgw_sock_valid(cfd) && kgw_sock_is_eintr(kgw_sock_errno()));
    if (!kgw_sock_valid(cfd)) {
        return kgw_sock_is_wouldblock(kgw_sock_errno()) ? 0 : -1;
    }
#ifdef _WIN32
    kgw_sock_tune_fast(cfd);
#else
    int one = 1;
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
#endif
#ifdef SO_NOSIGPIPE
    (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof(one));
#endif
#ifndef _WIN32
    (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
#endif
    return kgw_sock_to_handle(cfd);
}

int64_t kgw_net_connect_tcp(kgw_slice host, int32_t port, int32_t timeout_ms) {
    int64_t tms = timeout_ms > 0 ? (int64_t)timeout_ms : 10000;
    int64_t h = kgw_tcp_connect(host, port, tms, 0, 0, NULL);
    if (h <= 0) return -1;
    kgw_sock_t s = kgw_handle_to_sock(h);
    (void)kgw_sock_set_nonblock(s, 0);
    int one = 1;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    return h;
}

int64_t kgw_net_connect_unix(kgw_slice path) {
#ifdef _WIN32
    (void)path;
    return -1;
#else
    char cpath[108];
    if (!kgw_copy_cstr(path, cpath, sizeof(cpath)) || cpath[0] == '\0') return -1;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return -1;
    (void)fcntl(s, F_SETFD, FD_CLOEXEC);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, cpath, strlen(cpath) + 1);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(s);
        return -1;
    }
    return (int64_t)s + 1;
#endif
}

int32_t kgw_net_local_port(int64_t handle) {
    return kgw_udp_local_port(handle);
}

// Only interrupted or partial blocking operations reach this path. POSIX
// restarts the full socket timeout on each syscall, so retry nonblocking
// after waiting for the remainder of the original timeout.
static int kgw_net_retry_ready(kgw_sock_t s, short events, int64_t start, int *flags) {
#ifdef _WIN32
    (void)s; (void)events; (void)start; (void)flags;
    return 1;
#else
    struct timeval limit;
    socklen_t len = sizeof(limit);
    int opt = events == POLLIN ? SO_RCVTIMEO : SO_SNDTIMEO;
    if (getsockopt(s, SOL_SOCKET, opt, &limit, &len) != 0 || start < 0) return 0;
    if (!limit.tv_sec && !limit.tv_usec) return 1;
    int64_t budget = (int64_t)limit.tv_sec * INT64_C(1000000000) + limit.tv_usec * INT64_C(1000);
    kgw_pollfd_t pfd = { .fd = s, .events = events };
    for (;;) {
        int64_t now = kgw_monotonic_ns();
        if (now < start || now - start >= budget) return 0;
        int64_t ms = (budget - (now - start) + 999999) / 1000000;
        int rc = kgw_poll(&pfd, 1, ms > INT32_MAX ? INT32_MAX : (int)ms);
        if (rc < 0 && errno == EINTR) continue;
        *flags |= MSG_DONTWAIT;
        return rc > 0 && kgw_monotonic_ns() - start < budget;
    }
#endif
}

int64_t kgw_net_read(int64_t handle, k_rref out, int64_t max_bytes) {
    if (handle <= 0 || max_bytes < 0) return -1;
    if (max_bytes == 0) return 0;
    kgw_sock_t s = kgw_handle_to_sock(handle);
    if (max_bytes > 65536) max_bytes = 65536;
    uint8_t buf[65536];
    int flags = 0;
    int64_t start = kgw_monotonic_ns();
    for (;;) {
        ssize_t n = recv(s, (char *)buf, (int)max_bytes, flags);
        if (n > 0) {
            k_bld_append(out, buf, (int64_t)n);
            return (int64_t)n;
        }
        if (n == 0) return 0;
        int err = kgw_sock_errno();
        if (!kgw_sock_is_eintr(err) || !kgw_net_retry_ready(s, POLLIN, start, &flags)) return -1;
    }
}

int64_t kgw_net_read_some(int64_t handle, k_rref out, int64_t max_bytes) {
    if (handle <= 0 || max_bytes < 0) return -1;
    if (max_bytes == 0) return 0;
    kgw_sock_t s = kgw_handle_to_sock(handle);
    if (max_bytes > 65536) max_bytes = 65536;
    uint8_t buf[65536];
    ssize_t n;
    do {
        n = recv(s, (char *)buf, (int)max_bytes, MSG_DONTWAIT);
    } while (n < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
    if (n > 0) {
        k_bld_append(out, buf, (int64_t)n);
        return (int64_t)n;
    }
    if (n == 0) return 0;
    return kgw_sock_is_wouldblock(kgw_sock_errno()) ? -2 : -1;
}

int64_t kgw_net_write(int64_t handle, kgw_slice data) {
    if (handle <= 0 || data.len < 0) return -1;
    kgw_sock_t s = kgw_handle_to_sock(handle);
    int sflags = 0;
#ifdef MSG_NOSIGNAL
    sflags |= MSG_NOSIGNAL;
#endif
    int64_t start = kgw_monotonic_ns();
    int64_t off = 0;
    while (off < data.len) {
        int64_t rem = data.len - off;
        int chunk = rem > 65536 ? 65536 : (int)rem;
        ssize_t n = send(s, (const char *)(data.data + off), chunk, sflags);
        if (n > 0) {
            off += (int64_t)n;
            if (off == data.len) break;
        } else {
            int err = kgw_sock_errno();
            if (n == 0 || (!kgw_sock_is_eintr(err) &&
                !((sflags & MSG_DONTWAIT) && kgw_sock_is_wouldblock(err)))) return -1;
        }
        if (!kgw_net_retry_ready(s, POLLOUT, start, &sflags)) return -1;
    }
    return off;
}

int64_t kgw_net_write_some(int64_t handle, kgw_slice data) {
    if (handle <= 0 || data.len < 0) return -1;
    if (data.len == 0) return 0;
    kgw_sock_t s = kgw_handle_to_sock(handle);
    int sflags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    sflags |= MSG_NOSIGNAL;
#endif
    int chunk = data.len > 65536 ? 65536 : (int)data.len;
    ssize_t n;
    do {
        n = send(s, (const char *)data.data, chunk, sflags);
    } while (n < 0 && kgw_sock_is_eintr(kgw_sock_errno()));
    if (n > 0) return (int64_t)n;
    return (n < 0 && kgw_sock_is_wouldblock(kgw_sock_errno())) ? 0 : -1;
}

int32_t kgw_net_poll_read(int64_t handle, int32_t timeout_ms) {
    return kgw_udp_poll_read(handle, timeout_ms);
}

uint8_t kgw_net_set_timeout(int64_t handle, int32_t read_ms, int32_t write_ms) {
    if (handle <= 0) return 0;
    kgw_sock_t s = kgw_handle_to_sock(handle);
#ifdef _WIN32
    if (read_ms >= 0) {
        DWORD r = (DWORD)read_ms;
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&r, sizeof(r)) != 0) return 0;
    }
    if (write_ms >= 0) {
        DWORD w = (DWORD)write_ms;
        if (setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&w, sizeof(w)) != 0) return 0;
    }
#else
    if (read_ms >= 0) {
        struct timeval tv = { read_ms / 1000, (read_ms % 1000) * 1000 };
        if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return 0;
    }
    if (write_ms >= 0) {
        struct timeval tv = { write_ms / 1000, (write_ms % 1000) * 1000 };
        if (setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return 0;
    }
#endif
    return 1;
}

uint8_t kgw_net_shutdown_write(int64_t handle) {
    if (handle <= 0) return 0;
    return shutdown(kgw_handle_to_sock(handle), SHUT_WR) == 0 ? 1 : 0;
}

void kgw_net_close(int64_t handle) {
    if (handle > 0) kgw_sock_close(kgw_handle_to_sock(handle));
}

uint8_t kgw_net_raw_set_nonblock(uint64_t raw, uint8_t on) {
    return (uint8_t)kgw_sock_set_nonblock((kgw_sock_t)raw, on ? 1 : 0);
}

uint8_t kgw_net_raw_set_nodelay(uint64_t raw, uint8_t on) {
    int v = on ? 1 : 0;
    return setsockopt((kgw_sock_t)raw, IPPROTO_TCP, TCP_NODELAY, (const char *)&v, sizeof(v)) == 0 ? 1 : 0;
}

int32_t kgw_net_raw_poll(uint64_t raw, int32_t events, int32_t timeout_ms, int32_t *out_eintr) {
    if (out_eintr) *out_eintr = 0;
    kgw_pollfd_t pfd;
    pfd.fd = (kgw_sock_t)raw;
    pfd.events = 0;
    if (events & 1) pfd.events |= POLLIN;
    if (events & 2) pfd.events |= POLLOUT;
    pfd.revents = 0;
    int r = kgw_poll(&pfd, 1, timeout_ms);
    if (r < 0 && out_eintr && kgw_sock_is_eintr(kgw_sock_errno())) *out_eintr = 1;
    return r;
}

/* Direct loopback TCP connect (127.x.x.x / ::1): skips DNS, OS thread spawn,
 * and wakeup socketpair overhead. Returns >0 handle, 0 to fall back to async dial, -1 on refusal. */
int64_t kgw_net_connect_loopback_fast(kgw_slice host, int32_t port, int32_t timeout_ms) {
    if (host.len <= 0 || host.len >= 64 || port <= 0 || port > 65535) return 0;
    kgw_wsa_ensure();
    char name[64];
    if (!kgw_copy_cstr(host, name, sizeof(name))) return 0;

    struct sockaddr_storage ss;
    socklen_t slen = 0;
    int family = 0;
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, name, &a4) == 1) {
        if ((ntohl(a4.s_addr) >> 24) != 127) return 0;
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        memset(s4, 0, sizeof(*s4));
        s4->sin_family = AF_INET;
        s4->sin_addr = a4;
        s4->sin_port = htons((uint16_t)port);
        slen = (socklen_t)sizeof(*s4);
        family = AF_INET;
    } else if (inet_pton(AF_INET6, name, &a6) == 1) {
        if (!IN6_IS_ADDR_LOOPBACK(&a6)) return 0;
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        memset(s6, 0, sizeof(*s6));
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = a6;
        s6->sin6_port = htons((uint16_t)port);
        slen = (socklen_t)sizeof(*s6);
        family = AF_INET6;
    } else {
        return 0;
    }

    kgw_sock_t s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (!kgw_sock_valid(s)) return 0;
#ifdef _WIN32
    kgw_sock_tune_fast(s);
    DWORD snd_ms = (DWORD)(timeout_ms > 0 ? timeout_ms : 50);
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&snd_ms, sizeof(snd_ms));
    int cr = connect(s, (struct sockaddr *)&ss, (int)slen);
    if (cr != 0) {
        int err = kgw_sock_errno();
        kgw_sock_close(s);
        return (err == WSAECONNREFUSED) ? -1 : 0;
    }
    if (!kgw_sock_set_nonblock(s, 1)) {
        kgw_sock_close(s);
        return 0;
    }
    return kgw_sock_to_handle(s);
#else
    if (!kgw_sock_set_nonblock(s, 1)) {
        kgw_sock_close(s);
        return 0;
    }
    (void)fcntl(s, F_SETFD, FD_CLOEXEC);
    int one = 1;
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof(one));
#endif
    if (connect(s, (struct sockaddr *)&ss, (int)slen) == 0) {
        return kgw_sock_to_handle(s);
    }
    int err = kgw_sock_errno();
    if (!kgw_sock_is_wouldblock(err) && !kgw_sock_is_eintr(err)) {
        kgw_sock_close(s);
        return -1;
    }
    kgw_pollfd_t pfd = { .fd = s, .events = POLLOUT, .revents = 0 };
    int rc = kgw_poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 50);
    if (rc <= 0) {
        kgw_sock_close(s);
        return 0;
    }
    int so_err = 0;
    socklen_t elen = sizeof(so_err);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &elen) != 0 || so_err != 0) {
        kgw_sock_close(s);
        return -1;
    }
    return kgw_sock_to_handle(s);
#endif
}
