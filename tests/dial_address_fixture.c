#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef int (*resolve_fn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*close_fn)(int);

#ifdef __APPLE__
static int dial_resolve(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int dial_connect(int, const struct sockaddr *, socklen_t);
static int dial_close(int);
__attribute__((used, section("__DATA,__interpose"))) static const struct {
    const void *replacement;
    const void *original;
} dial_interpose[] = {
    {(const void *)dial_resolve, (const void *)getaddrinfo},
    {(const void *)dial_connect, (const void *)connect},
    {(const void *)dial_close, (const void *)close},
};
#define REAL_RESOLVE getaddrinfo
#define REAL_CONNECT connect
#define REAL_CLOSE close
#else
#define dial_resolve getaddrinfo
#define dial_connect connect
#define dial_close close
#define REAL_RESOLVE ((resolve_fn)dlsym(RTLD_NEXT, "getaddrinfo"))
#define REAL_CONNECT ((connect_fn)dlsym(RTLD_NEXT, "connect"))
#define REAL_CLOSE ((close_fn)dlsym(RTLD_NEXT, "close"))
#endif

static atomic_int pending_writer[4096];

struct test_addresses {
    const char *host;
    const char *first;
    const char *second;
    int family;
};

static const struct test_addresses cases[] = {
    {"v6-first.test", "::a3", "127.0.0.1", AF_INET6},
    {"v4-first.test", "127.0.0.2", "::1", AF_INET},
    {"v4-only.test", "127.0.0.3", "127.0.0.1", AF_INET},
    {"v6-refused.test", "::1", "127.0.0.1", AF_INET6},
    {"short-budget.test", "::a4", "127.0.0.1", AF_INET6},
    {"cancel-dial.test", "::a5", "127.0.0.1", AF_INET6},
};

int dial_resolve(const char *node, const char *service, const struct addrinfo *hints,
                 struct addrinfo **result) {
    resolve_fn resolve = REAL_RESOLVE;
    if (node && strcmp(node, "slow-aux.test") == 0) {
        const char *stall = getenv("KGW_DIAL_AUX_STALL");
        // Use a separate listener to detect a dial after a late DNS reply.
        if (stall && access(stall, F_OK) == 0) {
            struct timespec delay = {1, 350000000};
            while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
            fputs("dial fixture finished slow auxiliary lookup\n", stderr);
            return resolve("::1", service, hints, result);
        }
        return resolve("127.0.0.1", service, hints, result);
    }
    for (size_t i = 0; node && i < sizeof(cases) / sizeof(cases[0]); i++) {
        const struct test_addresses *test = &cases[i];
        if (strcmp(node, test->host) != 0) continue;
        struct addrinfo numeric = {
            .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_protocol = IPPROTO_TCP,
            .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV,
        };
        struct addrinfo *first = NULL, *second = NULL;
        numeric.ai_family = test->family;
        int status = resolve(test->first, service, &numeric, &first);
        if (status != 0) return status;
        numeric.ai_family = AF_UNSPEC;
        status = resolve(test->second, service, &numeric, &second);
        if (status != 0) {
            freeaddrinfo(first);
            return status;
        }
        first->ai_next = second;
        *result = first;
        return 0;
    }
    return resolve(node, service, hints, result);
}

static int stalled_address(const struct sockaddr *address) {
    if (address->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)address;
        const unsigned char *bytes = v6->sin6_addr.s6_addr;
        const unsigned char zero[15] = {0};
        if (memcmp(bytes, zero, sizeof(zero)) == 0 && bytes[15] >= 0xa3 && bytes[15] <= 0xa5)
            return bytes[15];
    } else if (address->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)address;
        uint32_t ip = ntohl(v4->sin_addr.s_addr);
        if (ip == 0x7f000002 || ip == 0x7f000003) return (int)(ip & 0xff);
    }
    return 0;
}

int dial_connect(int fd, const struct sockaddr *address, socklen_t length) {
    int stalled = stalled_address(address);
    if (!stalled) return REAL_CONNECT(fd, address, length);
    int pipe_fds[2];
    if (fd < 0 || (size_t)fd >= sizeof(pending_writer) / sizeof(pending_writer[0]) ||
        pipe(pipe_fds) != 0) {
        errno = ENOBUFS;
        return -1;
    }
    // A pipe reader never becomes writable while its other end stays open.
    // This models a pending connect without depending on a routed black hole.
    if (dup2(pipe_fds[0], fd) < 0) {
        REAL_CLOSE(pipe_fds[0]);
        REAL_CLOSE(pipe_fds[1]);
        return -1;
    }
    REAL_CLOSE(pipe_fds[0]);
    (void)fcntl(fd, F_SETFL, O_NONBLOCK);
    atomic_store(&pending_writer[fd], pipe_fds[1] + 1);
    fprintf(stderr, "dial fixture started %x fd=%d\n", stalled, fd);
    errno = EINPROGRESS;
    return -1;
}

int dial_close(int fd) {
    if (fd >= 0 && (size_t)fd < sizeof(pending_writer) / sizeof(pending_writer[0])) {
        const int writer = atomic_exchange(&pending_writer[fd], 0);
        if (writer > 0) {
            REAL_CLOSE(writer - 1);
            fprintf(stderr, "dial fixture closed fd=%d\n", fd);
        }
    }
    return REAL_CLOSE(fd);
}
