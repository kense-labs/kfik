/* Linux diagnostic build only. In a disposable source tree, replace
 * native/kgw_sys.c with tests/tunnel_observe.c in CMakeLists.txt.
 * This translation unit wraps the actual functions and adds per-thread
 * counters. Timings from this build are excluded from paired results. */
#define kgw_epoll_wait_fast observed_wait
#define kgw_tunnel_forward_batch observed_forward
#define kgw_epoll_close observed_close
#include "../native/kgw_sys.c"
#undef kgw_epoll_wait_fast
#undef kgw_tunnel_forward_batch
#undef kgw_epoll_close

typedef unsigned long long Count;
typedef struct {
    Count waits[257];
    Count batches[129];
    Count replies[129];
    Count results[6];
    Count elapsed[8];
    Count delayed_requests;
    Count prioritized_replies;
    Count mixed;
    Count writable;
    Count clock_errors;
    Count bad_results;
} TunnelCounters;
static _Thread_local TunnelCounters counters;

static Count time_ns(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        counters.clock_errors++;
        return 0;
    }
    return (Count)now.tv_sec * 1000000000ull + (Count)now.tv_nsec;
}

int32_t kgw_epoll_wait_fast(int64_t ep, kgw_i64_mut data, kgw_socket_events events,
                            int32_t timeout, int32_t spins) {
    int32_t n = observed_wait(ep, data, events, timeout, spins);
    if (n >= 0 && n <= 256) {
        counters.waits[n]++;
        for (int i = 0; i < n; ++i) {
            if (data.data[i] >= 0 && (events.data[i] & 2)) counters.writable++;
        }
    } else counters.bad_results++;
    return n;
}

void kgw_tunnel_forward_batch(int32_t count, kgw_socket_handles src, kgw_socket_handles dst,
                              kgw_socket_events dirs, uint8_t reply_first, uint64_t buf,
                              kgw_socket_events rc, kgw_i64_mut lens) {
    Count start = time_ns();
    observed_forward(count, src, dst, dirs, reply_first, buf, rc, lens);
    Count duration = time_ns() - start;
    if (count < 1 || count > 128 || count > dirs.len || count > rc.len) {
        counters.bad_results++;
        return;
    }
    unsigned int bin = 0;
    while (bin < 7 && duration >= (16000ull << bin)) bin++;
    counters.elapsed[bin]++;
    counters.batches[count]++;
    int requests = 0, replies = 0, deferred = 0;
    for (int i = 0; i < count; ++i) {
        if (rc.data[i] <= 5) counters.results[rc.data[i]]++;
        else counters.bad_results++;
        if (dirs.data[i]) {
            replies++;
            if (reply_first && requests) {
                counters.prioritized_replies++;
                deferred = requests;
            }
        } else requests++;
    }
    counters.replies[count] += replies;
    counters.delayed_requests += deferred;
    if (requests && replies) counters.mixed++;
}

static void write_counts(const char *label, Count *array, unsigned int len) {
    fprintf(stderr, ",\"%s\":[", label);
    for (unsigned int i = 0; i < len; ++i) fprintf(stderr, "%s%llu", i ? "," : "", array[i]);
    fputc(']', stderr);
}

void kgw_epoll_close(int64_t ep) {
    observed_close(ep);
    Count total = 0;
    for (unsigned int i = 1; i <= 256; ++i) total += counters.waits[i];
    if (!total) return;
    flockfile(stderr);
    fprintf(stderr, "{\"epoll\":%lld,\"writable\":%llu,\"mixed\":%llu,"
            "\"prioritizedReplies\":%llu,\"deferredRequests\":%llu,"
            "\"clockErrors\":%llu,\"badResults\":%llu", (long long)ep, counters.writable,
            counters.mixed, counters.prioritized_replies, counters.delayed_requests,
            counters.clock_errors, counters.bad_results);
    write_counts("waits", counters.waits, 257);
    write_counts("batches", counters.batches, 129);
    write_counts("replies", counters.replies, 129);
    write_counts("results", counters.results, 6);
    write_counts("durationBins", counters.elapsed, 8);
    fputs("}\n", stderr);
    funlockfile(stderr);
}
