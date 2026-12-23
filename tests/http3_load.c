// External benchmark client only. Each worker multiplexes four requests on one QUIC connection.
#include <curl/curl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { WORKERS = 16, STREAMS = 4, BINS = 5000001 };
typedef struct {
    long long start;
    size_t received;
    char error[CURL_ERROR_SIZE];
} Request;
typedef struct {
    unsigned bins[BINS];
    long errors, operations, connections, saturated;
} Worker;

static Worker workers[WORKERS];
static pthread_barrier_t barrier;
static long long deadline;

static long long micros(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1000000LL + now.tv_nsec / 1000;
}

static size_t consume(char *data, size_t size, size_t count, void *ctx) {
    Request *req = ctx;
    size_t n = size * count;
    if (n > 2 - req->received || memcmp(data, "ok" + req->received, n)) return 0;
    req->received += n;
    return n;
}

#define CHECK(expr) do { if ((expr) != 0) { fprintf(stderr, "%s failed\n", #expr); exit(2); } } while (0)

static void *drive(void *arg) {
    Worker *worker = arg;
    CURLM *multi = curl_multi_init();
    if (!multi) exit(2);
    CHECK(curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, 1L));
    Request requests[STREAMS] = {0};
    CURL *handles[STREAMS];
    for (int i = 0; i < STREAMS; ++i) {
        CURL *easy = handles[i] = curl_easy_init();
        if (!easy) exit(2);
        CHECK(curl_easy_setopt(easy, CURLOPT_ERRORBUFFER, requests[i].error));
        CHECK(curl_easy_setopt(easy, CURLOPT_URL, "https://127.0.0.1:18443/benchmark"));
        CHECK(curl_easy_setopt(easy, CURLOPT_NOPROXY, "*"));
        CHECK(curl_easy_setopt(easy, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_3ONLY));
        CHECK(curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 0L));
        CHECK(curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, 5000L));
        CHECK(curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L));
        CHECK(curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, consume));
        CHECK(curl_easy_setopt(easy, CURLOPT_WRITEDATA, &requests[i]));
        CHECK(curl_easy_setopt(easy, CURLOPT_PRIVATE, &requests[i]));
        CHECK(curl_multi_add_handle(multi, easy));
    }
    pthread_barrier_wait(&barrier);
    for (int i = 0; i < STREAMS; ++i) requests[i].start = micros();
    long long started = micros();
    int pending = STREAMS;
    while (pending) {
        int running, left, added = 0;
        CHECK(curl_multi_perform(multi, &running));
        CURLMsg *msg;
        while ((msg = curl_multi_info_read(multi, &left))) {
            if (msg->msg != CURLMSG_DONE) continue;
            CURL *easy = msg->easy_handle;
            long version, status, connections;
            Request *req;
            CHECK(curl_easy_getinfo(easy, CURLINFO_PRIVATE, &req));
            CHECK(curl_easy_getinfo(easy, CURLINFO_HTTP_VERSION, &version));
            CHECK(curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &status));
            CHECK(curl_easy_getinfo(easy, CURLINFO_NUM_CONNECTS, &connections));
            worker->connections += connections;
            long long elapsed = micros() - req->start;
            if (msg->data.result || version != CURL_HTTP_VERSION_3 || status != 200 || req->received != 2) {
                long port;
                CHECK(curl_easy_getinfo(easy, CURLINFO_LOCAL_PORT, &port));
                if (worker->errors++ < 8)
                    fprintf(stderr, "curl=%d version=%ld status=%ld port=%ld since_start_us=%lld duration_us=%lld "
                            "successes=%ld detail=%s\n", msg->data.result, version, status, port,
                            micros() - started, elapsed, worker->operations, req->error);
            } else {
                worker->operations++;
                if (elapsed >= BINS - 1) worker->saturated++;
                worker->bins[elapsed < BINS ? elapsed : BINS - 1]++;
            }
            CHECK(curl_multi_remove_handle(multi, easy));
            if (micros() < deadline) {
                req->received = 0;
                req->start = micros();
                CHECK(curl_multi_add_handle(multi, easy));
                added++;
            } else pending--;
        }
        if (pending && !added) CHECK(curl_multi_poll(multi, NULL, 0, 100, NULL));
    }
    for (int i = 0; i < STREAMS; ++i) curl_easy_cleanup(handles[i]);
    curl_multi_cleanup(multi);
    return NULL;
}

int main(int argc, char **argv) {
    char *end = NULL;
    long seconds = argc == 2 ? strtol(argv[1], &end, 10) : 0;
    if (!end || *end || seconds < 1 || seconds > 86400) return 2;
    CHECK(curl_global_init(CURL_GLOBAL_DEFAULT));
    pthread_t threads[WORKERS];
    CHECK(pthread_barrier_init(&barrier, NULL, WORKERS + 1));
    for (int i = 0; i < WORKERS; ++i) CHECK(pthread_create(&threads[i], NULL, drive, &workers[i]));
    long long start = micros();
    deadline = start + seconds * 1000000LL;
    pthread_barrier_wait(&barrier);
    long ops = 0, errors = 0, connections = 0, saturated = 0;
    for (int i = 0; i < WORKERS; ++i) {
        CHECK(pthread_join(threads[i], NULL));
        ops += workers[i].operations;
        errors += workers[i].errors;
        saturated += workers[i].saturated;
        connections += workers[i].connections;
    }
    double duration = (micros() - start) / 1000000.0;
    long cumulative = 0;
    int p50 = -1, p99 = -1;
    for (int j = 0; j < BINS && ops; ++j) {
        for (int i = 0; i < WORKERS; ++i) cumulative += workers[i].bins[j];
        if (p50 < 0 && cumulative * 2 >= ops) p50 = j;
        if (cumulative * 100 >= ops * 99) { p99 = j; break; }
    }
    printf("{\"profile\":\"https-http3\",\"operations\":%ld,\"errors\":%ld,"
           "\"operations_per_second\":%.3f,\"p50_latency_us\":%d,\"p99_latency_us\":%d,"
           "\"connections\":%ld,\"duration\":%.6f,\"saturated\":%ld}\n",
           ops, errors, ops/duration, p50, p99, connections, duration, saturated);
    CHECK(pthread_barrier_destroy(&barrier));
    curl_global_cleanup();
    return errors || !ops || saturated || p99 == BINS - 1;
}
