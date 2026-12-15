#include "kgw_native.h"

#ifdef KGW_WIRE_SENTRY
extern void *kgw_sentry_open(kgw_slice config);
extern kgw_slice kgw_sentry_open_error(const void *engine);
extern void kgw_sentry_close(void *engine);
extern void *kgw_sentry_upstream(kgw_slice url);
extern void *kgw_sentry_inspect(const void *engine, const void *prior, kgw_slice agent, kgw_slice path, kgw_slice body);
extern kgw_slice kgw_sentry_result_body(const void *result);
extern kgw_slice kgw_sentry_result_reason(const void *result);
extern kgw_slice kgw_sentry_result_trace(const void *result);
extern uint8_t kgw_sentry_result_blocked(const void *result);
extern void kgw_sentry_result_free(void *result);

static void kgw_wire_copy(k_rref out, kgw_slice data) {
    if (data.len > 0) k_bld_append(out, data.data, data.len);
}
#endif

uint8_t kgw_wire_available(void) {
#ifdef KGW_WIRE_SENTRY
    return 1;
#else
    return 0;
#endif
}

uint64_t kgw_wire_open(kgw_slice config, k_rref error) {
#ifdef KGW_WIRE_SENTRY
    void *engine = kgw_sentry_open(config);
    if (!engine) return 0;
    kgw_slice message = kgw_sentry_open_error(engine);
    if (message.len > 0) {
        kgw_wire_copy(error, message);
        kgw_sentry_close(engine);
        return 0;
    }
    return (uint64_t)(uintptr_t)engine;
#else
    (void)config;
    (void)error;
    return 0;
#endif
}

void kgw_wire_close(uint64_t engine) {
#ifdef KGW_WIRE_SENTRY
    kgw_sentry_close((void *)(uintptr_t)engine);
#else
    (void)engine;
#endif
}

uint8_t kgw_wire_upstream(kgw_slice url, k_rref out) {
#ifdef KGW_WIRE_SENTRY
    void *result = kgw_sentry_upstream(url);
    if (!result) return 0;
    kgw_wire_copy(out, kgw_sentry_result_body(result));
    kgw_sentry_result_free(result);
    return 1;
#else
    (void)url;
    (void)out;
    return 0;
#endif
}

uint64_t kgw_wire_inspect(uint64_t engine, uint64_t prior, kgw_slice agent, kgw_slice path, kgw_slice body,
                          k_rref output, k_rref reason, k_rref trace, uint8_t *blocked) {
#ifdef KGW_WIRE_SENTRY
    void *result = kgw_sentry_inspect((const void *)(uintptr_t)engine, (const void *)(uintptr_t)prior, agent, path, body);
    if (!result) return 0;
    *blocked = kgw_sentry_result_blocked(result);
    kgw_wire_copy(output, kgw_sentry_result_body(result));
    kgw_wire_copy(reason, kgw_sentry_result_reason(result));
    kgw_wire_copy(trace, kgw_sentry_result_trace(result));
    return (uint64_t)(uintptr_t)result;
#else
    (void)engine;
    (void)prior;
    (void)agent;
    (void)path;
    (void)body;
    (void)output;
    (void)reason;
    (void)trace;
    (void)blocked;
    return 0;
#endif
}

void kgw_wire_result_free(uint64_t result) {
#ifdef KGW_WIRE_SENTRY
    kgw_sentry_result_free((void *)(uintptr_t)result);
#else
    (void)result;
#endif
}
