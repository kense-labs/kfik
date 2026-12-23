# Alternating experiments

The reference and candidate ran in alternating order (AB, BA, AB). Every measurement used the same client and origin as its control on loopback. One second of warmup preceded five seconds of measurement. The proxy ran on CPUs 0–3, the origin on 4–5, and the client on 6–7. Other workloads shared the host. Every comparison below has six trial files and six warmups. The raw files include errors and per-thread CPU scheduling samples. Median results can differ from the same-round win count.

| Directory | Profile | Change | Median ops/s before → after | Median P99 ms before → after | Dual wins |
|---|---|---|---:|---:|---:|
| ../tcp128-compare | tcp256 | K priority predicate, batch cap 128 | 99,375 → 90,142 | 10.216 → 10.870 | 1/3 |
| tcp-floating | tcp256 | Restore full inherited CPU mask above 48 sockets | 92,018 → 82,274 | 10.073 → 11.012 | 1/3 |
| tcp-spin | tcp256 | Two probes on busy workers, both builds with full mask | 54,777 → 56,374 | 26.959 → 30.488 | 0/3 |
| h3-io | https-http3 | Shared UDP/origin wait and active stream handling | 10,949 → 16,542 | 34.037 → 15.192 | 3/3 |
| h3-encode-ab | https-http3 | Direct QPACK lowercase and decimal output, debug builds | 9,014 → 7,236 | 47.468 → 74.056 | 0/3 |
| h3-encode-release | https-http3 | Same QPACK change, optimized release builds | 10,907 → 13,015 | 35.191 → 21.525 | 2/3 |
| h3-batch | https-http3 | Explicit QUIC event processing | 9,031 → 13,739 | 44.615 → 22.420 | 3/3 |
| h3-fin-ab | https-http3 | Coalesce initial response and conclude on write | 14,046 → 13,141 | 19.056 → 22.916 | 0/3 |
| trace-l7 | http1-small | Single request identity draw | 19,513 → 29,169 | 13.715 → 9.569 | 3/3 |
| trace-l7 | https-http2 | Same change | 24,463 → 22,367 | 9.126 → 10.760 | 1/3 |
| trace-l7 | https-http3 | Same change | 17,337 → 15,046 | 18.067 → 20.134 | 1/3 |
| trace-l7 | grpc-unary | Same change | 13,734 → 12,098 | 14.723 → 16.952 | 0/3 |
| trace-l7 | openai-stream | Same change | 19,972 → 20,223 | 13.461 → 13.741 | 2/3 |

The CPU mask and spin changes were withdrawn. Selecting the reply-first predicate in K preserves its existing threshold and makes the decision visible to verification. The tcp128 data do not establish a speedup.

## Request accounting

The trace-first sample uses tests/trace_accounting.py with 1,000 requests without supplied identifiers, one with a supplied trace and request ID, and four readiness probes. All 1,000 generated UUIDs, trace IDs and span IDs were distinct and well formed in this sample. The syscall count includes process startup and shutdown.

The h3-implicit sample uses tests/quic_accounting.py. One system OpenSSL client opened 64 batches of 16 streams, required an HTTP/3 HEADERS frame, checked the final DATA bytes and drained all 1,024 responses through FIN. This configuration recorded 4,410 recvmmsg calls and 2,216 sendmmsg calls. These counts include four readiness probes, TLS handshakes and control streams. Instrumented runs are excluded from the throughput matrices.

Combining independent random byte ranges for the span, optional trace and optional request UUID reduced getpid calls from 3,104 (trace-first) to 1,095 (trace-after), a reduction of 64.7%. These numbers include the four startup probes. The fixed 1,024-request HTTP/3 experiment also saw getpid fall from 3,190 (h3-implicit) to 1,140 (h3-implicit-trace).

A second pair of fixed-work HTTP/3 runs compares the optimized encoder with implicit event handling (h3-implicit-reserve) and explicit handling (h3-explicit). With 1,024 complete responses in each run, recvmmsg fell from 4,481 to 1,147 (74.4%) and sendmmsg from 2,249 to 279 (87.6%). The gateway checks readiness across all streams and drives the shared event loop. The h3-fin-ab variant lost all three throughput and latency comparisons and was withdrawn. The identity changes improved the fixed syscall count but the L7 comparison was mixed.

## Inference pool regression

A full comparison run stopped at parity stage 17. The isolated stage failed in six of eight repetitions in s17-1.log, before the slow concurrent request. The diagnostic fixture captured HTTP 429 with pool_queue_full during successive requests. The same symptom appeared with the unmodified v1.5.0 binary (s17-base.log). An independent shell failure with status 141 was observed when a summary pipeline terminated early. The fixture now reads all CLI output, keeps the original checks and adds 16 immediate, sequential requests on fresh connections. It also waits for the backend to confirm the slow request is occupying the slot before checking rejection of an overlapping request.

In s17-pool-base.log the strengthened stage failed against the original binary in all five trials. The candidate gives the worker slot back after reading a complete buffered response and ruling out retries, before writing to the client. The downstream accounting remains separate. Live streams retain their slots until settlement. The same stage passed all ten trials with the debug build in s17-pool-debug.log, including the expected HTTP 429 during overlap. The isolated script runs the stage-17 section of tests/e2e_parity.sh with its setup and teardown and an error diagnostic.

## Backpressure at 256 tunnels

Both the unmodified v1.5.0 binary (tunnel-concurrent-base.log) and the debug candidate (tunnel-concurrent-managed5.log) passed the expanded live fixture. One large transfer stalled upstream, another stalled downstream and 254 simultaneous siblings each completed four round trips with unique payloads before either blocked reader was released. The fixture verified all bytes and half-closes in both directions. This test found no permanent starvation in either build. The performance trials separately measure tail latency.

## Scheduling diagnostics

The diagnostic build compiles tests/tunnel_observe.c in place of native/kgw_sys.c in a disposable source tree. It calls the original functions and aggregates counters in thread-local storage until shutdown. No diagnostic hooks or environment overrides enter the gateway build. The wall-clock histogram includes preemption. The paired matrices always use an uninstrumented gateway.

```sh
# In a disposable Linux checkout using the benchmark image
sed -i 's@    native/kgw_sys.c@    tests/tunnel_observe.c@' CMakeLists.txt
k build cmd/main.k -O3 --lto --bce-test -o /tmp/kfik-observe
python3 tests/tunnel_flow.py /tmp/kfik-observe
python3 tests/tunnel_observe.py /tmp/kfik-observe /tmp/observed
```

The deliberately blocked readers in observe1-flow.log produced 19 writable notifications and 3,077 fast-path events on four forwarding workers. Worker totals were 766, 771, 769 and 771. The 16 MiB transfers switched to the large-flow path. The fast-path status counter alone cannot describe write stalls on that path. The raw logs include other event loops that call the same epoll wrapper. Aggregate forwarding counts cover only threads that invoked the tunnel batch.

## Relay buffer checks

kfik-stream-before.log and kfik-stream-after.log record the HTTP/3 unit suite with all possible split points in a chunked body with an extension and trailers. The candidate retains the first payload in the receive buffer. A suspended QUIC relay saves the unread suffix. The comparison in compact-claims.json shows the two retained bounds checks in each compaction routine. A checked move replaces two index operations per byte with two slice checks per move. Both builds report zero checkfree failures. These are compiler diagnostics, independent of throughput measurements.

## Balanced CPU allocation

The following experiments allocate four CPUs each to the proxy (0–3), backend (4–7) and client (8–11). Each row uses AB, BA, AB in three consecutive rounds with a one-second warmup before every trial. CPU per operation uses the sum of thread run times from schedstat, divided by completed operations within each trial. The table takes the median of three per-trial ratios. It excludes any threads absent from either snapshot. Larger timings include scheduling interference on this shared host.

| Directory | Profile | Seconds | Median ops/s before → after | Median P99 ms before → after | CPU µs/op before → after | Dual wins |
|---|---|---:|---:|---:|---:|---:|
| large-256 | tcp-large | 5 | 14,014 → 14,669 | 2.352 → 1.825 | 105.25 → 110.55 | 3/3 |
| udp-group | udp64 | 5 | 249,246 → 250,281 | 0.925 → 1.102 | 3.54 → 3.31 | 1/3 |
| spread-16 | websocket64 | 5 | 182,222 → 87,494 | 1.439 → 4.132 | 6.13 → 8.13 | 0/3 |
| spread-16 | tcp64 | 5 | 235,318 → 186,092 | 1.300 → 2.021 | 5.95 → 7.12 | 0/3 |
| spread-16 | tcp256 | 5 | 247,007 → 144,599 | 4.008 → 8.166 | 7.44 → 9.41 | 1/3 |
| relay-compact | sse-finite | 5 | 9,702 → 9,394 | 34.073 → 34.356 | 47.12 → 43.36 | 1/3 |
| relay-compact | openai-stream | 5 | 8,069 → 9,183 | 46.828 → 34.116 | 57.13 → 48.34 | 2/3 |
| relay-compact | https-http3 | 5 | 5,903 → 7,080 | 50.435 → 50.658 | 93.89 → 81.10 | 0/3 |

The large-256 experiment raises the read budget for a direction that has already transferred a large chunk. The fast path for ordinary traffic and the 512 KiB per-worker buffer are unchanged. The fixed-work test in tests/tunnel_chunks.py checked 128 bidirectional 256 KiB transfers on each of eight connections. Every byte was verified. A total of 536,788,992 bytes were observed on the large read path in each run. The rest of the 512 MiB went through pre-handoff or batch reads. Reads including 16 EOF notifications fell from 4,146 to 2,155 (48.0%). See [before](chunks-before/summary.json) and [after](chunks-bulk256/summary.json). All three alternating throughput and P99 pairs improved.

The udp-group experiment staged one reply per ready upstream for a shared sendmmsg. In tests/udp_accounting.py, 64 clients sent 8,192 datagrams and verified 16,448 separate replies, including 64 empty ones. The [before](udp-calls-before/summary.json) and [after](udp-calls-grouped/summary.json) counts show sendmmsg fell from 9,931 to 672. The candidate introduced 16,350 recvfrom calls and increased median P99 in uninstrumented trials. This variant was withdrawn.

Lowering the primary worker load threshold from 48 to 16 moved 64 tunnels from two primary workers to four. Both 64-connection profiles lost all three comparisons. For tcp256 the load distribution converges to four workers in either configuration. These trials varied widely and do not establish an improvement. The threshold remains 48.

Relay compaction saved the unread suffix when suspending a stream. It reduced median CPU time per operation in all three profiles. The paired throughput and tail results were mixed. During round 1 a K compiler dry run overlapped part of the experiment. The final bulk256 build passed [HTTP/3 and tunnel regressions](kfik-bulk256.log).
