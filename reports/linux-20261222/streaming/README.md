# HTTP/3 streaming and polling measurements

The unmodified 419c571 binary returned both SSE events only after the upstream gate opened. The new fixture requires the client to read the complete first event while the upstream withholds the second. This measures time to a complete SSE event, including TLS setup, and does not substitute curl's header TTFB for a body measurement. See ../baseline/http3-gated.log and http3.log.

The peer uses the system OpenSSL QUIC client. cancellation.jsonl contains the server's packet records for cancellation of response stream 0 and an unfinished request on stream 8. The client checked a sibling response while stream 0 stalled, observed the upstream socket close, and received another response after resetting the unfinished request. The E2E also compares a 4 MiB body byte for byte.

## Idle polling

Tests used strace -D -f -c in tests/quic_idle.py. Each sample includes startup, one second of settling, five seconds idle and shutdown. The connected case includes QUIC setup and a health request. The UDP listener, upstream and TLS configuration were held constant within each pair. Counts are diagnostic and include all workers.

| recvmmsg calls | Before | After | Median change |
|---|---|---|---|
| No connections | 4584, 6054, 5249 | 3157, 3700, 2500 | −39.9% |
| One idle connection | 8098, 7296, 8266 | 3713, 4363, 2908 | −54.1% |

The idle-paired directory includes disabled-listener controls. Both builds used k build --debug. The earlier diagnostic build also logs non-OK stream write states. Neither result establishes sustained throughput or tail latency.

## Variants

The debug h3-variants comparison tests the QPACK scratch buffer and single-frame decode after the polling change. One pre-change P99 saturated the one-second histogram, which returned failure and invalidates that comparison. The other two rounds did not establish a throughput win. The client now measures up to the five-second request timeout and still fails closed on histogram saturation. The original client source is preserved under ../baseline/.

## Optimized builds

Each comparison used -O3 --lto --bce-test and the updated HTTP/3 client. Measurements were five seconds with one-second warmups and alternating order. The first comparison combined both changes. Two subsequent comparisons isolated each change and include per-thread scheduler snapshots. The shared host remained under heavy load.

| Change | Median ops/s before → after | Median P99 ms before → after | Same-round dual wins | Errors incl. warmup |
|---|---:|---:|---:|---:|
| h3-release-variants | 1077.3 → 651.5 | 375.48 → 371.49 | 0/3 | 0 |
| poll-compare | 617.9 → 684.2 | 368.22 → 339.42 | 1/3 | 0 |
| scratch-compare | 625.1 → 725.3 | 407.51 → 356.66 | 1/3 | 0 |

The combined comparison regressed, and each isolated comparison won only one round on both metrics. Idle receive-call counts fell consistently. The throughput data do not establish a repeatable win.

## In-flight reload and delayed headers

A held SSE response on a deleted route timed out after reload. The worker now retains the route, service, circuit and pool labels, discards stale upstream leases, and settles usage against the captured request. Five repeats drained the response through FIN and routed a fresh request on the same QUIC connection. See h3-reload-before.log and h3-reload-after.log.

The first OpenAI gate fixture used a budget already consumed by the quota test. Its failure is retained in h3-gate-fixture.log. The fixture now uses the standalone gateway with its own budget. A fixed-length OpenAI response and a chunked SSE response both withhold the tail until the first event reaches the client.

A second experiment held back *all* response headers on one stream. The prior version timed out on a sibling request. With the asynchronous HTTP origin path the sibling completed in 15, 11, 5, 14 and 8 ms, before the first stream was released. See h3-head-before.log and h3-head-after.log.

The alternating origin-variants trials used debug builds. Median HTTP/3 throughput increased from 2,603 to 8,914 requests/s and P99 fell from 99.935 to 37.130 ms. All three rounds improved on both metrics and all 12 samples were error-free. The reference here is the previous kfik debug build. The separate full matrix compares against Traefik.

## Event handling

The queue-variants run checked OpenSSL's accept queue lengths before trying to accept another connection or stream. One control sample recorded a QUIC shutdown before a request succeeded. The comparison fails the zero-error condition. The candidate won on both throughput and P99 in the two remaining rounds. These observations do not establish an unconditional gain.

In io-variants, the candidate included the shared UDP descriptor, origin sockets and dial notifications in one poll and left stalled buffers in their slots. Across the three debug rounds its median throughput was 12,957 requests/s compared with 12,184 previously. Median P99 was 29.027 ms compared with 27.946 ms. Two rounds improved on both metrics. The second regressed on both metrics. All warmups and trials completed without errors.

## Connection setup

The stability-first run failed once in the 30 short batches. Its subsequent 60-second run had 728,970 successful requests, P99 36.363 ms, and no errors. In an independent run with connectivity tracing, qsetup1 captured a server-originated HTTP/3 INTERNAL_ERROR before the peer's stream credit had arrived. See failures.jsonl. The original control stream open was nonblocking and could return null before peer credit was available.

The candidate requests advance allocation of exactly one server control stream. The bounded SETTINGS prelude waits for peer stream credit. The debug candidate in qsetup3 and optimized candidate in qsetup4 both completed 40 one-second batches of 16 connections without a request error. The debug control in qsetup2 also passed, so these finite runs do not establish that the intermittent failure is eliminated. The reports preserve all 40 samples per run, the QLOG file names and normalized connectivity records compressed with gzip. Reproduce with qsetup.py and PYTHONPATH pointing at the repository's tests directory. The client used in this run is /tmp/http3_load_v3 built from tests/http3_load.c.

## Managed inference over QUIC

The initial run in managed-before.log returned 503 on the model catalog because the QUIC worker had the ACL text without the matching managed generation. Publishing the generation, expiration, policy reader, signer and usage context fixed catalog access. The next run in managed-catalog.log still held the first event until the response finished. The managed HTTP/1.1 upstream now uses the resumable relay for requests eligible for streaming. Policy paths requiring full inspection or replay retain their buffering rules.

Four repetitions in managed-after.log delivered the first complete SDK-style event in 132, 131, 189 and 97 ms while the origin withheld the tail. Each run verified cancellation, shared admission across H3/H2/H1.1 and exactly one disconnected and one successful request and attempt. The successful response reported 40 tokens. A subsequent test in revoke-managed5.log also revoked the key on an established QUIC connection and required the previous generation to be rejected. The early debug build used an experimental write-with-FIN path that was later withdrawn after the optimized comparison.

The 4 MiB fixture in big-managed5.log sent a 16 KiB prefix, held the rest until the client received payload, completed a sibling request, then checked the full reassembled body. It observed 513 DATA frames. Frame boundaries depend on socket reads and flow-control credit.

## Repeated events on one connection

In interleave-release3.log the optimized binary sent headers for eight simultaneous SSE responses before the origins released their first events. The test then released 32 independent chunks in alternating stream order and required the exact expected event from the correct stream before granting its next chunk. It received 32 DATA frames. An ordinary request on the same QUIC connection completed while all eight streams remained active. The receiver also checked clean FIN on each stream. The code accepts an event split across DATA frames and rejects extra bytes.
