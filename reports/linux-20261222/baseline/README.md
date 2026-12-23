# v1.5.0 Linux ARM64 baseline, 2026-12-22

The first paired run failed the gate. See summary.json for all 156 raw sample checks and matrix1/ for the 78 warmups and 78 measurements. The cold-start failures remain included. The saved paired_protocols.py used a fixed startup delay. Subsequent runs probe the origin through HTTP/1.1, TLS, HTTP/2 and HTTP/3 before warmup.

Five seconds per measured sample after a one-second warmup. CPUs 0–3 served both proxies in turn, 4–5 ran the origin, and 6–7 ran the client. Verification used CPUs 8–11. Other containers shared the host. CPU placement does not guarantee isolation. These results cannot establish a regression relative to the published run on different hardware or under different load.

| Profile | kfik ops/s | Traefik ops/s | kfik P99 ms | Traefik P99 ms | Same-round dual wins |
|---|---:|---:|---:|---:|---:|
| http1-small | 7957 | 8715 | 52.96 | 35.61 | 0/3 |
| https-http1 | 9509 | 6651 | 38.13 | 66.66 | 2/3 |
| https-http2 | 8903 | 4474 | 38.89 | 94.56 | 2/3 |
| https-http3 | 2867 | 3057 | 89.23 | 145.59 | 0/3 |
| grpc-unary | 6246 | 4648 | 72.85 | 61.03 | 1/3 |
| sse-finite | 8620 | 7647 | 45.91 | 51.57 | 3/3 |
| openai-json | 8924 | 6209 | 49.09 | 65.42 | 2/3 |
| openai-stream | 8404 | 5220 | 48.63 | 71.62 | 2/3 |
| websocket64 | 19770 | 16066 | 24.38 | 22.18 | 1/3 |
| udp64 | 17153 | 18939 | 22.09 | 18.55 | 1/3 |
| tcp64 | 14322 | 13627 | 32.39 | 24.49 | 1/3 |
| tcp-large | 1340 | 1327 | 42.19 | 28.96 | 1/3 |
| tcp256 | 23961 | 33809 | 87.39 | 32.75 | 1/3 |

Medians include failed trials. A failed trial cannot win. The HTTP/3 client uses libcurl 8.14.1, 16 threads and 4 concurrent transfers per thread. It checks HTTP version, 200 status and the exact body. The HTTP/3 failure was CURLE_COULDNT_CONNECT. The first-event fixture in http3-gated.log reproduced buffering until upstream completion.

## Separate microbenchmarks

profiles/*-counts.json records untraced three-second runs. All six had zero errors. Kernel time accounted for 251 of 281 process ticks on tcp256. At more than 48 active sockets per tunnel worker the K loop disables spinning. Investigate per-worker queue depth before attributing latency to coalescing.

The strace summaries include startup, readiness probes and shutdown. Even the HTTP/1.1 workload had 5,170 recvmmsg calls with the QUIC listener enabled. The HTTP/3 workload had 6,202 recvmmsg and 2,728 sendmmsg calls. Separate idle polling from active traffic before tuning. Futex totals include worker synchronization and cannot identify a contended lock. Traced HTTP/3 P99 saturated the one-second histogram and is unusable for comparison.

## Original gate results

The full baseline gates ran against the 419c571 snapshot with klang v0.9.1+708db40. verify-native, CBMC (0/244 failed, unwind 17), formal (112 proofs and 112 detected mutations), wire verification, BCE, check and all 17 unit suites passed. The first two full E2E attempts failed at different points. The first stopped in the pool admission fixture at parity step 17. The next stalled on a 48-stream gRPC burst. e2e.log records the next complete make e2e pass with all 35 suites and 21/21 parity steps. Neither failures nor warmups were discarded.

Two of six separate gRPC runs timed out. An additional 15 instrumented runs all completed. Counting distinct source ports at the origin showed 1, 1, 40 and 42 connections across four bursts. The server announced a concurrency limit of 64. Before the initial SETTINGS arrived, the synchronous limit check could divert siblings to separate workers. The data establish excessive fan-out. They do not isolate every cause of the intermittent timeout.
