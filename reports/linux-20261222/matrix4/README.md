# Streaming candidate with explicit QUIC event processing

UTC start 2026-12-22T06:16:25.865309+00:00, finish 2026-12-22T06:25:58.846976+00:00. 5 seconds per measured sample, following 1 second of warmup. The balanced layout assigned CPUs 0-3 to the proxy, 4-7 to the origin, and 8-11 to the client. The two proxies ran sequentially in rotating order. See [method and scoring](../README.md).

29/39 same-round dual wins. 0 failed samples among 156 total. The strict gate failed. The 78 measured samples completed 19,169,800 kfik operations and 14,988,711 Traefik operations with 0 reported errors. The 78 warmups reported 0 errors.

| Profile | kfik ops/s | Traefik ops/s | kfik P99 ms | Traefik P99 ms | Dual wins |
|---|---:|---:|---:|---:|---:|
| http1-small | 51,897 | 52,629 | 5.912 | 6.256 | 2/3 |
| https-http1 | 53,656 | 27,791 | 5.651 | 8.767 | 2/3 |
| https-http2 | 53,684 | 31,578 | 5.561 | 7.559 | 3/3 |
| https-http3 | 30,815 | 22,419 | 6.799 | 9.730 | 3/3 |
| grpc-unary | 30,470 | 15,510 | 8.350 | 12.203 | 3/3 |
| sse-finite | 89,389 | 45,077 | 5.010 | 6.371 | 3/3 |
| openai-json | 61,683 | 29,330 | 5.469 | 8.278 | 3/3 |
| openai-stream | 66,590 | 44,062 | 5.161 | 6.695 | 3/3 |
| websocket64 | 127,328 | 209,065 | 1.997 | 1.297 | 1/3 |
| udp64 | 190,217 | 165,294 | 1.583 | 1.407 | 0/3 |
| tcp64 | 226,297 | 196,790 | 1.241 | 1.332 | 3/3 |
| tcp-large | 14,902 | 12,504 | 2.166 | 3.068 | 1/3 |
| tcp256 | 251,232 | 202,927 | 3.680 | 4.212 | 2/3 |

The table uses medians of all three trials. [Raw observations](observations.jsonl), [verdict](summary.json), [binary hashes](hashes.json), [scheduling deltas](scheduler.json) and [harness](harness/paired_protocols.py) accompany the individual raw JSON files.

The optimized gateway binary is identified by SHA-256 in [the live regression log](../variants/release3-tests.log). HTTP/3 won on both metrics in three rounds, compared to zero in [the control](../matrix3-base/README.md). The TCP profile with 256 connections won in rounds 0 and 1. In round 2 kfik served 251,232 ops/s at 3.680 ms P99 while Traefik served 312,313 ops/s at 2.869 ms. The four busiest kfik threads in that last trial each used 1,760–1,798 ms of CPU and waited 21–47 ms for scheduling. Their loads were close. The result cannot be attributed to a single overloaded proxy worker.

Absolute rates varied substantially even within the same run. For example, the kfik HTTP/3 client completed 84,228, 222,094 and 154,151 requests in its three trials. The significant paired observation is the direction of the same-round differences. The machine served other workloads during both matrices.
