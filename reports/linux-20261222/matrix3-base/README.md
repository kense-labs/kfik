# Balanced v1.5.0 control

UTC start 2026-12-22T05:57:28.689118+00:00, finish 2026-12-22T06:07:12.261173+00:00. 5 seconds per measured sample, following 1 second of warmup. The balanced layout assigned CPUs 0-3 to the proxy, 4-7 to the origin, and 8-11 to the client. The two proxies ran sequentially in rotating order. See [method and scoring](../README.md).

26/39 same-round dual wins. 0 failed samples among 156 total. The strict gate failed. The 78 measured samples completed 5,429,694 kfik operations and 4,440,290 Traefik operations with 0 reported errors. The 78 warmups reported 0 errors.

| Profile | kfik ops/s | Traefik ops/s | kfik P99 ms | Traefik P99 ms | Dual wins |
|---|---:|---:|---:|---:|---:|
| http1-small | 17,468 | 14,495 | 15.323 | 19.915 | 3/3 |
| https-http1 | 18,625 | 16,440 | 13.515 | 16.375 | 3/3 |
| https-http2 | 13,387 | 6,670 | 18.617 | 41.019 | 3/3 |
| https-http3 | 3,542 | 5,405 | 82.696 | 57.752 | 0/3 |
| grpc-unary | 7,713 | 4,269 | 37.150 | 57.566 | 3/3 |
| sse-finite | 15,232 | 8,247 | 22.559 | 31.942 | 3/3 |
| openai-json | 15,048 | 8,488 | 25.633 | 37.081 | 2/3 |
| openai-stream | 15,878 | 9,331 | 27.083 | 38.899 | 3/3 |
| websocket64 | 33,772 | 22,974 | 10.669 | 11.742 | 1/3 |
| udp64 | 36,034 | 26,036 | 8.420 | 8.590 | 2/3 |
| tcp64 | 29,394 | 29,858 | 9.759 | 9.898 | 1/3 |
| tcp-large | 2,402 | 2,144 | 10.428 | 17.930 | 1/3 |
| tcp256 | 66,870 | 54,929 | 21.029 | 16.930 | 1/3 |

The table uses medians of all three trials. [Raw observations](observations.jsonl), [verdict](summary.json), [binary hashes](hashes.json), [scheduling deltas](scheduler.json) and [harness](harness/paired_protocols.py) accompany the individual raw JSON files.
