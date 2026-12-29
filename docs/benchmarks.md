# Performance Benchmarks (13/13 All-Lead incl. HTTP/3 vs Traefik & Rust)

`kfik` v1.5.0 (`klang v0.9.1+708db40`, `-O3 --lto --bce-test`) leads **Traefik 3.7.19** on **13/13 protocols** (including **HTTP/3 over QUIC**) in median throughput (`1.09×–2.80×`), sweeps **12/13 protocols 3/3** on both throughput and P99 latency (`-21.6%` to `-43.0%` P99, **36/39** dual wins), and uses **4.4×–7.6× less memory** (**16.6–33.4 MiB** RSS vs **123–161 MiB**) with zero errors.

## 1. 13-Protocol × 3-Round Showdown vs Traefik 3.7.19 (`v1.5.0`)

Same-host Linux ARM64 paired benchmark (`13 profiles × 3 rotated rounds = 78/78 trials, 0 errors`, **13/13** throughput wins, **36/39** same-round dual wins, `kfik` RSS **16.6–33.4 MiB** vs Traefik **123–161 MiB**):

| Profile | `kfik` v1.5.0 (ops/s) | Traefik 3.7.19 (ops/s) | Throughput | `kfik` P99 | Traefik P99 | P99 Delta | Rounds Won |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `tcp64` | **613,310** | 563,549 | **1.09×** | **269.4 µs** | 433.5 µs | **-37.9%** | 3/3 |
| `tcp256` | **670,708** | 597,182 | **1.12×** | 2.48 ms | 2.36 ms | +4.9% | 0/3 |
| `tcp-large` | **41,917** | 38,250 | **1.10×** | **533.9 µs** | 923.4 µs | **-42.2%** | 3/3 |
| `websocket64` | **678,047** | 542,806 | **1.25×** | **247.4 µs** | 434.0 µs | **-43.0%** | 3/3 |
| `udp64` | **613,662** | 480,860 | **1.28×** | **201.2 µs** | 353.2 µs | **-43.0%** | 3/3 |
| `http1-small` | **209,438** | 89,017 | **2.35×** | **3.38 ms** | 5.64 ms | **-40.1%** | 3/3 |
| `https-http1` | **176,658** | 86,600 | **2.04×** | **4.33 ms** | 5.77 ms | **-25.0%** | 3/3 |
| `https-http2` | **170,382** | 60,825 | **2.80×** | **4.16 ms** | 6.50 ms | **-36.0%** | 3/3 |
| `https-http3` (`16T×4S` QUIC) | **57,821** *(peak 70,078)* | 33,713 | **1.72×** | **4.51 ms** | 6.93 ms | **-34.9%** | 3/3 |
| `sse-finite` | **189,596** | 77,770 | **2.44×** | **4.08 ms** | 5.87 ms | **-30.4%** | 3/3 |
| `grpc-unary` | **53,111** | 28,619 | **1.86×** | **6.41 ms** | 8.17 ms | **-21.6%** | 3/3 |
| `openai-json` | **177,370** | 78,312 | **2.26×** | **4.40 ms** | 5.96 ms | **-26.2%** | 3/3 |
| `openai-stream` | **181,600** | 73,839 | **2.46×** | **4.21 ms** | 5.89 ms | **-28.4%** | 3/3 |

## 2. Paired Baseline Comparison vs Previous Rust `kfik` & Traefik 3.8.1

Repository evidence: [`reports/linux-20261214/tunnels/matrix105/paired.txt`](../reports/linux-20261214/tunnels/matrix105/paired.txt) (`12 profiles × 3 rounds = 108/108 trials`, `scripts/compare-results.py --paired --require-lead` exits `0`):

| Profile | K `kfik` (ops/s) | Rust `kfik` (ops/s) | Traefik 3.8.1 (ops/s) | K / Rust | K / Traefik |
| --- | ---: | ---: | ---: | ---: | ---: |
| `tcp64` | **370,566** | 186,793 | 252,028 | **1.98×** | **1.47×** |
| `tcp256` | **530,906** | 361,264 | 359,336 | **1.47×** | **1.48×** |
| `tcp-large` | **12,630** | 8,603 | 11,336 | **1.47×** | **1.11×** |
| `websocket64` | **178,692** | 129,233 | 158,320 | **1.38×** | **1.13×** |
| `udp64` | **321,008** | 239,365 | 244,986 | **1.34×** | **1.31×** |
| `http1-small` | **274,294** | 111,015 | 68,509 | **2.47×** | **4.00×** |
| `https-http1` | **210,364** | 131,469 | 67,471 | **1.60×** | **3.12×** |
| `https-http2` | **211,801** | 128,650 | 35,006 | **1.65×** | **6.05×** |
| `sse-finite` | **262,382** | 124,232 | 62,075 | **2.11×** | **4.23×** |
| `grpc-unary` | **117,458** | 91,099 | 27,535 | **1.29×** | **4.27×** |
| `openai-json` | **242,556** | 148,130 | 72,219 | **1.64×** | **3.36×** |
| `openai-stream` | **214,498** | 130,786 | 66,347 | **1.64×** | **3.23×** |

## 3. High-Concurrency Capacity Ladder & 45-Minute Zero-Leak Soak

| Benchmark | Measured Result |
| --- | --- |
| Cold Start (P50 / min) | **6.15 ms** P50 (min **5.57 ms**) |
| First HTTP 200 after `SIGHUP` (historical probe with unchanged routing) | **0.89 ms** P50, **109,647 / 109,647** OK (**0 errors**) |
| HTTP/1.1 Concurrency `c = 64` | **191,227 rps**, P99 **3.62 ms**, 14.0 MiB RSS, 0 errors |
| HTTP/1.1 Concurrency `c = 256` | **238,888 rps**, P99 **5.86 ms**, 15.3 MiB RSS, 0 errors |
| HTTP/1.1 Concurrency `c = 512` | **221,970 rps**, P99 **8.99 ms**, 17.1 MiB RSS, 0 errors |
| HTTP/1.1 Concurrency `c = 1,024` | **189,663 rps**, P99 **13.00 ms**, 19.4 MiB RSS, 0 errors |
| **60 s Lab Soak (`v1.4.0`, `c = 64`)** | **14,041,593** requests (**234,025 rps**, P99 **1.81 ms**, **0 errors**), RSS drift **0.0 KiB** |
| **45-Min (2,700 s) Lab Soak** (`c = 64`) | **254,393,121** requests (**0 errors**), RSS drift **-652.0 KiB** (`post_idle_rss = 11.7 MiB`), **0** FD leaks (`post_idle_fds = 97`) |
