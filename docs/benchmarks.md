# Performance Benchmarks (12/12 All-Lead vs Traefik & Rust)

`kfik` v1.3.0 (`klang v0.9.0+8365a60`, `-O3 --lto`) leads **Traefik 3.7.19** on **12/12 protocols** in both median throughput (`1.54×–2.62×`) and median P99 latency (`-19.9%` to `-65.4%`), while using **4.4×–7.3× less memory** and zero errors across a 45-minute (254.4M-request) lab soak.

## 1. 12-Protocol × 3-Round Showdown vs Traefik 3.7.19 (`all_lead=True`)

Same-host Linux ARM64 CPU-pinned paired benchmark (`12 profiles × 3 rotated rounds = 72/72 trials, 0 errors`, **33/36** same-round dual wins, `kfik` RSS **16.8–35.3 MiB** vs Traefik **122–157 MiB**):

| Profile | `kfik` (ops/s) | Traefik 3.7.19 (ops/s) | Throughput | `kfik` P99 | Traefik P99 | P99 Delta | Rounds Won |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `tcp64` | **432,087** | 280,553 | **1.54×** | **518.7 µs** | 971.0 µs | **-46.6%** | 3/3 |
| `tcp256` | **416,097** | 254,245 | **1.64×** | **3.58 ms** | 4.47 ms | **-19.9%** | 2/3 |
| `tcp-large` | **26,534** | 11,012 | **2.41×** | **1.32 ms** | 3.53 ms | **-62.6%** | 2/3 |
| `websocket64` | **427,716** | 210,049 | **2.04×** | **513.1 µs** | 1,484.7 µs | **-65.4%** | 2/3 |
| `udp64` | **372,495** | 183,222 | **2.03×** | **446.3 µs** | 1,158.2 µs | **-61.5%** | 3/3 |
| `http1-small` | **104,441** | 48,426 | **2.16×** | **5.36 ms** | 7.12 ms | **-24.8%** | 3/3 |
| `https-http1` | **109,660** | 50,895 | **2.15×** | **5.25 ms** | 7.09 ms | **-26.0%** | 3/3 |
| `https-http2` | **103,228** | 39,339 | **2.62×** | **4.68 ms** | 7.42 ms | **-37.0%** | 3/3 |
| `sse-finite` | **106,325** | 45,397 | **2.34×** | **5.01 ms** | 7.87 ms | **-36.4%** | 3/3 |
| `grpc-unary` | **38,699** | 18,047 | **2.14×** | **7.21 ms** | 10.28 ms | **-29.9%** | 3/3 |
| `openai-json` | **111,457** | 43,407 | **2.57×** | **5.00 ms** | 7.54 ms | **-33.8%** | 3/3 |
| `openai-stream` | **91,904** | 44,772 | **2.05×** | **5.39 ms** | 7.34 ms | **-26.6%** | 3/3 |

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
| Zero-Downtime `SIGHUP` Reload | **0.89 ms** P50, **109,647 / 109,647** OK (**0 errors**) |
| HTTP/1.1 Concurrency `c = 64` | **126,389 rps**, 0 errors |
| HTTP/1.1 Concurrency `c = 256` | **168,619 rps** (+14.1%), 0 errors |
| HTTP/1.1 Concurrency `c = 512` | **158,828 rps** (+21.1%), P99 **10.38 ms**, 0 errors |
| HTTP/1.1 Concurrency `c = 1,024` | **120,545 rps**, P99 **20.87 ms**, 0 errors |
| **45-Min (2,700 s) Lab Soak** (`c = 64`) | **254,393,121** requests (**0 errors**), RSS drift **-652.0 KiB** (`post_idle_rss = 11.7 MiB`), **0** FD leaks (`post_idle_fds = 97`) |
