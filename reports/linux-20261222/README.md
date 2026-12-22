# Linux validation starting 22 December 2026

The baseline is commit `419c571c3ab91e687f02feb9821a66268333bc59` (v1.5.0). Measurements ran in `kfik-klang-bench:v0.9.1`, Linux arm64 image ID `sha256:e08efe4b693691c0161dfae355bb8fd700c1e8cbebc5bd775754a0bfdca4badd`, with klang v0.9.1+708db40. Optimized builds use `k build cmd/main.k -O3 --lto --bce-test`. The host was shared. Absolute rates cannot be compared to the earlier release's published numbers without controlling for host load, client and CPU placement.

- [Baseline gates and split CPU measurements](baseline/README.md) include failures and retries.
- [Streaming experiments](streaming/README.md) use real TLS, QUIC and origin sockets. The fixtures withhold later data until the client reads an earlier event.
- [Direct gRPC](grpc/README.md) measures upstream connection reuse during concurrent streams.
- [Alternating builds](variants/README.md) isolate individual changes with the same workload.
- [First streaming matrix](matrix2/README.md) uses the split layout. It predates asynchronous upstream headers and explicit QUIC event handling.
- [Balanced v1.5.0 control](matrix3-base/README.md) reproduced all 156 samples with zero errors and 26/39 dual wins. Source hashes in baseline/sources.sha256 match the tracked files at 419c571.
- [Streaming candidate](matrix4/README.md) used the same balanced layout and client binary, with 29/39 dual wins. Its source hashes are in [release3.sha256](variants/release3.sha256).
- [Tunnel batch counters](variants/observe1/README.md) distinguish request deferral, scheduler delay, writable notifications and short writes.

## Reproduction

Run the following in the benchmark image from the repository root. Use a fresh destination for each run. The HTTP/3 client links to the image's HTTP/3-capable libcurl with matching development headers. It is a benchmark tool, outside the gateway build. The upstream, both proxies and all clients listen or connect on loopback. The runner records binary hashes and the Traefik version. Configuration files include ephemeral certificate paths. Rerunning the harness generates a fresh local certificate.

```sh
export PATH=/opt/klang-src/build:$PATH
mkdir -p build
k build cmd/main.k -O3 --lto --bce-test -o build/kfik
# Extract matching curl headers outside the repository on this ARM64 image.
(cd /tmp && apt-get download "libcurl4-openssl-dev=$(dpkg-query -W -f='${Version}' libcurl4t64)" &&
  dpkg-deb -x libcurl4-openssl-dev_*_arm64.deb /tmp/curl-dev)
cc -O3 -Wall -Wextra -Werror -I/tmp/curl-dev/usr/include/aarch64-linux-gnu \
  tests/http3_load.c -pthread -l:libcurl.so.4 -o build/http3_load
python3 tests/paired_protocols.py "$PWD/build/kfik" "$PWD/build/http3_load" /tmp/paired \
  --layout balanced --order adjacent --seconds 5
python3 tests/paired_summary.py /tmp/paired > /tmp/paired/summary.json
python3 tests/paired_scheduler.py /tmp/paired > /tmp/paired/scheduler.json
```

## Scoring

For each profile the order is kfik then Traefik in rounds 0 and 2, reversed in round 1. The first profile rotates every round. Each side gets an independent readiness check, a one-second warmup and a measured interval. In the balanced layout CPUs 0–3 host the proxy, 4–7 host the upstream, and 8–11 host the client. The earlier split layout uses 4–5 and 6–7 for upstream and client. A dual win requires strictly higher operations per second and strictly lower P99 in the same round. The checker requires all 156 raw samples, including warmups, and refuses duplicates or missing observations. A nonzero client exit, a reported error or an invalid sample fails the run. Medians in the tables include unsuccessful trials. No trial is excluded on the basis of scheduler delay.

The runner's result.txt records collection status. The separate summary.json records the performance verdict. An error-free run can miss the 39/39 target. The CPU totals in scheduler.json cover threads observed at both endpoints and can exceed elapsed wall time. Runnable time is time spent waiting for a CPU. The snapshots cannot measure individual lock delays.

## Handoff before release qualification

This run stopped during performance tuning. The last complete matrix measured release3, before relay compaction and the 256 KiB bulk read change. The [bulk256 build](variants/kfik-bulk256.log) passed the HTTP/3 and tunnel fixtures. Its [source manifest](variants/bulk256.sha256) includes AppleDouble sidecars from the disposable build context. Ignore those metadata entries when checking the source tree. The expanded UDP quota test and mixed soak tools have not run. Full candidate verification, a 39/39 sweep, long soak, dual-image qualification and release remain outstanding.

The [raw evidence archive](raw.tar.gz) contains the individual trial files, original harnesses and logs, including failed attempts. Extract it into a fresh directory to replay the checks. For example, from this directory run the following commands.

```sh
dest=$(mktemp -d)
tar -xzf raw.tar.gz -C "$dest"
python3 "$dest/matrix4/harness/paired_summary.py" "$dest/matrix4"
```

The final command returns status 1 for the recorded 29/39 result.
