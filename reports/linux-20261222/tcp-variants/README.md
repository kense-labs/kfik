# Tunnel scheduling experiment

The baseline diagnostic in ../baseline/tcp-scheduling/ sampled scheduler statistics for the proxy threads on CPUs 0–3 while the load generator and upstream used CPUs 6–7 and 4–5. The default case placed one tunnel worker per CPU under 256 connections. The floating experiment widened only those single-CPU masks back to CPUs 0–3. It did not improve all rounds. Several workers accumulated more than one second waiting runnable during a five-second load. Shared-host scheduling therefore materially affects this run.

The second experiment compared two -O3 --lto --bce-test binaries with identical HTTP/3 code. The candidate passed the reply-priority decision from the existing K kernel to the native batch helper and split each epoll result into at most 32 entries per batch rather than 128. Both variants drained the entire result. Every workload had three paired five-second runs with one-second warmups and zero errors. All rate and latency figures below are medians of the measured trials. The host was concurrently running other jobs.

| Workload | Original ops/s | Candidate ops/s | Original P99 ms | Candidate P99 ms |
|---|---:|---:|---:|---:|
| tcp256 | 20,310 | 12,726 | 106.719 | 127.502 |
| tcp64 | 10,979 | 10,157 | 56.793 | 68.951 |
| tcp-large | 756 | 634 | 72.343 | 90.605 |
| websocket64 | 8,913 | 6,103 | 63.189 | 86.413 |

The 32-entry limit was withdrawn. The verified K priority predicate remains under evaluation with the original 128-entry batch limit. No production performance claims follow from these measurements.
