# Tunnel wait and batch measurements

The instrumented source is the release3 gateway with the test wrapper described in [the run notes](../README.md). All three rounds ran four profiles in rotating order, with separate proxy processes. Each process included readiness, one second of warmup and five seconds of measured load. Counters cover the whole process. All client observations were error free.

| Profile | Round | Events | Workers | Median width | P99 width | Events in batches >24 | Requests deferred / all events | Writable | Partial writes | Waits >128 | Batches ≥1.024 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| tcp256 | 0 | 888,076 | 4 | 4 | 64 | 65.2% | 11.2% | 0 | 0 | 0 | 390 |
| tcp256 | 1 | 823,006 | 4 | 4 | 64 | 57.6% | 9.9% | 0 | 0 | 0 | 390 |
| tcp256 | 2 | 1,259,244 | 4 | 3 | 64 | 54.3% | 10.6% | 0 | 0 | 0 | 611 |
| tcp64 | 0 | 610,588 | 2 | 4 | 32 | 45.8% | 6.8% | 0 | 0 | 0 | 284 |
| tcp64 | 1 | 369,574 | 2 | 4 | 32 | 61.5% | 7.6% | 0 | 0 | 0 | 141 |
| tcp64 | 2 | 503,026 | 2 | 4 | 32 | 39.9% | 5.8% | 0 | 0 | 0 | 307 |
| websocket64 | 0 | 378,326 | 2 | 4 | 32 | 49.3% | 6.8% | 0 | 0 | 0 | 279 |
| websocket64 | 1 | 502,530 | 2 | 4 | 32 | 53.3% | 7.4% | 0 | 0 | 0 | 45 |
| websocket64 | 2 | 740,486 | 2 | 3 | 32 | 49.6% | 7.3% | 0 | 0 | 0 | 115 |
| tcp-large | 0 | 40 | 4 | 1 | 3 | 0.0% | 0.0% | 0 | 0 | 0 | 0 |
| tcp-large | 1 | 40 | 4 | 1 | 4 | 0.0% | 0.0% | 0 | 0 | 0 | 0 |
| tcp-large | 2 | 39 | 4 | 1 | 2 | 0.0% | 0.0% | 0 | 0 | 0 | 0 |

The fast path handles small reads. Large transfers move to the separate 128 KiB forwarding path, so the final three rows cover only the transition. In tcp256 the three samples contain 2,970,326 fast-path events. None of the tunnel epoll waits returned more than 128 events. No fast-path write left an unsent suffix and no writable readiness was observed during this echo workload. The bounds on batch capacity and the backpressure mechanism remain necessary for other workloads.

The reply-first threshold was 24. A request counts as deferred if a later ready reply runs before it in the same batch. The time bins measure all recv and send calls of the batch plus any preemption, excluding the preceding epoll wait. The data support testing the order within a batch. They cannot isolate CPU scheduling from system call time.
