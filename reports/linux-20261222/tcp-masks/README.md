# CPU affinity under TCP load

The same binary and 256 concurrent TCP connections were used in every sample. The tester sampled thread affinity and scheduler counters at 200 ms intervals. For the parity and floating variants, the observer widened single-CPU masks to a parity pair or the full four-CPU allowance. The experiment includes the initial transition and does not isolate the host from other workloads. See the thread JSON files for actual masks and scheduler wait times.

| Mode | Median ops/s | Median P99 (ms) | Errors |
|---|---:|---:|---:|
| Default | 63,221 | 22.640 | 0 |
| Parity | 60,741 | 23.467 | 0 |
| Floating | 68,809 | 22.929 | 0 |

Floating improved throughput in all three rounds. It lowered P99 twice but had a higher median P99. An additional release build will test the same policy without the observer modifying thread affinity.
