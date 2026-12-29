# Second paired run

The tcp128 candidate included streaming response bodies and still waited synchronously for upstream headers. All 156 samples including warmups passed request checks. The strict gate failed at 27/39 same-round dual wins. Median values use all three measurements. See paired_protocols.py, http3_load.c, hashes.json and the individual JSON files for the workload and scheduler snapshots.

| Profile | kfik ops/s | Traefik ops/s | kfik P99 ms | Traefik P99 ms | Dual wins |
|---|---:|---:|---:|---:|---:|
| http1-small | 19,894 | 14,201 | 11.409 | 16.311 | 3/3 |
| https-http1 | 18,279 | 16,354 | 11.578 | 13.754 | 2/3 |
| https-http2 | 29,876 | 11,839 | 7.655 | 21.709 | 3/3 |
| https-http3 | 5,948 | 10,385 | 47.468 | 25.066 | 0/3 |
| grpc-unary | 10,534 | 7,797 | 21.516 | 28.042 | 2/3 |
| sse-finite | 20,847 | 13,470 | 13.645 | 17.259 | 3/3 |
| openai-json | 22,651 | 15,127 | 11.060 | 18.403 | 3/3 |
| openai-stream | 24,316 | 13,766 | 10.765 | 18.518 | 3/3 |
| websocket64 | 60,048 | 33,659 | 6.386 | 8.171 | 2/3 |
| udp64 | 60,266 | 48,674 | 6.074 | 5.528 | 2/3 |
| tcp64 | 37,647 | 45,538 | 9.622 | 10.369 | 2/3 |
| tcp-large | 2,528 | 2,525 | 11.808 | 12.608 | 1/3 |
| tcp256 | 78,997 | 70,223 | 14.056 | 11.834 | 1/3 |

## Thread scheduling

Extract `raw.tar.gz` into `"$dest"` following the [archive instructions](../README.md). From the repository root in the same shell, run

```sh
python3 tests/paired_scheduler.py "$dest/matrix2" > "$dest/scheduler-recomputed.json"
python3 - reports/linux-20261222/matrix2/scheduler.json "$dest/scheduler-recomputed.json" <<'PY'
import json, sys
from pathlib import Path
# Normalize CPU and timing fields in milliseconds to a nanosecond.
a, b = [json.loads(Path(p).read_text(), parse_float=lambda v: round(float(v), 6))
        for p in sys.argv[1:]]
if a != b:
    sys.exit("scheduler results differ")
print("Scheduler results match at nanosecond precision")
PY
```

The compact directory in Git lacks the raw trial JSON and scheduling snapshots. Each delta covers threads observed in both snapshots. It excludes short-lived threads that exited within a trial. Waiting time measures time spent runnable without a CPU. It cannot distinguish lock contention from an idle wait for I/O. Summed thread times can exceed the wall-clock duration.

For tcp256, the four busiest kfik threads used 1,437–1,471 ms of CPU each in round one and 1,192–1,269 ms each in round three. Their individual scheduler waits rose from 62–112 ms to 628–762 ms. The run therefore shows balanced CPU consumption with considerable variation in scheduling delay. It does not establish a single cause of P99 latency. At 64 sockets only two tunnel workers carry most of the traffic.
