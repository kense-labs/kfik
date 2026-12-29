# Local standalone Compose example

Place the matching **static** Linux musl release binary for this host at the
repository root as `kfik` (the Dockerfile copies it directly). Set distinct local
values for `WITNESS_TOKEN`, `CONTROL_ADMIN_TOKEN`, `CONTROL_AUDITOR_TOKEN`,
`CONTROL_USAGE_TOKEN` and `GATEWAY_NODE_TOKEN` in your shell.

```sh
docker compose -f deploy/compose.yaml config --quiet
docker compose -f deploy/compose.yaml up --build --wait
curl --fail http://127.0.0.1:8080/api/healthz
curl --fail http://127.0.0.1:8080/v1/chat/completions -H 'Content-Type: application/json' -d '{"model":"qwen-2.5","messages":[]}'
docker compose -f deploy/compose.yaml exec gateway cat /var/lib/kfik/usage/usage.offset
docker compose -f deploy/compose.yaml down
```

Allow a few seconds for the standalone JSONL spool to flush to `/v1/usage`.
The demo service provides primary and fallback HTTP servers on ports 18081
and 18082, plus TCP and UDP echo servers on 19000 and 19001. The gateway
publishes HTTP, TCP and UDP on loopback ports 8080, 9000 and 9001.

This example sends synthetic traffic over private Compose networks using HTTP,
including bearer-authenticated usage delivery and witness communication.
Use only disposable test credentials and data. For managed deployments with
dedicated TLS identities and a different usage contract see [kstack](kstack/README.md).
