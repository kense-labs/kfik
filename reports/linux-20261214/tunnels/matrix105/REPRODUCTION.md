# Reproducing the three-way comparison

The original run overwrote `warmup.json` on each iteration. Only the last warmup
survives. Re-running the updated script creates one raw warmup per round, proxy
and profile, indexed separately in `warmups.jsonl`. These new runs cannot recover
the missing historical samples.

Use `scripts/compare-linux.sh` with a pinned reference checkout in `RUST_REPO`
containing `benchmarks/proxy-comparison/gateway.acl` and
`scripts/traefik-benchmark-config.py`. Record its commit and the image digest
alongside the new results. These fixtures are absent from this checkout.
Use the original release, proxy and load tool builds for a historical comparison
and keep the new output outside this archive.
