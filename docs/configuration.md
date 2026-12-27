# ACL & JSON Configuration, Middlewares & Hot Reload

`kfik` supports declarative **`.acl`** and **`.json`** configurations with full schema validation (`kfik validate`) and zero-downtime `SIGHUP` + file-watcher hot reload (`gateway/config.k`, `gateway/middleware.k`, `gateway/resilience.k`).

## Complete Production `gateway.acl` Example

```acl
entrypoints "web" {
  address = "0.0.0.0:80"
}

entrypoints "websecure" {
  address = "0.0.0.0:443"
  tls {
    cert_file = "/etc/kfik/certs/edge.crt"
    key_file  = "/etc/kfik/certs/edge.key"
    min_version = "1.2"
  }
}

middlewares "api_rl" {
  rate_limit {
    average = 200
    burst   = 400
    redis_url = "redis://127.0.0.1:6379/0"
  }
}

middlewares "api_cb" {
  circuit_breaker {
    expression = "NetworkErrorRatio() > 0.30"
    check_period = "5s"
    recovery_duration = "15s"
  }
}

routers "orders_api" {
  rule = "Host(`api.example.com`) && PathPrefix(`/v1/orders`)"
  service = "orders_svc"
  middlewares = ["api_rl", "api_cb"]
  entrypoints = ["websecure"]
  priority = 100
}

services "orders_svc" {
  load_balancer {
    pass_host_header = true
    health_check {
      path = "/healthz"
      interval = "5s"
      timeout = "2s"
    }
    servers = [
      { url = "http://10.0.1.10:8080", weight = 2 },
      { url = "http://10.0.1.11:8080", weight = 1 }
    ]
  }
}
```

## Supported Rule Predicates (Compiled at Load Time)

| Predicate | Fast Path / VM | Example |
| --- | --- | --- |
| `PathPrefix(...)` | O(1) Fast Path | `PathPrefix(\`/v1/chat\`)` |
| `Path(...)` | O(1) Fast Path | `Path(\`/healthz\`)` |
| `Host(...)` | O(1) Fast Path | `Host(\`api.kense.ai\`)` |
| `Method(...)` | Flat RPN VM | `Method(\`GET\`, \`POST\`)` |
| `Header(...)` / `HeaderRegexp(...)` | Flat RPN VM | `Header(\`X-Tenant\`, \`acme\`)` |
| `Query(...)` | Flat RPN VM | `Query(\`version\`, \`2\`)` |
| `HostSNI(...)` (L4 TCP) | TLS ClientHello Peek | `HostSNI(\`db.internal\`)` |
| Boolean combinators `&&`, `||`, `!`, `(...)` | Flat RPN VM | `Host(\`a.io\`) && (PathPrefix(\`/v1\`) || Header(\`X-Beta\`, \`1\`))` |

## Resilience, Security & Traffic Middlewares

- **Rate Limiting**: Lock-free local token bucket or distributed **Redis RESP2** atomic rate limiter (`gateway/resilience.k`).
- **Circuit Breakers & Retries**: Three-state breakers (`Closed` → `Open` → `Half-Open`), bounded retries with backoff, passive upstream ejection, and active HTTP/TCP health probes.
- **Traffic Management**: Weighted load balancing, service failover, asynchronous traffic mirroring, sticky cookies, path rewriting, header mutation, IP allow/deny lists, CORS, gzip/deflate/Brotli compression, optional static `.br`/`.gz` precompressed assets (`static_precompressed = true`), and LRU static file hosting.
- **Dynamic Providers**: File watcher, Docker Unix socket provider (`tests/docker_unix_contract.py`), Kubernetes Ingress/CRD/Box scaling (`gateway/box_scale.k`), and `kfik control` policy snapshot sync.

## Zero-Downtime `SIGHUP` Reload

```sh
# Validate before signalling production workers
kfik validate --config /etc/kfik/gateway.acl
kill -HUP "$(pidof kfik)"
```

All compiled routers, weighted service pools, and OpenSSL `SSL_CTX` certificate bundles swap atomically without closing in-flight connections.
