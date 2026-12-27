# ACL / JSON 配置、中间件与热重载

`kfik` 原生支持声明式 **`.acl`** 与 **`.json`** 配置，内置静态语义校验（`kfik validate`）以及 `SIGHUP` + 文件监听零中断热重载（`gateway/config.k`、`gateway/middleware.k`、`gateway/resilience.k`）。

## 生产级 `gateway.acl` 示例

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

## 支持的编译期路由谓词

| 谓词 | 执行路径 | 示例 |
| --- | --- | --- |
| `PathPrefix(...)` | O(1) 快路径 | `PathPrefix(\`/v1/chat\`)` |
| `Path(...)` | O(1) 快路径 | `Path(\`/healthz\`)` |
| `Host(...)` | O(1) 快路径 | `Host(\`api.kense.ai\`)` |
| `Method(...)` | 扁平 RPN VM | `Method(\`GET\`, \`POST\`)` |
| `Header(...)` / `HeaderRegexp(...)` | 扁平 RPN VM | `Header(\`X-Tenant\`, \`acme\`)` |
| `Query(...)` | 扁平 RPN VM | `Query(\`version\`, \`2\`)` |
| `HostSNI(...)`（L4 TCP） | TLS ClientHello 嗅探 | `HostSNI(\`db.internal\`)` |
| 布尔组合 `&&`、`||`、`!`、`(...)` | 扁平 RPN VM | `Host(\`a.io\`) && (PathPrefix(\`/v1\`) || Header(\`X-Beta\`, \`1\`))` |

## 弹性治理、安全中间件与动态发现

- **限流**：支持本地无锁令牌桶及分布式 **Redis RESP2** 原子限流器（`gateway/resilience.k`）。
- **熔断与重试**：三态熔断器（`Closed` → `Open` → `Half-Open`）、退避重试、被动异常摘除与主动 HTTP/TCP 健康探测。
- **流量治理**：加权均衡、服务故障转移、异步流量镜像、粘滞 Cookie、路径改写、头修改、IP 黑白名单、CORS、gzip/deflate/Brotli 压缩、可选静态 `.br`/`.gz` 预压缩资源（`static_precompressed = true`）与 LRU 静态文件托管。
- **动态 Provider**：文件监听、Docker Unix Socket（`tests/docker_unix_contract.py`）、Kubernetes Ingress/CRD/Box 扩缩容（`gateway/box_scale.k`）与 `kfik control` 策略快照同步。

## 零中断 `SIGHUP` 热重载

```sh
# 变更生效前先静态校验
kfik validate --config /etc/kfik/gateway.acl
kill -HUP "$(pidof kfik)"
```

编译后的路由表、上游均衡池与 OpenSSL `SSL_CTX` 证书上下文将原子替换，在途请求零中断。
