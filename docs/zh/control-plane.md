# 控制面、审计见证与加密灾备

`kfik` 将多 Worker **集成控制面**、**Registry 编译器**、**独立审计见证（Witness）**与 **加密灾备恢复（Recovery）**全部封装在同一个静态 Linux 二进制中（`control_plane/`）。

![AI MaaS 与集成控制面](../diagrams/svg/zh/maas-control-plane.svg)

## 1. 集成控制面（`kfik control`）

- **SQLite 多 Worker 持久化**：原生管理租户身份、策略、三层预算、用量账本、发布滚动与策略快照，零外部数据库集群依赖。
- **Argon2id Kense Key 准入**：基于 OpenSSL 3.2+ `EVP_KDF` Argon2id 校验密钥，并强制执行 **Fail-Closed 吊销时效检查** —— 吊销快照过期时立即拒绝访问（HTTP 503），杜绝已吊销凭证继续放行。
- **三层预算守恒**（`control_plane/budgets.k`）：`/v1/budgets` 使用 `tenant` → `project` → `env` 三层请求预算。`limit_requests` 设置上限，每次操作按 `units` 预留请求单位。网关 TPM 限流另行配置。
- **单调委托权限收窄**（`control_plane/delegation.k`）：子令牌只能严格收窄 TTL、允许模型与限流配额，绝不允许越权扩张（经 `tests/control_plane_budget_delegation_e2e.py` 端到端实测）。

## 2. OpenAPI / ACL / SDK 注册编译器（`kfik registry`）

```sh
kfik registry --config deploy/kstack/control.json --out ./dist/registry
```

将控制面服务契约编译为确定性、带校验和的产物：
- OpenAPI 3.1 规约（`openapi.json`）
- 边缘 ACL 路由束
- Rust 与 Go 强类型客户端 SDK 桩代码与清单

## 3. 独立审计见证（`kfik witness`）

每一次密钥签发、吊销、策略发布与预算变更都会追加至 **Ed25519 哈希链审计日志**，并锚定至独立运行的 `kfik witness` 进程（`control_plane/witness.k`）。任何篡改或截断历史审计记录的行为都会破坏哈希链校验。

## 4. `flock` 围栏 X25519 `age_v1` 加密灾备（`kfik recovery`）

交接前准备接收者公钥文件 `recipients.txt`。恢复时使用匹配的 `key.txt`，在 `replacement.json` 中配置空目标与原见证服务，将见证读取凭据注入环境变量 `RECOVERY_WITNESS_READER`。

```sh
# 导出加密灾备交接包
kfik recovery handoff --config control.json --recipients recipients.txt --archive backup.age

# 在替代控制面节点原子恢复
kfik recovery restore --config replacement.json --archive backup.age \
  --identity key.txt --witness-reader-env RECOVERY_WITNESS_READER
```

灾备快照对 SQLite 检查点施加独占 `flock` 围栏，并使用纯 K 实现的 X25519 `age_v1` 原生加密归档（`control_plane/age_v1.k`、`control_plane/recovery.k`）。

前往 [交互式原理实验室](interactive-labs.md) 在线测试三层预算守恒与委托收窄不变量。
