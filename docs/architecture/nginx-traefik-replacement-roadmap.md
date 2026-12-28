# Kfik nginx 与 Traefik 替代路线图

本文把 `kfik` 从高性能 AI 网关推进到可替代 nginx 与 Traefik 的开源边缘平台。目标保持纯 K 数据面和控制面实现，平台边界只允许现有的 TLS、QUIC、SQLite、压缩和操作系统接口。每个能力必须落在明确的 DDD 上下文中，并有可以重复运行的行为门禁。

## 目标定义

Kfik 需要同时满足四个条件。

1. 作为 HTTP、HTTPS、HTTP/2、HTTP/3、gRPC、WebSocket、SSE、TCP 和 UDP 的入口代理可以直接替代 nginx 的常见部署。
2. 作为 Kubernetes Ingress 和 Gateway API 实现可以直接替代 Traefik 的路由、发现、证书和滚动升级工作流。
3. 作为 AI 网关可以提供模型路由、预算准入、流式响应、用量结算、MCP 和 A2A 权限治理。
4. 作为生产平台可以在故障、升级、恢复和审计场景下给出可验证的安全边界和运维证据。

`release.json` 继续保持 `production-candidate`。长期压测、独立安全审计和生产采用证据仍是外部门禁。

## 当前已具备的基础

| 领域 | 当前实现 | 已有证据 |
| --- | --- | --- |
| 协议数据面 | HTTP/1.1、HTTP/2、HTTP/3、gRPC、WebSocket、SSE、TCP、UDP | `docs/ops/enterprise-capability-matrix.md`、双架构 E2E |
| AI 流量治理 | OpenAI 兼容 JSON/SSE、模型限制、预算、撤销、用量队列 | `gateway/inference*.k`、`gateway/admission.k`、控制面 E2E |
| 状态恢复 | 快照、WAL、审计链、用量队列、加密恢复、独立 Witness | `control_plane/recovery.k`、Kubernetes Recovery CI |
| 运维 | Prometheus、结构化日志、W3C/B3 trace、Helm、安全默认值、优雅排空 | `deploy/helm/kfik`、Recovery CI、协议排空套件 |
| 正确性 | Native K、CBMC、BCE、Z3、TLC、变异测试和真实网络 E2E | `.github/workflows/ci.yml`、`Makefile` |

## 关键缺口与退出门禁

### 1. Kubernetes Gateway API 上下文

**边界**

`gateway/kubernetes_ingress.k` 只负责资源观察和规范化。新的 `gateway_api.k` 负责 GatewayClass、Gateway、HTTPRoute、GRPCRoute、TCPRoute、TLSRoute、ReferenceGrant 和 BackendTLSPolicy 的领域模型。`gateway/reconciler.k` 负责把声明状态编译成不可变运行快照。数据面只消费快照，不直接读取 Kubernetes 对象。

**必须完成**

- Ingress v1、Gateway API v1、跨命名空间引用和状态条件的版本化解析
- 资源冲突、父引用、权重、匹配优先级和回滚的确定性规则
- Kubernetes API watch 断线重连、resourceVersion、书签和退避
- Gateway API conformance 子集测试和 k3d 实际控制器联测
- 旧 ACL 配置到 Gateway API 的无损迁移工具

**退出门禁**

同一组资源在三次 watch 重连、两次控制器重启和一次回滚后生成字节相同的快照。HTTPRoute、GRPCRoute、TCPRoute 和 TLSRoute 的 conformance 场景在 AMD64 与 ARM64 通过。快照编译器必须有 K `requires`、`ensures` 和 schema 迁移测试。

### 2. 配置与控制面上下文

**边界**

`control_plane` 负责期望状态、租户、证书、策略、预算和发布。`gateway` 只负责数据面执行。`witness` 负责独立审计确认。控制面写入采用单写者和 fencing token，数据面通过带 checksum 的不可变快照接收配置。

**必须完成**

- ACL、JSON、Gateway API 和控制面 API 的统一 schema registry
- v1.5 到后续版本的迁移、降级和原子回滚
- 配置 diff、审批、签名发布和可审计的生效确认
- 多副本控制面在网络分区时拒绝双写
- 证书和密钥引用的轮换、过期拒绝和最小权限

**退出门禁**

在进程崩溃、磁盘满、重复 ACK、乱序事件和时钟偏移场景下，恢复结果只能是旧快照或新快照之一。任何半写 WAL、错误 checksum 或过期 fencing token 都必须 fail closed。跨版本恢复测试要覆盖至少两个相邻版本和一次回滚。

### 3. nginx 迁移上下文

**边界**

新增 `gateway/migration` 只做配置解析、语义映射和差异报告，不进入请求热路径。迁移产物统一输出 Kfik ACL、Gateway API YAML 和验证报告。

**必须完成**

- nginx server、location、upstream、map、rewrite、proxy、TLS 和限流常用子集
- `proxy_pass`、header 规则、WebSocket、gRPC、SSE 和静态文件的映射
- 不能安全映射的指令必须给出阻断级错误和替代建议
- 迁移后对比 HTTP 状态、Header、缓存、Range、压缩和超时语义
- 提供无停机双写或影子流量验证脚本

**退出门禁**

固定的 nginx 代表性配置集逐项迁移。每个配置都有语义快照和真实网络差分结果。未知指令不能静默忽略，映射报告必须包含来源位置和风险等级。

### 4. Traefik 迁移与生态上下文

**边界**

新增 `gateway/providers` 统一 Docker、Kubernetes、文件和 Gateway API 事件模型。Provider 只生成领域命令，不能直接修改监听器或连接状态。

**必须完成**

- Traefik entryPoints、routers、services、middlewares、TLS options 和 certificatesResolvers 的映射
- Docker labels、file provider 和 Kubernetes IngressRoute 的兼容导入
- ACME HTTP-01、TLS-ALPN-01、DNS-01 的凭据引用和续期状态迁移
- 中间件链顺序、重试、熔断、限流、认证和 header 规则的差异报告
- Traefik 配置到 Kfik 配置的回滚工具

**退出门禁**

同一后端拓扑下，迁移前后必须通过协议、状态码、Header、证书选择、重试和排空差分测试。Provider 断线期间不得删除最后一个有效快照。

### 5. AI 网关上下文

**边界**

`gateway/inference` 负责模型选择、流式协议和 token 预算。`control_plane` 负责租户策略和账本。`gateway/usage` 负责本地持久化、批量提交和重放。三者用版本化事件连接，避免把计费逻辑混入 HTTP 解析器。

**必须完成**

- OpenAI、Anthropic 和通用 OpenAI-compatible 入口的统一错误与流式语义
- 模型、租户、区域和成本权重的确定性路由
- token、请求、延迟和错误的幂等用量事件
- 上游限流、预算耗尽、模型降级和长 SSE/gRPC 流的背压
- MCP 与 A2A 任务授权、撤销和审计关联

**退出门禁**

重复、乱序和断点重放不得造成重复扣费。流式响应在取消、上游错误和网关滚动升级后必须产生完整审计结论。预算拒绝和撤销必须在数据面 fail closed。

### 6. 安全与可观测性上下文

**必须完成**

- 明确公网、管理面、控制面、Witness、KMS、Redis 和 Kubernetes 的信任边界
- SSRF 出站策略、DNS rebinding 防护、租户隔离和 IP/连接/请求体上限
- W3C Trace Context、日志脱敏、Prometheus SLO、告警和故障 Runbook 的统一字段
- fuzz、协议属性测试和差分测试进入独立 CI 门禁
- SBOM、SLSA、cosign、Trivy、许可证和依赖扫描绑定同一 release digest

**退出门禁**

所有外部输入都能追溯到拒绝或放行原因。敏感字段不会出现在日志、trace 或审计之外的证据中。扫描结果和发布制品通过 digest 关联，未知结果阻止发布。

## 实施顺序

### P0，先形成替代闭环

1. Gateway API 领域模型、快照编译器和 k3d watch 重连
2. nginx/Traefik 配置导入器的只读差异报告
3. 配置签名发布、旧快照回滚和 Provider 断线保护
4. 把迁移、Gateway API 和恢复场景接入双架构 CI

### P1，扩大生产覆盖

1. Gateway API conformance 的 HTTP、gRPC、TCP、TLS 路由
2. ACME 三种挑战模式和证书轮换演练
3. SSRF、DNS rebinding、fuzz 和协议差分门禁
4. AI 多供应商路由、成本策略和用量事件重放

### P2，证明替代性

1. nginx 与 Traefik 代表性配置集的公开迁移报告
2. 24 小时以上专用硬件长稳压测和资源漂移报告
3. 独立安全审计签字与修复复核
4. 真实生产部署、升级、故障恢复和回滚案例

## 设计约束

- 新逻辑优先使用纯 K，平台接口保持窄小且可替换
- 每个 K 入口都必须有 `requires`、`ensures` 或 `invariant`
- 不在数据面直接依赖 Kubernetes API、SQLite schema 或外部控制器细节
- 不以文档声明替代行为测试、形式化验证或真实网络演练
- 在 P2 的外部证据完成前，`release.json` 和所有发布文档保持 `production-candidate`
