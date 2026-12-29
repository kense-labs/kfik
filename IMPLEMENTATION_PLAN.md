# kfik Enterprise GA 实施计划

本计划最初以 `kfik v1.5.0` 为基线。当前按 `release.json` 中的 1.5.2 版本核验，目标是将 kfik 从
`production-candidate` 提升为可审计、可运维、可回滚的 Enterprise GA。
版本、工具链、验证结果和成熟度以 [`release.json`](release.json) 为机器可读来源，
企业门禁以 [`docs/ops/enterprise-ga-checklist.md`](docs/ops/enterprise-ga-checklist.md)
为准。

## 当前基线

- 数据面位于 `gateway/`，领域内核位于 `domain/`，控制面位于 `control_plane/`。
- 支持 HTTP/1.1、HTTP/2、HTTP/3、gRPC、WebSocket、SSE、TCP 和 UDP。
- 支持 Kense MaaS、MCP、A2A、预算准入、吊销、用量结算、审计见证和加密恢复。
- 当前发布证据包含 236 项形式化证明、244 项 CBMC 断言、K 原生 BCE 检查、21 套 K 单元测试和 40 个端到端测试脚本。
- 当前成熟度为 `production-candidate`。公开长稳压测、独立安全审计和生产采用仍需外部证据。

## 阶段一，基线与契约治理

1. 以 HEAD 提交和锁定的 klang 修订版建立可复现构建。
2. 将未提交改动分成独立变更集，所有变更通过完整 K 编译、单元测试、E2E 和跨架构检查后再合并。
3. 由 `release.json` 生成 README、能力矩阵、测试计数和性能摘要，消除版本与证据漂移。
4. 由 `.github/workflows/paired-maas.yml` 使用当前 K 二进制完成真实 `kstack`、OpenBao、恢复和 registry 联测。
5. 对 ACL、JSON 配置、快照、审计事件、用量队列、OpenAPI 和 SDK 建立版本兼容矩阵。

## 阶段二，安全与资源边界

1. 固化公网数据面、管理面、控制面、witness、KMS、Redis、Kubernetes 和供应链的威胁模型。
2. 生产默认使用 mTLS、私网或 loopback 管理面、凭据引用、证书轮换和过期拒绝。
3. 统一请求头、请求体、流、连接、空闲时间、上游超时、重试、解压和并发资源上限。
4. 增加 SSRF 出站策略、租户和 IP 限额、慢速请求防护、幂等重试约束和日志脱敏。
5. 每个变更的 K 入口都必须运行 `k verify <entry.k> --solver builtin --stats`，并记录编译器版本、验证范围、义务数量和结果。
6. 保留 CBMC、Z3、变异测试和 TLA/TLC，补充 H1、H2、H3、QUIC、WebSocket、gRPC、JSON 和 SSE 的 fuzz、属性及差分测试。

## 阶段三，数据面与压缩

1. 统一各协议的超时、取消、背压、排空、错误码和连接生命周期。
2. 保持现有 `compress` 中间件的配置兼容，增加 Brotli 动态压缩、静态 `.br/.gz` 预压缩、CPU 配额和并发压缩上限。
3. 保证 `Accept-Encoding`、`Vary`、ETag、Digest、Content-Length、Range、`no-transform`、SSE 和已有编码的语义正确。
4. 通过 HTTP/1.1、HTTP/2、HTTP/3 测试覆盖 q 值协商、缓存、Range、SSE、错误响应和压缩炸弹。

## 阶段四，控制面、灾备与运维

1. 采用单写者控制面和 fencing 保护的备用恢复模式，禁止无协调的多写者 SQLite。
2. 为 WAL、快照、审计链、用量队列和预算账本加入 schema version、迁移、完整性检查、在线备份和原子恢复。
3. 目标为普通控制状态 RPO 不超过 5 分钟、RTO 不超过 15 分钟，敏感审计和已确认用量保持零丢失。
4. 演练网络分区、磁盘满、Redis/KMS 故障、时钟偏移、证书过期、进程崩溃、OOM、重复 ACK、乱序事件、QUIC 丢包和滚动升级。
5. 保留 Prometheus，补齐 OpenTelemetry、W3C Trace Context、结构化脱敏日志、SLO、告警和 Runbook。

## 阶段五，Kubernetes 与供应链

1. 维护 `dev` 和 `production` Helm values。生产默认使用 ClusterIP，由 Ingress 或 Gateway API 暴露流量。
2. 生产默认启用非 root、只读根文件系统、drop ALL capabilities、seccomp、最小 ServiceAccount、NetworkPolicy、PDB、资源限制、拓扑分散和明确可写卷。
3. 使用 HTTP 健康探针、preStop 排空、滚动升级和回滚验证。
4. OCI 和安装包增加不可变 digest、SBOM、cosign 签名、SLSA provenance、依赖扫描、镜像扫描、许可证扫描和可复现构建。
5. 发布前运行 Helm、kubeconform、kube-score 或 Polaris、Trivy/Grype 和 cosign 验证。

## GA 门禁

```sh
make verify-native
make cbmc-verify
make bce-test
make formal
python3 -B scripts/prove-wire.py
make check
make test
make e2e
bash scripts/test-install.sh
```

在更新 `release.json` 为 `enterprise-ga` 前，还必须具备双架构构建、真实 MaaS 联测、协议互操作矩阵、fuzz 和混沌测试、24 小时以上专用硬件长稳压测、第三方安全审计签字以及真实生产部署与回滚记录。证据缺失、验证未知、扫描失败或回滚失败时保持 fail-closed。
