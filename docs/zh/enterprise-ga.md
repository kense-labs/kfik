# 企业 GA 成熟度与 3 项外部开放门禁

`kfik` 通过 [`scripts/check-enterprise-ga-status.py`](https://github.com/kense-labs/kfik/blob/main/scripts/check-enterprise-ga-status.py) 与 [`release.json`](../../release.json) 强制执行**诚实的 Fail-Closed 成熟度声明**。当前版本 `v1.4.0` 明确标注为 **`production-candidate`** —— 在三项外部运营门禁获得独立签署前，绝不提前宣称 `enterprise-ga`。

## 已全部达标的工程与验证门禁

| 门禁项 | 状态 | 实测证据 |
| --- | :---: | --- |
| 三引擎形式化数学验证 | **已达标** | **204/204** 证明（`102` 原生 `k verify --cross-check` + `102` Z3/变异体）+ **实测 CBMC 6.6.0**（`218/218` 零失败）+ `--bce-test` |
| 单元测试与真实 E2E 套件 | **已达标** | **16/16** K 单元测试 + **34/34** 真实网络 E2E 套件 + Linux `install.sh` 验证 |
| Linux 双架构全产物交付 | **已达标** | Linux AMD64 / ARM64 glibc + 静态 musl 二进制 + 多架构 GHCR OCI + Helm Chart |
| 12 协议全维度性能领先 | **已达标** | **`all_lead=True`**（吞吐与 P99 **12/12** 双领先 Traefik 3.7.19 与前代 Rust `kfik`） |
| 实验室长稳压测与零泄漏 | **已达标** | **45 分钟（2,700 s）** 压测：**2.544 亿** 请求、**0** 错误、RSS 漂移 **-652 KiB**、**0** FD 泄漏 |

## 3 项保持开放的外部运营门禁（宣布 Enterprise GA 前必需）

1. **`published-long-soak`**（`Open`）—— 公开的 24 小时以上类生产环境连续长稳压测报告。
2. **`independent-security-review`**（`Open`）—— 第三方独立密码学与协议安全审计签字（`review_status = signed`）。
3. **`production-adoption`**（`Open`）—— 外部生产环境实际稳定运行记录。

## 详细治理文档

- [企业 GA 准入清单 (EN)](../ops/enterprise-ga-checklist.md)
- [企业级能力矩阵 (EN)](../ops/enterprise-capability-matrix.md)
- [`release.json`](../../release.json)
