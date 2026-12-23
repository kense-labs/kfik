# 232/232 三引擎形式化验证、实测 CBMC 6.6.0 与 BCE 门禁

`kfik` 在每一次 CI 与版本发布中强制执行**三引擎数学形式化验证** —— 对 HTTP/1.1 反走私、HTTP/2 CVE 防护与流控窗口、HTTP/3（RFC 9114）/ QUIC 变长整数 / QPACK、WebSocket RFC 6455、OpenAI 计量、三层预算守恒与委托单调收窄实施零跳过证明。

![形式化验证矩阵](../diagrams/svg/zh/formal-verification-matrix.svg)

## 验证总览（`klang v0.9.1+708db40`）

| 验证引擎 | 范围与命令 | 实测结果 | 产物 |
| --- | --- | --- | --- |
| **引擎 1 · K 原生证明** | `k verify --cross-check --stats`（`builtin` + `Z3`）验证 `domain/verified_kernel.k` | **118 / 118 函数**（236 证明义务），`disagreements=0`，`vacuous=0`，`weak_spec=0`，`assumed_ffi=[]` | `verification/kfik.verify.lock`、`verification/kfik.cert.json`、`verification/kfik.sarif.json`、`verification/smt2/` |
| **引擎 2 · 实测 CBMC 6.6.0** | `make cbmc-verify`（`cbmc --signed-overflow-check --bounds-check --pointer-check --div-by-zero-check --unwind 17 --unwinding-assertions`） | **244 / 244 断言通过（0 失败）**，`VERIFICATION SUCCESSFUL` | `verification/kfik_bmc.c` |
| **引擎 3 · 网关 Z3** | `verification/prove.py` + `verification/mutations.py` | **112 / 112** 不变量证明 + **112 / 112** 变异体捕获 | `verification/prove.py`、`verification/mutations.py` |
| **引擎 3 · 线协议 Z3** | `scripts/prove-wire.py` | **2 / 2** 线协议帧证明 + **2 / 2** 变异体捕获 | `scripts/prove-wire.py` |
| **编译器 BCE 门禁** | `k build -O3 --lto --bce-test` | **100% PASS**（`bce-test: all annotations verified`） | `Makefile`（`bce-test`） |
| **形式化验证总计** | 三引擎合计 | **232 / 232 证明 + 244 / 244 CBMC** | Linux AMD64 & ARM64 CI 自动校验 |

## 已数学证明的核心安全性质

1. **HTTP/1.1 反走私与帧边界（`http1_framing_is_safe`、`http1_chunk_size_valid`）**：同时出现 `Transfer-Encoding` 与 `Content-Length`、冲突双 `Content-Length`、非末尾 `chunked` 与 `obs-fold` 必定以 fail-closed 拦截。
2. **HTTP/2 流控窗口与帧长（`h2_window_deduct`、`h2_window_add`、`h2_frame_len_valid`）**：在 RFC 9113 `<= 2^31 - 1` 窗口约束下零有符号溢出、零负窗口下溢。
3. **编译期路由与边界消除**：RPN 栈指针（`0 <= sp <= 32`）与快路径前缀切片零越界（热路径 `// bce:elide` 经 `--bce-test` 全量验证）。
4. **TLS SNI 解析与 4-Worker 溢出调度**：`ClientHello` SNI 偏移运算严格不越界，Worker 溢出选择恒落于 `[0, 3]`。
5. **控制面三层预算守恒与单调委托收窄**：组织/团队/密钥三级 TPM 预留零溢出零透支，子委托令牌绝不可扩大父级权限或 TTL。

## 本地一键复现

```sh
make verify-native                     # 118/118 k verify --cross-check + 冻结锁 + 离线证书 + claims
make cbmc-verify                       # 实测 CBMC 6.6.0（--unwind 17 --unwinding-assertions -> 0/244 失败）
make bce-test                          # 验证 -O3 --lto 下全部热路径 // bce:elide 边界消除注解
make formal                            # 112 项 Z3 证明 + 112 项变异体杀伤
python3 -B scripts/prove-wire.py       # 2 项线协议 Z3 证明 + 2 项变异体杀伤
```

立即在 [交互式原理实验室](interactive-labs.md) 中亲自操作 `k verify` 三阶段交叉验证门禁。
