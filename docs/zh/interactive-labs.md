# 交互式原理实验室（6 组在线模拟器）

无需安装任何依赖，直接在浏览器中动手拆解 `kfik` 的路由虚拟机、反走私帧守卫、HTTP/2 单写合并、4-Worker 溢出调度、`k verify` 证明门禁与三层预算守恒模型。

## 1. 编译期 O(1) 快路径与扁平 RPN 布尔路由 VM

输入任意请求路径与 Host（或点击预设按钮），实时观察 `gateway/router.k` 何时命中 O(1) 快速路径、何时在定长栈上零分配执行 RPN 字节码。

<!-- KFIK_LAB:router_vm -->

## 2. 单遍 HTTP/1.1 反走私帧守卫

一键注入真实 RFC 9112 请求走私载荷（`TE+CL`、冲突双 `Content-Length`、非末尾 `chunked`、`obs-fold`），查看经 `k verify` 证明的 `http1_framing_is_safe` 如何以 fail-closed 逐项拦截。

<!-- KFIK_LAB:http1_smuggling -->

## 3. HTTP/2 单次写入合并与流控窗口模拟器

对比 `gateway/h2_relay.k` 单次写入 `HEADERS + DATA + TRAILERS` 与传统分帧写入的系统调用开销，并实时观察 `WINDOW_UPDATE` 自动补窗机制。

<!-- KFIK_LAB:h2_coalesce -->

## 4. L4 4-Worker 均衡溢出与 128 KiB Splice 调度器

不断追加 TCP/WebSocket 并发连接，观察 `primary_cap = 48` 奇偶绑核热路径、4 核溢出均衡，以及大流自动升级 128 KiB 零拷贝 `splice(2)` 的完整过程。

<!-- KFIK_LAB:tunnel_batch -->

## 5. `k verify --cross-check` 双求解器三阶段证明门禁

重播 4 个教学示例，观察合法契约、空真前提、弱规约与 HTTP/2 窗口超限。`2147483647 + 1` 的结果超过协议窗口上限，仍在 `i64` 范围内。执行 `make verify-native` 可检查 `domain/verified_kernel.k` 中的真实契约。

<!-- KFIK_LAB:k_verify_gate -->

## 6. 控制面三层预算守恒与委托单调收窄验证器

模拟「租户 → 项目 → 环境」三层请求单位原子预留、子令牌越权扩张拦截以及吊销列表过期时的 Fail-Closed 保护（`control_plane/budgets.k`、`control_plane/delegation.k`）。

<!-- KFIK_LAB:budget_delegation -->
