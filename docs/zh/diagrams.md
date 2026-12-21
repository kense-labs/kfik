# 6 张架构图解（双语浅色 / 原生深色矢量 SVG）

点击任意架构图（或右下角「放大查看」按钮）可进入高分辨率灯箱模式。所有矢量图均自带**浅色**与**原生深色**两套主题配色，切换网站明暗主题时自动无缝切换。

## 1. 纯 K 单二进制 DDD 分层架构

![kfik 纯 K 分层架构](../diagrams/svg/zh/kfik-layered-architecture.svg)

## 2. 分片 Edge Reactor、编译期 RPN 路由与 16 分片连接池

![Edge Reactor 流水线](../diagrams/svg/zh/edge-reactor-pipeline.svg)

## 3. L4 4-Worker 均衡溢出、128 KiB Splice 与 UDP64 批转发

![L4 隧道与 UDP64 流水线](../diagrams/svg/zh/l4-tunnel-udp-pipeline.svg)

## 4. HTTP/2 单写合并与 64 流直连 gRPC 多路复用

![HTTP/2 单写合并与直连 gRPC](../diagrams/svg/zh/h2-grpc-coalesce-pipeline.svg)

## 5. AI / Kense MaaS 网关与集成控制面拓扑

![AI MaaS 与集成控制面](../diagrams/svg/zh/maas-control-plane.svg)

## 6. 204/204 三引擎形式化验证与实测 CBMC 6.6.0 矩阵

![形式化验证矩阵](../diagrams/svg/zh/formal-verification-matrix.svg)
