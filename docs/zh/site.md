# kfik 文档站生成器

本站点由 `docs/site/build.py` 驱动构建，全面对齐 Kense KUI 设计体系（与 `KBoot` 和 `klang` 文档站共享同一视觉规范与交互架构）。

## 本地构建与零断链校验

```sh
# 1. 生成 6 组双语（EN + 中文）浅色矢量架构图
python3 docs/diagrams/generate_diagrams.py

# 2. 编译静态站并自动生成原生深色 SVG，同时执行零断链校验
python3 docs/site/build.py --out build/site --check

# 3. 本地预览
python3 -m http.server --directory build/site 8080
```

## 核心特性

- **与 KBoot 完全对齐的 KUI 视觉壳层**：顶栏岛式导航、6 套主题色预设 + 2D HSV 自定义取色器、可逆明暗主题切换、1:1 中英互切、`⌘K` 零依赖双语模糊搜索、目录抽屉、右侧大纲与矢量图灯箱。
- **Code Hike 风格 FLIP 逐行变形代码导览**：首页与架构页内置 6 步渐进式代码 Spotlight，带行焦点、`+` 增量轨与右侧批注引导线。
- **6 组零依赖交互式原理实验室**与 **5 维度交互式基准对比器**。
- **源码级高亮与 Go-to-Definition 跳转**：自动索引 `domain/`、`gateway/`、`control_plane/`、`native/` 全部符号并生成带行号的高亮源码页面。
- **Linux 安装脚本保留**：自动将仓库根目录 `install.sh` 同步发布至站点根路径 `/install.sh`。
