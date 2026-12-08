# AuditGuard M2 架构调研与设计蓝图（二）：一线工业化前端技术栈选型与工程基建流

> **文档状态**：RFC / Engineering Architecture Spec (M2 Pre-Code Blueprint)  
> **对齐真值源**：`AGENTS.md`（`.venv` 虚拟环境规范）、`docs/architecture_checklist.md`（第六维：造轮子 vs. 成熟生态）、`pyproject.toml`、`src/auditguard/schemas.py`  
> **方法论原则**：严禁静默偏向；以“8 维正交评估框架 + AuditGuard 业务动态推导”选出最优工程路线，并建立对标后端 `ruff + pytest + Pydantic SSOT` 的前端工业化防线。

---

## 一、三条主流技术路线深度横向对比（8 维正交评估）

在 Python AI Agent 项目走向可视化交付时，业界存在三条泾渭分明的技术路线。为避免凭直觉盲目跟风，我们先定义 **8 个正交工程评估维度**，再紧密结合 AuditGuard M2 的真实业务诉求（三栏高密度分屏复核、四步有界流水线流式亮灯、`Decimal` 精确金额契约、双账本 Evals 图表、Windows 本地单机丝滑演示）进行量化打分与推导。

### 1.1 候选路线定义

- **路线 A：Python 原生快速 UI（Streamlit / NiceGUI / Reflex）**
  - *代表形态*：纯 Python 声明式脚本，状态驻留 Python 进程，通过 WebSocket 全量/增量重跑脚本刷新网页。
- **路线 B：轻量化服务端驱动 HTML（FastAPI + Jinja2 + HTMX + Alpine.js + Tailwind CSS）**
  - *代表形态*：后端渲染 HTML 片段（Hypermedia-Driven），浏览器通过 `hx-post` / `hx-swap` 局部替换 DOM，辅以少量内联脚本管理弹窗。
- **路线 C：一线工业级前后端分离（FastAPI BFF + React 19 + TypeScript 5 + Vite + Tailwind CSS + shadcn/ui + TanStack Query + Recharts）**
  - *代表形态*：FastAPI 专注输出强类型 JSON REST + SSE 流式协议；前端采用现代 React 生态完成组件化渲染、服务端缓存同步与编译期静态类型校验；生产态打包为纯静态资源由 FastAPI 单端口托管。

---

### 1.2 8 维硬核横向打分矩阵（满分 5.0 分）

| 评估维度（权重与核心拷问） | 路线 A：Python 原生 UI (Streamlit / NiceGUI) | 路线 B：服务端驱动 (FastAPI + Jinja2 + HTMX) | 路线 C：工业级前后端分离 (FastAPI + React + TS + shadcn) | 紧扣 AuditGuard 场景的动态推导依据 |
| :--- | :---: | :---: | :---: | :--- |
| **1. 求职作品集含金量**<br>*(AI Agent 应用工程师 & FDE 岗)* | **2.0 / 5**<br>*(典型算法 Demo 标签)* | **3.5 / 5**<br>*(后端全栈加分，但非主流 AI SaaS 栈)* | **5.0 / 5**<br>*(全球一线 AI 应用与 FDE 绝对标准栈)* | AI 应用工程师与 FDE（Forward Deployed Engineer，驻场交付工程师）核心考察“能否把 Agent 嵌入企业真实生产工作台”。90% 初级简历全是 Streamlit/Gradio，一眼被归为“玩具 Demo”；`FastAPI + React + TS + shadcn/ui` 直接对齐硅谷与国内一线大厂生产标准。 |
| **2. 视觉上限与定制自由度**<br>*(反 AI 味、三栏分屏与精细交互)* | **1.5 / 5**<br>*(布局僵硬，Streamlit 味极重)* | **4.0 / 5**<br>*(CSS 自由，但复杂联动组件手写累)* | **5.0 / 5**<br>*(像素级可控，直接复用金融级无头组件)* | 文档 1 设计的“左队列 (`J/K` 键盘导航) + 中四步流水线短路动画 & `POL-x.y` 同屏高亮 + 右 SoD 守卫面板”，在 Streamlit 中会因每次点击触发整页 `rerun` 而闪烁卡顿；路线 C 借助 `shadcn/ui (Radix Primitives)` 原生具备无障碍抽屉、Popover、虚拟表格与精准状态过渡。 |
| **3. 前后端类型契约严密性**<br>*(对齐 `schemas.py` 防字段漂移)* | **3.0 / 5**<br>*(同进程 Python，但缺 HTTP 边界契约)* | **2.0 / 5**<br>*(Jinja2 模板字符串弱类型，重构易炸)* | **5.0 / 5**<br>*(Pydantic → OpenAPI → TS 编译期强锁死)* | AuditGuard 已有极严密的 Pydantic v2 契约（`AuditExecutionTrace`、`HumanOverrideRecord`、`EvalSummaryReport`）。路线 B 的 Jinja2 模板拼错 `trace.llm_usage.prompt_cache_hit_tokens` 只能在运行时渲染报错；路线 C 通过 `openapi-typescript` 在 `tsc --noEmit` 编译期 100% 拦截。 |
| **4. 长耗时流式交互体验**<br>*(Live 模式 1~15s 审单与 40 题跑批)* | **2.5 / 5**<br>*(同步阻塞易假死，并发隔离弱)* | **3.5 / 5**<br>*(HTMX SSE 插件可用，但细粒度状态难管)* | **5.0 / 5**<br>*(Fetch/SSE 流式状态机 + 断点取消自如)* | Live 模式下单笔审单（含指数退避重试）最坏耗时可达十余秒，40 题全量 Evals 耗时 20~45 秒。路线 C 可用 `AbortController` + `ReadableStream/EventSource` 精确驱动 `Step 1 → Step 4` 逐级亮灯、实时进度条及熔断器（`ABORTED`）即时告警横幅。 |
| **5. Windows 本地一键启动体验**<br>*(开发联调与无 Node 面试官演示)* | **4.5 / 5**<br>*(单 Python 命令启动)* | **4.5 / 5**<br>*(单 FastAPI 进程启动)* | **4.5 / 5**<br>*(开发期双进程脚本；**交付态单 Python 进程托管静态产物**)* | 传统认知误以为前后端分离启动麻烦。实际上路线 C 在 `vite build` 后生成纯静态 `dist/` 目录，可由 FastAPI 直接挂载到 `/` 根路径——面试官克隆仓库后**仅需 `.\.venv\Scripts\python.exe -m auditguard.web` 一条命令、单端口即可打开完整工作台**，体验完全拉齐路线 A/B！ |
| **6. AI Coding Agent (`agy`) 生成准确度**<br>*(语料丰度与自检闭环能力)* | **3.5 / 5**<br>*(API 变动快，自定义 CSS Hack 易翻车)* | **3.0 / 5**<br>*(HTML 模板字符串缺乏静态类型反馈)* | **5.0 / 5**<br>*(训练语料最丰富 + TS 编译器即时纠错)* | 这是一个极关键的工程事实：大模型在 `React + TypeScript + Tailwind + shadcn/ui` 上的训练语料质量冠绝全行业，且拥有 **`tsc` 类型检查 + `Vitest` + `Playwright`** 三道机器可自检闭环，`agy` 生成一次通过率远高于手写 Jinja2/HTMX 胶水脚本。 |
| **7. 后续扩展成本**<br>*(多视图状态共享、图表钻取、导出)* | **1.5 / 5**<br>*(超过 3 个复杂视图后 `session_state` 变泥潭)* | **2.5 / 5**<br>*(客户端交互越复杂，JS 补丁越碎)* | **5.0 / 5**<br>*(模块化架构，M3 接入发票 OCR 零重构)* | M2 包含 4 大视图及丰富的交互图表（双口径柱状对比、缓存漏斗、拆单窗口堆叠条）；未来 M3 若扩展发票图片 OCR 框选对照（Bounding Box Canvas），唯有路线 C 能平滑承接。 |
| **8. 学习曲线（针对非前端科班负责人）**<br>*(心智负担与掌控成本)* | **5.0 / 5**<br>*(零前端概念)* | **3.5 / 5**<br>*(需懂 HTML/HTTP 局部替换机制)* | **3.0 / 5**<br>*(需掌握约 8 个核心前端工程概念)* | 路线 C 唯一的代价是构建工具链概念较多。但负责人无需手背 CSS 语法，只需掌握**组件状态流、OpenAPI 类型同步、Server/Client 状态边界**三大架构抓手（详见文档 5 速通笔记），即可高效统御 AI 编码与 Code Review。 |
| **综合加权推荐度** | **2.7 / 5.0 (淘汰)** | **3.3 / 5.0 (备选淘汰)** | **4.8 / 5.0 (强烈推荐)** | **路线 C 在求职溢价、契约严密性、视觉上限与 AI 协同编码准确度上形成压倒性优势。** |

---

### 1.3 明确选型裁决与其余路线的放弃/触发边界（防静默裁剪）

- **最终推荐裁决**：坚定选择 **路线 C（FastAPI BFF + React + TypeScript + Vite + Tailwind CSS + shadcn/ui + TanStack Query + Recharts）**，并配套**“开发期 Vite 热重载代理 + 交付期 FastAPI 单进程静态托管预构建产物”**混合部署机制。
- **路线 A（Streamlit / NiceGUI）显式放弃理由与唯一触发条件**：
  - *放弃理由*：无法实现高密度三栏分屏无闪烁交互，缺乏 HTTP REST API 边界导致无法沉淀通用后端服务，且在 AI 应用工程师面试中极易被贴上“只会写 Notebook/脚本 Demo”的负面标签。
  - *仅在何种极端条件下触发启用*：仅当需要在 **2 小时内** 验证某个一次性内部算法调试脚本、且明确不对外演示、不计入作品集时，才允许临时使用。
- **路线 B（FastAPI + Jinja2 + HTMX）显式放弃理由与唯一触发条件**：
  - *放弃理由*：模板层丧失编译期类型安全，处理 Evals 双账本动态图表钻取、客户端表单草稿保护、复杂 SSE 四步动画状态机时需手写大量脆弱的 DOM 操作脚本，AI Agent 代码自检闭环弱于 TypeScript。
  - *未来何种条件下可考虑*：仅在构建纯展示型静态管理后台（无复杂客户端图表联动与多步骤实时流式反馈）、且团队严格禁止引入 Node.js 构建流水线时考虑。

---

### 1.4 路线 C 内部关键子库选型对比（第六维：造轮子 vs. 成熟生态）

严格对照 `docs/architecture_checklist.md` 第六维要求，对路线 C 内部核心组件进行显式对比：

| 子领域职责 | 选定方案 | 备选成熟方案 / 手写方案对比 | 选定理由与未来切换触发条件 |
| :--- | :--- | :--- | :--- |
| **UI 基础组件体系** | **`Tailwind CSS` + `shadcn/ui` (基于 Radix UI) + `Lucide React`** | *对比 Ant Design / MUI*：自带浓重传统后台既定样式，覆盖定制金融风极痛苦；<br>*对比纯手写弹窗/下拉框*：极易漏掉键盘焦点捕获（Focus Trap）、`Esc` 关闭与无障碍属性。 | `shadcn/ui` 源码直接拷入仓库 `frontend/src/components/ui/`，无黑盒运行时包锁定，100% 适配文档 1 的浅色 FinTech Design Tokens，且是当前硅谷 AI 产品与 `agy` 生成准确率最高的黄金组合。 |
| **服务端状态与请求缓存** | **`TanStack Query v5` (`@tanstack/react-query`)** | *对比手写 `useEffect + fetch + useState`*：手写极易出现竞态覆盖（快速点两张单旧响应覆盖新响应）、漏写 `loading/error` 态、特批提交后忘记刷新待审队列计数。 | 自动接管请求去重、竞态取消、错误重试与**声明式缓存失效**（如特批成功后一行 `invalidateQueries(['claims'])` 自动同步左栏队列、顶栏待审角标与黑匣子日志）。 |
| **客户端路由管理** | **`React Router v7` (轻量 SPA 声明式路由模式)** | *对比 Next.js (SSR 全栈框架)*：Next.js 引入额外的 Node.js 服务端运行时，破坏 Python FastAPI 作为唯一后端真值源的清晰架构；<br>*对比 TanStack Router*：文件路由代码生成对首次接触前端的架构师稍显陡峭。 | AuditGuard 仅 4 大核心视图（`/playground`, `/reviews`, `/evals`, `/audit-trail`）加 URL Query 筛选参数，`React Router` 纯客户端模式打包成纯静态文件即可由 FastAPI 直接托管，心智最清晰。 |
| **数据可视化图表** | **`Recharts`** | *对比 Apache ECharts*：ECharts 包体积偏大（~1MB），配置项为巨型命令式 JSON，风格偏传统政企大屏；<br>*对比手写 SVG*：坐标轴自适应与 Tooltip 交互造轮子成本高。 | `Recharts` 基于声明式 React 组件且原生无缝融入 `shadcn/ui` Chart 色彩变量体系，渲染双口径对比柱状图、六大考区条形图与缓存成本漏斗极度清爽；**触发切换条件**：未来若需渲染 >10,000 点高频实时 K 线或复杂关系图谱时，局部按需引入 ECharts Canvas。 |
| **高密度数据表格** | **`TanStack Table v8` (Headless 无头表格引擎)** | *对比手写 `<table>` 循环*：排序、多列筛选、行选中高亮、列宽固定与虚拟滚动手写维护成本高。 | 只管表格状态与排序分页逻辑、不绑死任何丑陋内置样式，完美配合我们的 `36px` 紧凑行高与 `tabular-nums` 金额右对齐规范。 |

---

## 二、一线工业级前端工程基建规范（对标后端 `ruff` + `pytest` + `spec.md`）

我们的后端已经建立了极高的工程洁癖（`schemas.py` 冻结契约、`ruff` 静态检查、`pytest` 确定性全覆盖）。前端绝不能沦为“能跑就行”的法外之地，必须建立**对称的五道工业级质量门禁**。

### 2.1 前后端零冲突 Monorepo 目录结构蓝图

在不触碰现有 `src/auditguard/{schemas,rules,agent,audit_log}.py` 核心签名、不污染现有 `tests/` 与 `evals/` 的前提下，采用如下清晰的 Monorepo 分层结构：

```text
auditguard-agent/
├── pyproject.toml                     # Python 依赖与构建配置（M2 仅经审批后新增 fastapi, uvicorn）
├── AGENTS.md                          # 全局编码前四步架构门禁与 .venv 铁律
├── data/
│   └── policy_v1.md                   # 企业报销制度真值源 (12 条合法条款 + POL-9.9 缩进反例)
├── evals/
│   ├── dataset_v1.jsonl               # 40 题六考区黄金评测集
│   ├── run_eval.py                    # 双口径量化评测与熔断引擎
│   └── reports/                       # Markdown 与结构化 JSON 评测归档报告
├── logs/                              # Append-only JSONL 审计日志与 SQLite 读索引库
├── scripts/
│   ├── export_openapi.py              # 无服务器导出 FastAPI openapi.json 契约脚本
│   └── dev.ps1                        # Windows PowerShell 前后端一键联调/检查脚本
├── src/
│   └── auditguard/
│       ├── schemas.py                 # [既有 M1 核心] 领域数据契约 SSOT
│       ├── rules.py                   # [既有 M1 核心] 确定性规则引擎 SSOT
│       ├── agent.py                   # [既有 M1 核心] 四步有界总控与防注入编排
│       ├── audit_log.py               # [既有 M1 核心] JSONL 审计留痕与四道特批硬守卫
│       └── web/                       # [M2 新增 BFF 层] 纯薄层 HTTP/SSE 适配与读模型索引
│           ├── __init__.py
│           ├── app.py                 # FastAPI 应用工厂、全局异常脱敏中间件、静态文件托管
│           ├── api_schemas.py         # BFF 专属请求/响应包装契约（分页、错误包、SSE 事件、幂等键）
│           ├── store.py               # SQLite 读索引投影层（与 JSONL 协同，支撑毫秒级分页与 Rule B 历史查询）
│           └── routers/
│               ├── claims.py          # 单笔审单(含 SSE)、待审队列查询、人工特批写接口
│               ├── evals.py           # 评测报告读取、实时批量跑批与中断控制接口
│               ├── policies.py        # 制度全文与 POL-x.y 精确条款定位接口
│               ├── audit_trail.py     # 只读审计黑匣子检索与 CSV/JSONL 导出接口
│               └── system.py          # 健康检查、Mock/Live 模式探测与演示预置用例接口
├── tests/
│   ├── ...                            # [既有 Python 单元测试]
│   └── web/                           # [M2 新增] FastAPI TestClient 接口契约、幂等、409/422 守卫单测
└── frontend/                          # [M2 新增] 独立工业级前端工作区
    ├── package.json                   # 前端依赖、契约生成与门禁脚本
    ├── pnpm-lock.yaml                 # 确定性依赖锁文件（严禁手改）
    ├── tsconfig.json                  # TypeScript 严格模式配置 (strict: true)
    ├── biome.json                     # 极速 Lint + 格式化一体化规则（前端版 Ruff）
    ├── vite.config.ts                 # Vite 构建与 /api 开发反向代理配置
    ├── playwright.config.ts           # E2E 真实浏览器验收测试配置
    ├── openapi.json                   # 由后端自动导出的只读契约快照（纳入 Git 追踪防漂移）
    ├── src/
    │   ├── api/
    │   │   ├── generated/
    │   │   │   └── schema.d.ts        # [自动生成·严禁手改] openapi-typescript 1:1 类型定义
    │   │   ├── client.ts              # openapi-fetch 强类型请求实例、超时与统一错误拦截器
    │   │   └── queries.ts             # TanStack Query Keys 与 Hooks 集中管理
    │   ├── components/
    │   │   ├── ui/                    # shadcn/ui 原子无头组件（Button, Badge, Table, Drawer...）
    │   │   ├── layout/                # 侧边导航、全局 Mock/Live 模式顶栏、角色切换器
    │   │   ├── pipeline/              # 四步流水线步进器、零 Token 短路旁路线、拆单 3 日窗口图
    │   │   └── policy/                # POL-x.y 可点击胶囊与制度原文高亮对照抽屉
    │   ├── pages/
    │   │   ├── PlaygroundPage.tsx     # 视图 1：实时审单沙盒与预设攻防演示台
    │   │   ├── ReviewWorkbenchPage.tsx# 视图 2：三栏分屏复核与 SoD 特批工作台
    │   │   ├── EvalsDashboardPage.tsx # 视图 3：双口径回测大盘与 Token 经济账看板
    │   │   └── AuditTrailPage.tsx     # 视图 4：不可抵赖只读审计黑匣子
    │   ├── lib/
    │   │   ├── money.ts               # 定点数金额纯字符串格式化工具（严禁 Number 浮点算账）
    │   │   └── formatters.ts          # UTC/本地双时区时间戳、延迟分位数格式化
    │   └── main.tsx                   # React 应用挂载与 QueryClientProvider 入口
    ├── tests/                         # Vitest 组件与工具函数单测（如金额精度、XSS 转义断言）
    └── e2e/                           # Playwright 端到端核心业务路径自动化测试
```

---

### 2.2 前后端工程工具链精准对标表

为了让熟悉 Python 后端的负责人瞬间建立直觉，前端每一项工具均与我们现有的后端防线严格一一对应：

| 工程质量维度 | Python 后端现有工具链 | M2 前端工业级工具链选型 | 关键强制规则与选型理由 |
| :--- | :--- | :--- | :--- |
| **包与虚拟环境隔离** | `.venv` + `pyproject.toml` | **`pnpm` (推荐)** *(备选 `npm`)* | `pnpm` 采用全局内容寻址硬链接，在 Windows 下磁盘占用仅为 `npm` 的 1/3、安装速度快 3 倍，且默认**禁止幽灵依赖**（未在 `package.json` 声明的间接包无法 `import`）。*注：Windows PowerShell 若遇 `.ps1` 执行策略限制，统一调用 `pnpm.cmd` 或通过 `corepack` 驱动。* |
| **静态类型契约门禁** | `Pydantic v2` (`StrictBool`, `extra="forbid"`, `frozen=True`) | **`TypeScript 5.x`** (`tsc --noEmit`) | `tsconfig.json` 强制开启 `"strict": true`、`"noUncheckedIndexedAccess": true`、`"noImplicitOverride": true`；**代码库严禁出现裸 `any` 类型**。 |
| **极速 Lint 与格式化** | **`Ruff`** (`ruff check` + `ruff format`) | **`Biome`** (`@biomejs/biome`) | 传统 `ESLint + Prettier` 需装十几个插件且速度慢、规则常冲突；**`Biome` 就是前端界的 `Ruff`**（同为 Rust 编写的单二进制极速工具，毫秒级同时搞定 Lint + 格式化，配置仅一个 `biome.json`）。 |
| **单元与组件逻辑测试** | **`pytest`** (`tests/`) | **`Vitest` + `@testing-library/react`** | `Vitest` 与 Vite 共享同一套配置，启动耗时 <500ms；专门用于测纯逻辑（定点数字符串金额渲染、错误码映射）与关键受控组件（特批面板 SoD 禁用态、纯数字理由拦截态）。 |
| **真实浏览器端到端验收** | `evals/run_eval.py --mode mock` | **`Playwright`** (Chromium Headless) | 在 Mock 离线模式下自动拉起 FastAPI + 前端，真实模拟点击预设用例、核验四步亮灯、点击 `POL-3.1` 弹窗、提交特批与拦截 409 重复提交，确保全链路零断层。 |

---

### 2.3 单一事实来源（SSOT）契约同步方案：彻底消灭前后端字段漂移

前后端分离项目最常见的低级事故是：后端把 `prompt_cache_hit_tokens` 改了名或把 `Decimal` 序列化成了 `string`，前端手写的 TypeScript `interface` 还是旧字段或写了 `number`，上线一跑直接白屏 `Cannot read properties of undefined`。

我们采用 **Backend-First OpenAPI Codegen（后端契约驱动自动生成流水线）**，从物理机制上根绝此类故障：

```mermaid
flowchart LR
    A["src/auditguard/schemas.py & api_schemas.py\n(Pydantic v2 唯一事实来源 SSOT)"] -->|"1. scripts/export_openapi.py\n(无需起端口，直接导出 app.openapi())"| B["frontend/openapi.json\n(OpenAPI 3.1 静态契约快照)"]
    B -->|"2. pnpm openapi-typescript\n(毫秒级 AST 代码生成)"| C["frontend/src/api/generated/schema.d.ts\n(只读 TS 类型定义，严禁手改)"]
    C -->|"3. openapi-fetch 泛型绑定"| D["frontend/src/api/client.ts\n(路径、入参、响应、错误包全自动补全与校验)"]
    B -.->|"CI / pytest 契约漂移守卫"| E["test_openapi_contract_up_to_date.py\n(若后端改了 Schema 未重新生成则测试直接红灯)"]
```

#### 核心工程细节（为什么这套方案是工业级天花板）：
1. **无服务器离线导出契约**：`scripts/export_openapi.py` 只需执行 `.\.venv\Scripts\python.exe scripts/export_openapi.py`，内部导入 `create_app().openapi()` 即可将最新 `openapi.json` 写入 `frontend/openapi.json`，不依赖任何运行中的端口或外部 API Key。
2. **`Decimal` 金融精度在 OpenAPI 3.1 中的无损映射**：
   - Pydantic v2 在 `model_dump(mode="json")` 与 OpenAPI 3.1 导出中，默认将 `Decimal` 映射为 `{"type": "string", "pattern": "..."}`（或在请求体支持 `number | string`、在响应体固定为 `string`）。
   - 我们将在 BFF 响应模型中**强制锁定所有 `Decimal` 响应字段序列化为 `string`**（如 `"amount": "1560.00"`, `"amount_diff": "360.00"`），`openapi-typescript` 生成的 TS 类型即为 `string`，从类型层面阻止前端程序员不小心对其做 JS 浮点数加减！
3. **pytest 契约防漂移测试（Contract Drift Guard）**：
   - 在 `tests/web/test_openapi_sync.py` 中增加一条 5 行断言：对比内存中实时生成的 `app.openapi()` 与磁盘上的 `frontend/openapi.json` 是否完全一致。只要改了后端字段却忘了同步前端类型，`pytest` 第一时间拦截！

---

### 2.4 Windows PowerShell 构建、联调与单端口交付方案

充分适配项目当前 Windows 11 + PowerShell 5.1 环境及 `AGENTS.md` 中的 `.venv` 铁律（**注意：PowerShell 5.1 不支持 `&&` 链式操作符，所有自动化脚本严格使用 `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }` 或 `ErrorActionPreference = 'Stop'`**）：

#### 1. 开发期联调流（Vite Dev Proxy 零 CORS 烦恼）
- **后端热重载（端口 `8000`）**：
  ```powershell
  .\.venv\Scripts\python.exe -m uvicorn auditguard.web.app:app --reload --host 127.0.0.1 --port 8000
  ```
- **前端热重载（端口 `5173`）**：
  在 `frontend/vite.config.ts` 中配置开发期反向代理：
  ```typescript
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
        // 确保 SSE 流式响应不被代理层缓冲吞吐
      },
    },
  }
  ```
  浏览器访问 `http://127.0.0.1:5173`，所有 `/api/v1/*` 请求（含 REST 与 SSE 流）在浏览器视角下均属于**同源请求（Same-Origin）**，开发期既享受毫秒级 HMR 组件热更新，又彻底避开跨域预检（OPTIONS Preflight）干扰。

#### 2. 演示与生产交付流（FastAPI 单进程托管静态构建包）
- 当执行 `pnpm --dir frontend build` 后，Vite 会将所有 TypeScript、React 与 Tailwind 样式编译压缩为 `frontend/dist/` 下的纯静态资产（体积通常仅 `~180KB` gzipped）。
- `src/auditguard/web/app.py` 自动检测 `frontend/dist/index.html` 是否存在：若存在，自动挂载静态资源并为前端 SPA 路由（`/playground`, `/reviews`, `/evals`, `/audit-trail`）提供 Fallback。
- **对面试官与评审者的极致友好度**：若将预构建产物或一键构建脚本随发布提供，任何人在本地只需一条命令：
  ```powershell
  .\.venv\Scripts\python.exe -m auditguard.web
  ```
  浏览器自动或手动打开 `http://127.0.0.1:8000` 即可完整体验**无 API Key 的 Mock 全功能交互**，配置环境变量 `DEEPSEEK_API_KEY` 后立刻无缝切入 **Live 实弹审单**！
