# AuditGuard M2 架构调研与设计蓝图（五）：薄片 PR 路线图、架构师拍板清单与前端速通指南

> **文档状态**：RFC / Decision Summary（**待架构师与导师拍板，拍板前严禁编码**，符合 `AGENTS.md` 门禁铁律）
> **前置**：文档 01~04。本文是它们的决策收口。

---

## 一、3 分钟核心拍板清单（Explicit Triage）

> 每项：**推荐** / 备选 / 延期或切换触发条件。请在"你的裁决"列勾选或改写。

| # | 决策点 | ✅ 推荐 | 备选（及放弃理由） | 延期 / 切换触发条件 | 你的裁决 |
| :-: | :--- | :--- | :--- | :--- | :-: |
| **D1** | **UI 技术路线** | **C：FastAPI BFF + React + TS + Vite + Tailwind + shadcn/ui + TanStack Query + Recharts**（8 维加权 4.8/5） | A Streamlit/NiceGUI（分屏闪烁、作品集含金量低）；B HTMX（无编译期类型契约） | A：仅 2 小时一次性内部调试脚本；B：团队禁用 Node 且只做展示型后台 | ☐ |
| **D2** | **持久化** | **JSONL 保持唯一法律真值源 + SQLite(WAL, 标准库 `sqlite3`) 作可重建读索引**；索引丢失可从 JSONL 重放重建 | 纯 JSONL 扫描（无法分页/按员工 3 日窗取 Rule B 历史）；直接换 SQLite 为真值源（破坏 M1 `fsync` 追加语义与既有测试） | 换 PostgreSQL：出现多实例/多用户并发写，或单表 >100 万行 | ☐ |
| **D3** | **原始报销单存储**（缺口：`AuditDecisionLogEntry` 无金额/商户等字段） | 在 **SQLite 投影表**保存 `raw_claim` 快照；**不改动**既有 `AuditDecisionLogEntry` 字段（避免破坏 `extra=forbid` 与历史日志） | 给日志条目新增 `claim_snapshot` 字段（需 schema 版本演进+历史兼容，风险高） | 若内审要求"证据只存一处且自包含"，在 M3 以 `schema_version` 演进 | ☐ |
| **D4** | **流式方案** | **单笔：Fetch+SSE；批量/评测：持久化 `job_id` + SSE 事件流 + GET 快照兜底** | 短轮询（吞掉 <1ms 的 Rule 0/A/B 步，丧失逐步亮灯）；WebSocket（心跳/重连/鉴权成本无收益） | WebSocket：出现需要浏览器→服务端实时双向控制（如多人协同审单） | ☐ |
| **D5** | **演示鉴权边界** | **M2 无认证**，`approver_id` 为演示身份；UI 常驻"演示身份·未接入认证"；服务**仅绑定 127.0.0.1**，非回环监听即拒启动；`--workers 1` + 独占文件锁 | 做简易账号密码（伪安全，徒增攻击面与工期） | M3：任何非本机访问/真实数据 → OIDC + HttpOnly 会话 + 服务端派生 `approver_id` + RBAC + CSRF | ☐ |
| **D6** | **E2E 测试范围** | **Playwright 仅 Mock 模式、7 条 P0 路径**（文档 4 §3.3）；Live 模式只做人工冒烟 | 全量 Live E2E（费钱、不稳定、不可复现）；仅 Vitest（缺乏真实浏览器/并发验证） | Live E2E：每周定时 + 低额度 Key 的夜间任务，等有 CI 环境后 | ☐ |
| **D7** | **新增依赖**（门禁第 6 维） | **Python**：`fastapi`、`uvicorn`（BFF 必需）。**前端**：见文档 2，全部 `pnpm` 隔离于 `frontend/` | 零依赖手写 `http.server`（重造路由/校验/OpenAPI，丢失契约生成）；`Flask`（无原生 Pydantic/OpenAPI） | 引入 `react-markdown`：仅当条款需富版式（默认纯文本）；`ECharts`：>1 万点实时图表 | ☐ |
| **D8** | **Web 路径 LLM 重试钳制** | Web 单笔：`timeout=10s, max_retries=1`（前端 36s 总超时）；批量沿用默认 | 沿用默认 46.5s/91.5s（前端等待过长体验差） | 若 Live 真实 P95 延迟>8s 再放宽 | ☐ |
| **D9** | **后端必须改动的最小集**（缺口） | ① `audit_with_trace` 增**可选** `step_callback`（默认 None，零侵入）② 终审异常细分**子类继承 `ValueError`**（既有 `pytest.raises(ValueError)` 不破）③ `PolicyDocument` 条款切片索引（新增类/函数，不改旧签名）④ evals 增结构化 JSON 落盘 + `cancel_event`/断点续跑（默认行为不变）| 复制一份"Web 专用 Agent"（违反 SSOT，规则漂移） | — | ☐ |
| **D10** | **产物托管/启动** | 生产态 FastAPI 单端口托管 `frontend/dist`；开发态 Vite 代理；`dist/` 是否入库 → **不入库，提供 `scripts/dev.ps1 -Build` 一键构建**；面试官无 Node 时的方案见 D10-b | 提交 `dist/` 入库（污染 diff、易与源码漂移） | D10-b：若需"零 Node 克隆即跑"，在 Release 附预构建 zip | ☐ |
| **D11** | **范围裁剪（显式延期，防静默）** | 延期：批量 CSV 上传（先做 Evals 跑批 + 手工多单）、重审 `re-audit`（P2）、`style-src 'unsafe-inline'` 收紧、深色模式、i18n、可访问性完整审计(WCAG AA 仅做色彩对比与键盘可达基线) | — | 见各项：上线真实用户前补 WCAG 审计；接真实 Excel 导入时做 CSV 上传 | ☐ |

> **门禁提示**：D1/D2/D5/D7/D9 命中 `AGENTS.md` 的"新依赖/核心模块改动"，**每个 PR 启动前仍需按 `pre-code-arch-gate` 执行第 1~3 步并等待你拍板**。本文的拍板只确定大方向，不豁免逐 PR 门禁。

### 1.1 事前验尸：M2 最可能的 3 个专属翻车剧本（动态推导）

1. **"UI 与后端真值悄悄分叉"**：前端为了"展示友好"自己加总金额/重算 Recall，与后端 `Decimal`/`compute_eval_metrics` 不一致，面试官核对一眼穿帮。→ 防线：前端零金额运算（文档 3 §4.2）；E2E-5 页面值与同源 JSON 逐字段相等；Biome 禁用金额路径 `Number/parseFloat`。
2. **"演示时 Live 超时/限流拖垮现场"**：面试官有 Key 切 Live，429 后 SDK 级退避叠加使页面转圈 90 秒。→ 防线：D8 钳制、BFF 总 deadline、本地小时配额、一键回退 Mock、`LLM_ERROR` 以兜底而非违规呈现。
3. **"重复特批/无声写入"**：双击或超时重试造成两条 `HUMAN_OVERRIDE`，或前端提示失败实际已落盘。→ 防线：三层（按钮锁 + `Idempotency-Key` + 守卫③）与"结果未知→核对"流程（文档 4 §2.3）。

---

## 二、M2 薄片交付 PR 拆解路线图

**原则**：每个 PR ① 可独立运行 ② 可测试 ③ 可演示 ④ 不跨大步 ⑤ 前序 PR 的全部既有测试保持全绿。改动量为**估算**（行数含测试，不含生成文件与锁文件）。M1 已含 PR1–PR3（见 git log），故 M2 自 **PR #4** 起。

| PR | 标题 | 输入前提 | 交付范围 | 后端门禁 | 前端门禁 | 可演示成果 | 预估改动 |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :-: |
| **#4** | **BFF 骨架 + 只读 API** | 本文裁决 D1/D2/D7/D9 通过；既有 pytest 全绿 | `web/app.py`、`api_schemas.py`（`ErrorEnvelope`、分页）、`/system/status`、`/policies/*`（条款切片索引）、全局异常脱敏中间件、请求体 256KB 限制、仅回环绑定、安全响应头；`scripts/export_openapi.py` | `pytest tests/web`：错误包不含堆栈/Key、`POL-9.9`→404、非回环拒启动、契约快照一致；既有 178+ 测试全绿；`ruff` | — | `curl /api/v1/system/status` 与条款查询 | 后端 ~700 |
| **#5** | **前端脚手架 + 契约流水线 + 设计系统** | #4 合入；`openapi.json` 可导出 | `frontend/`（Vite/TS strict/Biome/Vitest/Playwright 配置）、`openapi-typescript` 生成、`client.ts`、Design Tokens + 基础组件(Badge 四态、DataTable、PolicyChip)、AppShell+顶栏（Mock/Live 占位、演示身份标注）、`money.ts` + 单测 | OpenAPI 漂移测试 | `tsc`/`biome`/`vitest`；金额与 XSS 参数化矩阵首版；构建密钥扫描 | 空壳工作台能显示后端状态与制度条款 | 前端 ~1,500 |
| **#6** | **同步单笔审单 + Mock/Live 引擎 + 沙盒 v1** | #5 | `POST /claims/audit`（同步）、Mock 引擎复用 `DeterministicMockEvalLLMClient`（**抽到共享模块或从 evals 受控导入，避免复制规则**）、`Idempotency-Key`（SQLite `idempotency_keys`）、`workbench.db` 投影写入、Rule B 自动取历史、Web 路径重试钳制与并发闸/配额；沙盒页（预设用例、表单/JSON 双模式、结果卡、条款弹窗） | 幂等三态（同键同载荷/同键异载荷/并发）；脏数据 200 非 422；伪造 `status` 字段 422；Live 无 Key→422；既有测试全绿 | Vitest：S3/S4/S7/S13；Playwright E2E-1、E2E-2 | **可对外演示的无 Key 离线审单**（首个里程碑演示点） | 后端 ~900 + 前端 ~1,400 |
| **#7** | **SSE 流式四步 + 流水线可视化** | #6 | `audit_with_trace` 的 `step_callback`（可选参数）、`/claims/audit/stream`（心跳、断连检测、步间取消）、前端 Fetch-SSE 解析器、四步流水线与零 Token 短路旁路线、拆单 3 日窗口图 | 回调零侵入回归（默认 None 结果与耗时语义不变）；断连后 Step 3 不被调用（计数 Mock 断言）；事件顺序契约 | S2 流式态；SSE 帧幂等去重 | 步进亮灯 + 短路动画 | 后端 ~500 + 前端 ~900 |
| **#8** | **HITL 复核工作台 + 特批写接口** | #7 | `GET /claims`（分页/筛选，SQLite 索引）、`GET /claims/{id}`、`POST /claims/{id}/override`（`If-Match`+幂等）、细分异常子类→错误码映射、`ETag`；三栏工作台、URL 状态、`J/K` 键盘、SoD 面板、终审印章、409/412 恢复 | 四道守卫逐条映射 403/409/422；并发线程竞写仅 1 条（压力测试）；既有 `log_human_override` 测试全绿 | S5/S8/S11/S9/S10；E2E-3、E2E-4 | **完整人机协同闭环演示** | 后端 ~800 + 前端 ~1,800 |
| **#9** | **Evals 大盘 + 批量任务 + 熔断/续跑** | #8；evals 结构化 JSON 落盘就绪 | evals 同步落盘 `.json`、`cancel_event`/断点续跑（默认行为不变）、`/evals/*` 端点与 job SSE、双账本卡片、门禁红绿灯与熔断横幅、考区条形图、错题钻取、Token 经济账、样本量警告 | 既有 evals 测试全绿；熔断/取消/续跑；报告 JSON 与 `compute_eval_metrics` 同源断言 | S6；E2E-5 | 在线跑 40 题、故障注入出现 `ABORTED` | 后端 ~800 + 前端 ~1,500 |
| **#10** | **审计黑匣子 + 安全导出** | #8 | `/audit-logs` 检索、生命周期时间轴、CSV(BOM+公式转义)/JSONL 流式导出、索引从 JSONL 重建命令、`dist` 单端口托管 | 重建索引一致性（删库重放比对）；损坏行隔离；CSV 注入单测 | E2E-6；全链路 XSS 回归 | 内审视角闭环 | 后端 ~600 + 前端 ~900 |
| **#11** | **加固与交付** | #4–#10 | `scripts/dev.ps1`、文档（README 使用、部署约束、鉴权边界声明）、全量 E2E 稳定性、性能基线（S9）、a11y 基线、回写 `architecture_checklist.md` 避坑库、演示脚本 | 全量 `pytest`+`ruff` | 全量 CI 流程全绿 | **面试演示稿与录屏** | ~500 + 文档 |

> **关键路径与可并行**：#4→#5→#6→(#7、#8 可在 #6 后分头，但共享投影表需协调)→#9、#10。若单人推进，建议严格串行；每 PR 之间你与导师验收一次。
> **价值/风险排序**：#6 即达"可演示"，之后每个 PR 都是增量；若工期被压缩，**可在 #8 后止损**（已具备沙盒+特批闭环），#9/#10 为加分项。

---

## 三、《工业级前端第一性原理速通笔记》（8 个核心概念）

每个概念三段式：**解决什么痛点 / 在 AuditGuard 的具体位置 / 面试怎么讲**。

### 1. DOM 与 XSS 的本质
- **痛点**：浏览器把"文本"和"可执行结构"都放在同一棵树（DOM）上。若把不可信字符串当 HTML 塞进去，攻击者的文本就变成了代码——这与你熟悉的 **Prompt Injection 同构**：都是"数据越界成指令"。
- **位置**：`reason`/`merchant`/`Alert.message`（LLM 输出）/`override_reason` 的所有渲染点；后端 `build_user_prompt` 的 `<\/` 转义是同一思想在 LLM 侧的版本。防线：默认文本节点转义、禁 `dangerouslySetInnerHTML`、CSP、对抗载荷参数化测试（文档 4 §1）。
- **面试讲法**："我把注入当作统一的安全模型：LLM 侧用 `<claim_data>` 隔离和转义，浏览器侧用文本节点+CSP；而且 LLM 的输出本身也被当作不可信数据渲染，因为模型可能被注入后吐出 `<img onerror>`。评测集里的 PI 载荷我也复用到了前端测试。"

### 2. 前后端分离与 CORS
- **痛点**：浏览器的**同源策略**默认禁止页面读取其他源的响应，防止恶意网站借你的登录态读数据。CORS 是服务端"明确允许谁来读"的白名单。很多人遇到报错就写 `allow_origins=["*"]`，等于拆掉保护。
- **位置**：开发态 Vite 把 `/api` 代理到 `:8000`，浏览器看到的是同源，无需 CORS；生产态 FastAPI 托管 `dist`，天然同源，**不开 CORS**。
- **面试讲法**："我用同源部署消除 CORS，而不是放开 CORS。需要放开时也只白名单固定 origin 且不带凭据。"

### 3. OpenAPI 类型契约
- **痛点**：前后端靠"口头约定字段名"必然漂移，且错误在运行时才暴露（白屏）。这相当于你后端没有 Pydantic、全靠 `dict`。
- **位置**：`schemas.py`（SSOT）→ `app.openapi()` → `openapi.json` → `openapi-typescript` → `schema.d.ts`；`pytest` 漂移测试在后端改字段而前端没同步时直接红灯。`Decimal` 被锁定为 `string`，类型层面禁止对金额做浮点运算。
- **面试讲法**："Pydantic 是单一事实来源，前端类型是生成物不是手写物；字段改名在编译期就报错，而不是上线后用户告诉我。"

### 4. Server State vs Client State
- **痛点**：把服务器数据复制进本地状态，就得自己维护缓存、竞态、过期和刷新——这是前端 Bug 最大来源。**服务端状态**是"别人拥有、会过期的数据的缓存副本"，**客户端状态**才是你独有的（抽屉开没开、草稿）。
- **位置**：待审队列、单据详情、评测报告→TanStack Query；筛选/选中单→URL（刷新不丢、可分享）；理由草稿/防连点锁→组件本地。特批成功后 `invalidateQueries(['claims'])` 自动同步队列、角标、黑匣子。
- **面试讲法**："我按数据归属分三层：服务端缓存、URL、组件瞬态，互不混用；URL 当作状态使得审核视图可以复制链接给同事。"

### 5. SSE 流式 vs 轮询
- **痛点**：Live 审单要等数秒，用户需要看到进展。轮询是"每隔一会儿问一次"，会漏掉比间隔更短的事件；SSE 是服务端沿一条 HTTP 长连接单向推送，简单、可穿透代理、自带文本帧格式。
- **位置**：`/claims/audit/stream` 推送四步事件；批量任务用 `job_id` + SSE 并以 GET 快照兜底刷新恢复。注意：**前端断开不等于后端停止**，所以要有幂等键、步间取消与超时预算（文档 4 §2.1）。
- **面试讲法**："选 SSE 而非 WebSocket 是因为只需要服务端→客户端单向；并且我考虑了断连后后端仍在烧钱的问题，在 LLM 调用前的检查点取消，并用幂等键保证重试不重复计费。"

### 6. Design Tokens 与组件库原理
- **痛点**：到处写 `#F59E0B` 这样的魔法值，换主题或统一语义要改几百处；手写下拉/弹窗容易漏掉焦点陷阱与键盘可达性。
- **位置**：文档 1 §3.2 的语义 Token（`AUTO_PASS` 翠绿 / `NEEDS_HUMAN_REVIEW` 琥珀 / `FALLBACK` 洋红 / `OVERRIDDEN` 靛蓝·红）→ Tailwind 配置；shadcn/ui 把 Radix 无头组件**源码拷进仓库**，你拥有而非依赖它。状态枚举到颜色的映射集中在一个 `statusTheme` 表，保证全站一致。
- **面试讲法**："语义色而不是原始色——'待复核'是琥珀、'基础设施故障'是洋红，业务含义不同绝不同色；无障碍上不单靠颜色，还配图标和文字。"

### 7. JS 浮点陷阱与金融金额
- **痛点**：JS 的 `Number` 是二进制浮点：`0.1+0.2=0.30000000000000004`，大整数超过 2^53 静默失真。财务软件里这是事故级缺陷；你后端已用 `Decimal` 且 `ExpenseClaim` 拒绝 `float` 之外的奇怪输入，前端不能在最后一公里毁掉它。
- **位置**：全链路金额=定点数**字符串**；前端零金额运算（差额、拆单合计均由后端 `Decimal` 算好下发）；`money.ts` 仅做字符串千分位格式化；CI 检查金额路径禁用 `Number/parseFloat`。
- **面试讲法**："算账权只在后端 Decimal，传输用字符串，前端只负责展示；我用静态检查把这条红线变成机器可验证的规则。"

### 8. Vite 开发代理与生产构建
- **痛点**：浏览器不能直接运行 TypeScript/JSX/Tailwind；开发要秒级热更新，上线要压缩合并成静态文件。Vite 开发态按需转换（极快），生产态用 Rollup 打包。
- **位置**：`pnpm dev`（:5173，代理 `/api`→:8000，HMR）用于开发；`pnpm build` 产出 `frontend/dist`，由 FastAPI 单端口托管，面试官一条 Python 命令即可跑起（见 D10）。
- **面试讲法**："开发和生产是两种形态：开发用代理保证同源和热更新，生产把前端编译成静态资源由后端托管，部署只有一个进程和一个端口。"

---

## 四、下一步（等待你与导师定案）

1. 请对第一节 **D1–D11** 逐项勾选/改写；
2. 定案后，我将按 `pre-code-arch-gate` 为 **PR #4** 单独执行第 1~3 步（6 维体检 + 事前验尸 + 裁决表），**再次暂停等你确认**后才开始编码；
3. 附注：文档 3 中若干数值（如 `LLM Skipped` 耗时、Token 示例、成本示例）为**示意值**，非实测；实现时以 Mock/Live 真实输出为准。
