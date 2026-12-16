# auditguard-agent

企业费用报销合规审计 AI Agent。采用 **Python 确定性硬规则拦截 + LLM 语义合规审查 + 不可篡改 JSONL 审计日志** 的混合架构；M2 可视化审计工作台与 v2.2 生产韧性演进均已完成。

## 里程碑进度

- **M1（已完成，`v1.0-m1-baseline`）**：核心审单引擎、不可篡改审计日志与 40 题自动化评测集（违规召回率 100%、误报率 0%、提示词注入防御 100%）。
- **M2 工作台（已完成）**：
  - **PR #4（已完成）**：FastAPI 只读 BFF 接口层、SQLite WAL 投影索引、回环 Host 白名单与 OpenAPI 单一真值源契约（421 条单测全绿）。
  - **PR #5（已完成）**：React + TypeScript + Vite 前端工作台脚手架、OpenAPI 单向契约流水线、FinTech 设计系统与 6 道前端质量门禁（Vitest 46 passed，回环代理实机联通）。
  - **PR #6（已完成）**：同步单笔审单（`POST /api/v1/claims/audit`，Mock/Live 引擎）、纯 ASGI 256KB 流式限流中间件、SQLite 持久化幂等与审单沙盒 v1（表单/JSON 双模式 + 结果卡 + 条款弹窗）；后端 `ruff` 0 警告、`pyright src/` 0 errors、`pytest` 全量通过；前端 `pnpm --dir frontend check` 6 道门禁全绿（Vitest 57 passed，`security:scan` 0 违规）、`pnpm --dir frontend test:e2e`（Playwright `E2E-1` / `E2E-2`）全绿。
  - **PR #7（已完成，已合入 `main`）**：SSE 流式四步审单（`POST /api/v1/claims/audit/stream`，前置 HTTP 校验、心跳与双点取消）、`audit_with_trace` 可选 `step_callback` / `cancel_event` / `commit_lock`、前端原生 Fetch-SSE 解析器、四步流水线与 Rule 0 零 Token 短路旁路线、3 日拆单窗口图；后端 `ruff` 0 警告、`pyright src/` 0 errors、`pytest` 471 passed；前端 `pnpm --dir frontend check` 6 道门禁全绿（Vitest 80 passed、`security:scan` 0 违规）、`pnpm --dir frontend test:e2e`（Playwright `E2E` 3/3）全绿。
  - **PR #8（已完成，已合入 `main`）**：HITL 复核工作台 + 特批写接口（`GET /claims` 分页筛选、`GET /claims/{id}` 强 ETag、`POST /claims/{id}/override` 的 `If-Match` + `Idempotency-Key` 幂等与四道防抵赖守卫、细分异常→403/409/422 映射）、三栏工作台与 URL 状态、`J/K` 键盘、SoD 面板、终审印章与 409/412 恢复；后端 `ruff` 0 警告、`pyright src/` 0 errors、`pytest` 514 passed；前端 `pnpm --dir frontend check` 6 道门禁全绿（Vitest 95 passed、`security:scan` 0 违规）、`pnpm --dir frontend test:e2e`（Playwright `E2E` 5/5）全绿。
  - **PR #9（已完成，已合入 `main`）**：Evals 大盘 + 批量任务 + 熔断/续跑（`evals/run_eval.py` 同源 JSON 报告与 `cancel_event`/断点续跑、SQLite `batch_jobs` v2→v3 原位迁移与启动僵尸自愈、`/api/v1/evals/*` 与有界 SSE 实时流、Live 预扣配额回滚、零算术双账本指标卡、门禁红绿灯与熔断横幅、考区条形图、错题钻取、Token 经济账与样本量警告）；后端 `ruff` 0 警告、`pyright src/` 0 errors、`pytest` 534 passed；前端 `pnpm --dir frontend check` 6 道门禁全绿（Vitest 106 passed、`security:scan` 0 违规）、`pnpm --dir frontend test:e2e`（Playwright `E2E` 6/6）全绿。
  - **PR #10（已完成，已合入 `main`）**：审计黑匣子 + 安全导出（`/audit-logs` 检索、生命周期时间轴、快照偏移零写锁 CSV/JSONL 流式导出、SQLite v2/v3→v4 原位迁移与单实例锁 `rebuild-index`、`frontend/dist` 单端口托管与真实 404 边界）；后端 `ruff` 0 警告、`pyright src/` 0 errors、`pytest` 551 passed；前端 `pnpm --dir frontend check` 6 道门禁全绿（Vitest 117 passed、`security:scan` 0 违规）、`pnpm --dir frontend test:e2e`（Playwright `E2E` 7/7）全绿。**M2 阶段全部 PR #4–#10 路线图已完成。**
- **M2 验收加固与 v2.2 生产韧性演进（已完成）**：
  - **PR #11（已完成）**：M2 验收加固（锁序、沙箱默认项、延迟格式化与响应式 UX）；后端 `ruff` / `pyright` / `pytest` 与前端 `pnpm --dir frontend check` 6 道门禁、Playwright `E2E` 7/7 全绿。
  - **PR #12（已完成）**：接入 GitHub Actions 质量门禁（后端、前端与 Playwright E2E），3 个 CI job 在 `ubuntu-latest` 全绿。
  - **PR #13（已完成）**：渐进式披露视图切换与操作联动复核预设理由（纯前端改动，零后端与 OpenAPI 契约变更）。
  - **PR #14（已完成）**：阻塞调用线程卸载、锁内强 ETag/幂等守卫与双口径评测防假绿收口（`pytest 565 passed`、40 题离线评测 PASS、Playwright E2E 8/8）。
  - **PR #15（已完成）**：LLM 客户端迁移双轨异步 `httpx`（拆分超时、Full Jitter、`Retry-After` Fail-Fast、共享 `OnlineCircuitBreaker` 与 Step 4 取消竞态护栏；`pytest 604 passed`、离线评测 `40/40 PASS`、`pyright src/` 0 errors 且 `src/` 零 `# type: ignore`）。
  - **PR #16（已完成）**：双后端存储抽象（保留默认 SQLite + JSONL 零破坏，配置 `AUDITGUARD_DATABASE_URL` 切入 PostgreSQL 单库 ACID 事务 + `FOR UPDATE` 行锁 + `Transactional Outbox` WORM `audit.jsonl` 异步归档）、多阶段非 root `Dockerfile`、`docker-compose.yml` 一键编排、`GET /healthz` 探针与 CI 真 PG 16 门禁（默认 `pytest 628 passed`，12 项真 PG 集成测试按环境变量跳过；真 PG 16 集成测试 `13 passed, 0 skipped`、离线评测 `40/40 PASS`、`pyright src/` 0 errors 且 `src/` 零 `# type: ignore`）。

## 项目目录地图

> 根目录中以 `.` 开头的目录（如 `.venv/`、`.pytest_cache/`、`.vscode/`）及 `logs/` 均为本地工具缓存或运行产物，由 `.gitignore` 忽略，无需手动维护。

```text
auditguard-agent/
├── AGENTS.md                   # AI 施工队开发规范与门禁家规（最高约束）
├── pyproject.toml              # Python 项目配置与依赖清单
├── README.md                   # 项目总览与常用命令地图（本文件）
│
├── docs/                       # 【图纸室】需求、架构决策与避坑红线
│   ├── spec.md                 # 产品需求规格书
│   ├── architecture_checklist.md # 活文档：踩坑沉淀的回归红线清单
│   └── research/m2_workbench/  # M2 工作台调研与 D1–D11 架构方案库（历史快照）
│
├── src/                        # 【核心源码】后端业务程序
│   └── auditguard/             # 核心审单引擎 + 审计工作台 BFF 接口层（web/）
├── frontend/                   # 【前端源码】审计工作台网页端与 OpenAPI 契约（openapi.json）
├── scripts/                    # 【工具脚本】如无服务器导出 OpenAPI 契约脚本
│
├── data/                       # 【业务原料】静态制度原文（如 policy_v1.md）
├── tests/                      # 【质检车间】pytest 自动化单元测试套件
└── evals/                      # 【AI 考场】40 题合规评测集与评测脚本
```

## 本地常用命令（Windows PowerShell）

```powershell
# 1. 激活虚拟环境
.\.venv\Scripts\Activate.ps1

# 2. 代码规范与静态类型体检（要求 0 警告 / 0 errors）
.\.venv\Scripts\ruff.exe check src/ tests/ evals/ scripts/
.\.venv\Scripts\python.exe -m pyright src/

# 3. 运行全量单元测试
.\.venv\Scripts\pytest.exe -q

# 4. 启动本地 BFF 后端服务（默认监听 [http://127.0.0.1:8000](http://127.0.0.1:8000)）
.\.venv\Scripts\python.exe -m auditguard.web

# 5. 运行 40 题合规评测（Mock 离线验证）
.\.venv\Scripts\python.exe evals/run_eval.py --mode mock

# 6. 前端 6 道质量门禁全检与 Playwright E2E
pnpm --dir frontend check
pnpm --dir frontend test:e2e

# 7. 启动本地前端开发服务（监听 http://127.0.0.1:5173，代理 /api 至 8000）
pnpm --dir frontend dev

# 8. 容器化一键启动（PostgreSQL 16 + 应用）
docker compose up -d --build
# 访问 http://127.0.0.1:8000 与 http://127.0.0.1:8000/healthz
```

## 核心文档索引

- 开发与审计门禁规范：`AGENTS.md`
- 历史回归红线清单：`docs/architecture_checklist.md`
- M2 路线图与 D1–D11 决策汇总（历史快照）：`docs/research/m2_workbench/05_m2_staged_roadmap_and_decision_summary.md`