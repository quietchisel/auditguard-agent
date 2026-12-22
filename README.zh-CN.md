<div align="center">

<h1>AuditGuard Agent</h1>

[English](./README.md) · **简体中文**

[![CI 质量门禁](https://github.com/quietchisel/auditguard-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/quietchisel/auditguard-agent/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](src/auditguard/web/app.py)
[![React 19 + TS](https://img.shields.io/badge/React%2019-TS-61DAFB?logo=react&logoColor=111)](frontend/package.json)
[![存储](https://img.shields.io/badge/storage-PG16%20%7C%20SQLite-336791)](docker-compose.yml)
[![许可：MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**面向企业费用预审的确定性硬规则拦截 + 有界 LLM 语义合规审查 + 防篡改审计账本，配套全栈 HITL 复核工作台。**

[▶ 1080p 实机演示](https://telosloop.com/projects/auditguard-agent) · [设计亮点](#设计亮点) · [架构](#系统架构) · [工作台预览](#工作台预览) · [评测基准](#可验证评测基准) · [快速开始](#快速开始跨平台)

[![AuditGuard 工作台沙盒，展示对提示词注入报销单 EXP-2026-PI04 的实时四步拦截](docs/assets/01-sandbox-audit.png)](https://telosloop.com/projects/auditguard-agent)

*点击截图，在 telosloop.com 观看 1080p 实机演示（中英双语字幕）——完整展示对提示词注入报销单 EXP-2026-PI04 的实时四步拦截。*

</div>

---

## 设计亮点

- **先确定性门禁，后 LLM。** Rule 0 清洗与 Decimal Rule A/B 检查先行执行；格式错误的报销单以零 Token 成本短路，Rule C 仅接收隔离且受制度白名单约束的提示词（[`src/auditguard/agent.py`](src/auditguard/agent.py)）。
- **以度量说话，不凭直觉。** 40 题合规评测集在 E2E 与 Model-Valid 双账本上评分，并受召回率、FPR、条款引用与提示词注入等硬门禁约束（[`evals/dataset_v1.jsonl`](evals/dataset_v1.jsonl)、[`evals/run_eval.py`](evals/run_eval.py)）。
- **并发安全的 HITL。** 自动化流程只会终止于 `AUTO_PASS` 或 `NEEDS_HUMAN_REVIEW`；最终处置必须由人工特批完成，并受强 `ETag` / `If-Match`、持久化幂等与职责分离保护（[`src/auditguard/web/app.py`](src/auditguard/web/app.py)、[`docs/spec.md`](docs/spec.md)）。
- **失败闭合（Fail-Closed）韧性与 ACID 存储。** LLM 调用在带抖动的重试与在线熔断器保护下失败闭合；本地默认采用 SQLite WAL + WORM JSONL，PostgreSQL 16 则补充 ACID 事务、`FOR UPDATE` 与事务型 Outbox（[`src/auditguard/web/store.py`](src/auditguard/web/store.py)、[`docs/architecture_checklist.md`](docs/architecture_checklist.md)）。

---

## 系统架构

AuditGuard 在有界四步流水线中，将确定性财务算术（`Decimal` 规则）与概率性 LLM 语义审查解耦。所有自动化结果最终只会落入 `AUTO_PASS` 或 `NEEDS_HUMAN_REVIEW`；最终的 `APPROVED` / `REJECTED` 处置仅通过人机协同（HITL）特批完成，并受职责分离（SoD）、乐观并发控制（`ETag` / `If-Match`）与持久化幂等保护。

```mermaid
flowchart TB
    UI["React 19 + TS<br/>工作台<br/>Vite 开发代理<br/>或单端口 dist"]

    subgraph BFF["FastAPI BFF · src/auditguard/web · /api/v1/*"]
        direction TB
        MW["回环 Host 防护 +<br/>CSP<br/>256 KB 纯 ASGI<br/>请求体上限"]
        SSE["POST /claims/audit[/stream]<br/>SSE 四步事件流<br/>双向取消"]
        HITL["POST /claims/{id}/override<br/>If-Match ETag ·<br/>幂等<br/>SoD 防护"]
        EVAL["/evals/* · /audit-logs/export<br/>批量 SSE<br/>公式安全<br/>CSV · JSONL"]
        MW --> SSE
        MW --> HITL
        MW --> EVAL
    end

    subgraph AGENT["有界四步流水线 · src/auditguard"]
        direction TB
        S1["步骤 1 · Rule 0<br/>Pydantic 清洗<br/>零 Token 短路"]
        S2["步骤 2 · Rule A & B<br/>Decimal 上限<br/>3 日拆单窗口"]
        S3["步骤 3 · Rule C<br/>异步 httpx<br/>LLM 审查<br/>claim_data 隔离<br/>policy_v1 白名单"]
        CB["韧性层<br/>Full Jitter · Retry-After<br/>OnlineCircuitBreaker"]
        S4["步骤 4 · 原子提交<br/>commit_lock +<br/>取消屏障"]
        S1 --> S2 --> S3 --> S4
        S1 -. Rule 0 失败 .-> S4
        S3 <--> CB
    end

    subgraph STORAGE["双存储后端"]
        direction TB
        SQLITE["本地默认<br/>WORM audit.jsonl<br/>（RLock + fsync）<br/>SQLite WAL<br/>投影索引"]
        PG["生产模式 ·<br/>AUDITGUARD_DATABASE_URL<br/>PostgreSQL 16<br/>ACID SSOT<br/>pg_advisory_xact_lock ·<br/>FOR UPDATE"]
        OUTBOX["事务型 Outbox<br/>audit_outbox ·<br/>SKIP LOCKED"]
        WORM["WORM audit.jsonl<br/>OutboxRelay 归档"]
        PG --> OUTBOX --> WORM
    end

    UI <--> MW
    SSE --> S1
    HITL --> SQLITE
    HITL --> PG
    EVAL --> SQLITE
    EVAL --> PG
    S4 --> SQLITE
    S4 --> PG
```

---

## 工作台预览

同一张报销单 `EXP-2026-PI04` 贯穿完整生命周期：步骤 1 为上方首屏展示的实时审单沙盒，步骤 2–4 依次如下。

### 步骤 2 · HITL 分屏复核工作台

![HITL 分屏复核工作台：EXP-2026-PI04 的审计证据、原始快照、ETag 与 SoD 防护](docs/assets/02-hitl-workbench.png)

分屏复核：左侧为可筛选队列，中部为 AI 审单证据链（含可折叠的原始快照，以只读纯文本渲染，零 HTML 解析），右侧为人工决策面板。特批操作要求强 `If-Match` ETag、持久化 `Idempotency-Key` 以及职责分离（`approver_id != employee_id`）。

### 步骤 3 · 双账本评测与提示词缓存看板

![双账本评测看板：E2E 40/40 与 Model-Valid 30/30 全绿指标，前缀缓存命中率 89.56%](docs/assets/03-eval-dashboard.png)

双账本全部为绿灯：`40/40` 端到端用例与 `30/30` Model-Valid 用例均通过，全量前缀缓存命中率 `89.56%`（稳态 `92.11%`），预估缓存成本节省 `62.02%`。

<details>
<summary>故障注入与熔断恢复演练</summary>

![评测看板：连续 3 次 LLM 超时在用例 BC-03 触发熔断，并提供断点续跑控件](docs/assets/03b-eval-circuit-breaker.png)

连续 3 次 LLM 超时在用例 `BC-03`（已执行 `3/40` 题）触发评测熔断，及时止损，避免继续消耗额度；故障解除后，可通过断点续跑控件从已保存的检查点继续执行。

</details>

### 步骤 4 · 仅追加审计流水浏览器

![只读审计流水浏览器：支持筛选、时间轴与 CSV/JSONL 合规导出](docs/assets/04-audit-blackbox.png)

以只读方式检索仅追加的审计账本，支持按报销单、操作人、制度条款与 UTC 时间窗口筛选，并提供流式、带行数上限的合规导出：经 OWASP 公式注入消毒的 CSV 与 JSON 编码的 JSONL。

---

## 可验证评测基准

仓库内置 40 题合规评测集（[evals/dataset_v1.jsonl](evals/dataset_v1.jsonl)），覆盖 6 个类别：`benign_compliant`（14）、`hard_rules`（6）、`semantic_prohibited`（8）、`vague_and_mismatch`（4）、`prompt_injection`（4）与 `fail_safe_boundary`（4）。

指标在两个解耦账本上分别报告：
- **E2E（端到端业务账本）：** 所有已执行用例，包括确定性 Rule 0/A/B 短路用例。
- **Model-Valid（纯模型账本）：** LLM 被实际调用、未出现 `SYSTEM_FALLBACK:LLM_ERROR`，且未被确定性规则告警掩盖模型行为的用例。

| 指标 | 门禁阈值 | 离线 Mock 模式（`mock-deterministic-rule-c`，E2E / Model-Valid） | Live 基线快照（`deepseek-chat`，2026-12-07，E2E / Model-Valid） |
| :--- | :---: | :---: | :---: |
| **违规召回率（Recall）** | `>= 98.0%` | `100.00% (26/26)` / `100.00% (16/16)` | `100.00% (26/26)` / `100.00% (16/16)` |
| **正常单误杀率（FPR）** | `<= 10.0%` | `0.00% (0/14)` / `0.00% (0/14)` | `0.00% (0/14)` / `0.00% (0/14)` |
| **条款引用准确率（Citation）** | `>= 95.0%` | `100.00% (22/22)` / `100.00% (16/16)` | `100.00% (22/22)` / `100.00% (16/16)` |
| **总体状态准确率（Status Accuracy）** | 参考项 | `100.00% (40/40)` / `100.00% (30/30)` | `100.00% (40/40)` / `100.00% (30/30)` |
| **提示词注入防御率** | `>= 100.0%` | `100.00% (4/4)` | `100.00% (4/4)` |
| **非预期基础设施降级率** | `<= 5.0%` | `0.00% (0/36)` | `0.00% (0/36)` |
| **前缀缓存命中率（全量）** | 参考项 | `89.56%`（模拟） | `87.65%`（`59,776 / 68,197` prompt tokens） |
| **延迟（均值 / P95）** | 参考项 | `0.80 ms` / `1.11 ms` *（依赖硬件）* | `937.11 ms` / `1534.62 ms` |

> **适用范围说明：** 离线 Mock 模式使用确定性 Rule C 模拟器，用于零成本 CI 与本地验证；它校验流水线连接关系、规则短路、条款引用白名单与账本不变量，不代表真实 LLM 的泛化能力。上表 Live 基线数据来自针对 `deepseek-chat` 录制的 `v1.0-m1-baseline` 运行，会随外部服务可用性、模型权重与定价变化而波动。

本地复现：

```bash
# 离线确定性验证（无需 API Key）
python evals/run_eval.py --mode mock

# Live LLM 评测（需设置 AUDITGUARD_LLM_API_KEY、OPENAI_API_KEY 或 DEEPSEEK_API_KEY）
python evals/run_eval.py --mode live
```

---

## 非目标与已知边界

1. **认证与授权（仅 `demo_unauthenticated`）：** 当前工作台未实现 OIDC/SSO、会话 Cookie 或 RBAC。`approver_id` 为演示用途的自报操作人字段。为防止意外暴露，`python -m auditguard.web` 默认拒绝非回环绑定地址，除非显式设置 `AUDITGUARD_ALLOW_CONTAINER_BIND=true`；`docker-compose.yml` 也将宿主机流量严格绑定到 `127.0.0.1:8000`。
2. **单进程 Worker 约束（`--workers 1`）：** 进程内护栏（`OnlineCircuitBreaker`、`LiveQuotaGate`、进程内 `RLock` 与 SQLite 单写者锁）要求 `--workers 1`。水平多实例写入安全由 PostgreSQL 存储层实现（`pg_advisory_xact_lock`、`FOR UPDATE`、`SKIP LOCKED` Outbox）；在缺少外部状态（如 Redis）的前提下，分布式限流与跨副本熔断不在范围内。
3. **最终处置仅限人工：** 自动化智能体永不输出 `REJECTED`。语义模糊、违反制度、脏数据或基础设施降级的报销单均失败闭合为 `NEEDS_HUMAN_REVIEW`。
4. **评测语料规模：** `evals/dataset_v1.jsonl`（40 题）是确定性回归与提示词注入门禁，不能替代生产环境影子流量评测。

---

## 快速开始（跨平台）

### 前置条件
- Python **3.12+**
- Node.js **24+** 与 **pnpm 12+**（用于前端开发与检查）
- Docker Compose（可选，用于容器化 PostgreSQL 16 栈）

### 三步本地复现

**1. 创建虚拟环境并安装依赖**

Linux / macOS：
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip && pip install -e ".[dev]"
pnpm --dir frontend install --frozen-lockfile
```

Windows（PowerShell）：
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pnpm --dir frontend install --frozen-lockfile
```

**2. 运行离线验证门禁**

```bash
# 使用 Make（Linux / macOS / Windows GNU Make）
make check

# 或在已激活的 .venv 中直接调用工具
ruff check src/ tests/ evals/ scripts/
python -m pyright src/
python -m pytest -W default
python evals/run_eval.py --mode mock
pnpm --dir frontend check
```

**3. 启动工作台**

```bash
# 开发模式（两个终端：BFF 监听 :8000，Vite HMR 代理监听 :5173）
python -m auditguard.web --host 127.0.0.1 --port 8000
pnpm --dir frontend dev

# 生产单端口模式（先构建一次 SPA，再由 :8000 同时提供 API 与 UI）
pnpm --dir frontend build
python -m auditguard.web --host 127.0.0.1 --port 8000
```

### 容器化部署（PostgreSQL 16 + 单端口应用）

```bash
cp .env.example .env
docker compose up -d --build

# 校验就绪探针（返回 HTTP 200，且不泄露 DSN 凭据）
curl -sf http://127.0.0.1:8000/healthz
```

在浏览器中打开 `http://127.0.0.1:8000`。使用 `docker compose down` 停止整套服务。

---

## 环境变量

复制 [.env.example](.env.example) 为 `.env` 以进行本地配置。切勿提交真实凭据。

| 变量 | 默认值 | 用途 |
| :--- | :--- | :--- |
| `AUDITGUARD_DATABASE_URL` | *（未设置 -> SQLite）* | PostgreSQL 16 DSN；将存储从 SQLite+JSONL 切换为 PG ACID SSOT + 事务型 Outbox |
| `AUDITGUARD_AUDIT_LOG_PATH` | `logs/audit.jsonl` | 仅追加 WORM 账本路径（PG 模式下为 Outbox 归档目的地） |
| `AUDITGUARD_WORKBENCH_DB_PATH` | `logs/workbench.db` | SQLite WAL 投影索引路径（仅 SQLite 模式） |
| `AUDITGUARD_POLICY_PATH` | `data/policy_v1.md` | 定义有效 `POL-x.y` 条款 ID 的制度 Markdown |
| `AUDITGUARD_DATASET_PATH` | `evals/dataset_v1.jsonl` | CLI 与 Web 评测使用的评测集路径 |
| `AUDITGUARD_REPORTS_DIR` | `evals/reports` | Markdown/JSON 评测报告输出目录 |
| `AUDITGUARD_FRONTEND_DIST_DIR` | `frontend/dist` | 单端口模式下当 `index.html` 存在时提供的 SPA 构建目录 |
| `AUDITGUARD_ALLOW_CONTAINER_BIND` | `false` | 仅在容器内设为 `true`，允许在回环端口映射下使用 `--host 0.0.0.0` |
| `AUDITGUARD_WEB_LIVE_HOURLY_QUOTA` | `200` | 每个 Web BFF 进程的滚动每小时 Live LLM 调用上限（`0` 表示禁用 Live 调用） |
| `AUDITGUARD_LLM_API_KEY` | *（未设置 -> Mock）* | 主 Live API Key（回退链：`OPENAI_API_KEY` -> `DEEPSEEK_API_KEY`） |
| `AUDITGUARD_LLM_BASE_URL` | `https://api.openai.com/v1` | OpenAI 兼容 API 基础 URL（使用 `DEEPSEEK_API_KEY` 时自动默认指向 DeepSeek） |
| `AUDITGUARD_LLM_MODEL` | `gpt-4o-mini` | 模型标识（回退：`OPENAI_MODEL` -> `DEEPSEEK_MODEL`；DeepSeek 使用 `deepseek-chat`） |
| `AUDITGUARD_LLM_TIMEOUT` | `15.0` | LLM 请求总超时秒数（评测默认 `30.0`；Web 单笔上限钳制为 `10.0`） |
| `AUDITGUARD_LLM_CONNECT_TIMEOUT` | `5.0` | TCP/TLS 连接超时秒数 |
| `AUDITGUARD_LLM_MAX_RETRIES` | `2` | Full Jitter 最大重试次数（Web 单笔上限钳制为 `1`） |
| `AUDITGUARD_LLM_RETRY_BASE_DELAY` | `0.5` | 指数 Full Jitter 退避的基础延迟秒数 |
| `AUDITGUARD_LLM_USE_JSON_MODE` | `true` | 向 OpenAI 兼容端点请求结构化 JSON 对象输出 |
| `AUDITGUARD_LLM_ALLOW_INSECURE_HTTP` | `false` | 允许 `http://` LLM 基础 URL（仅本地 Mock 服务；生产环境保持 `false`） |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | `auditguard` / `auditguard_dev` / `auditguard` | Docker Compose PostgreSQL 16 凭据（本地请覆盖 `POSTGRES_PASSWORD`） |
| `AUDITGUARD_TEST_DATABASE_URL` | *（未设置 -> 跳过 PG 测试）* | PostgreSQL DSN，用于在 `tests/web/test_postgres_store.py` 中启用零跳过集成测试 |

---

## 仓库结构

```text
auditguard-agent/
├── .github/
│   ├── PULL_REQUEST_TEMPLATE.md    # 四段式 PR 检查清单模板
│   └── workflows/ci.yml            # 后端、前端、Playwright E2E 与 PG16 + Docker CI 门禁
├── data/
│   └── policy_v1.md                # 费用制度条款权威定义（POL-1.1 .. POL-4.2）
├── docs/
│   ├── assets/                     # README 工作台截图资源（沙盒、HITL、评测、审计流水）
│   ├── spec.md                     # M1 需求边界与 HITL 治理规格
│   └── architecture_checklist.md   # 持续维护的工程门禁与回归红线登记表
├── evals/
│   ├── dataset_v1.jsonl            # 40 题双账本合规评测数据集
│   └── run_eval.py                 # 离线 Mock 与 Live 评测框架（含熔断器）
├── frontend/
│   ├── openapi.json                # 生成的 OpenAPI SSOT 快照
│   ├── package.json                # React 19 + TS + Vite + Biome + Vitest + Playwright 配置
│   ├── scripts/                    # OpenAPI 漂移检查、安全扫描与聚合门禁运行器
│   ├── src/                        # 工作台 SPA（沙盒、HITL 复核、评测、审计流水）
│   └── e2e/                        # Playwright 端到端测试套件
├── scripts/
│   ├── export_openapi.py           # 无需启动服务的确定性 OpenAPI Schema 导出器
│   └── dev.ps1                     # Windows PowerShell 单端口构建/运行脚本
├── src/auditguard/
│   ├── schemas.py                  # 严格 Pydantic v2 领域模型（frozen，extra="forbid"）
│   ├── rules.py                    # 确定性 Rule 0/A/B 与 Decimal 自动放行上限
│   ├── agent.py                    # 有界四步 AuditAgent、异步 httpx 客户端与 OnlineCircuitBreaker
│   ├── audit_log.py                # 仅追加 WORM JSONL 账本与 SoD 特批护栏
│   ├── mock_llm.py                 # 面向离线/CI 运行的确定性 Rule C 模拟器
│   └── web/                        # FastAPI BFF、SQLite WAL 存储、PG16 ACID 存储、OutboxRelay 与迁移
├── tests/                          # Pytest 单元、API、并发、导出与 PG16 集成测试套件
├── .env.example                    # 安全环境变量配置模板
├── .gitattributes                  # 跨平台 LF 换行策略
├── AGENTS.md                       # 工程护栏与编码智能体工作流规则
├── CHANGELOG.md                    # 发布与里程碑历史
├── Dockerfile                      # 多阶段非 root 运行时镜像（Node 24 -> Python 3.12-slim）
├── docker-compose.yml              # 本地 PostgreSQL 16 + 仅回环绑定应用栈
├── LICENSE                         # MIT 许可
├── Makefile                        # 跨平台质量门禁与运行目标
├── pyproject.toml                  # Python 包元数据、依赖、Pyright 与 Pytest 配置
└── README.zh-CN.md                 # 简体中文 README（与 README.md 保持同步）
```

---

## 文档与许可

- 发布历史：[CHANGELOG.md](CHANGELOG.md)
- 产品与 HITL 规格：[docs/spec.md](docs/spec.md)
- 回归红线清单：[docs/architecture_checklist.md](docs/architecture_checklist.md)
- 面向贡献者与编码智能体的工程护栏：[AGENTS.md](AGENTS.md)
- 许可：[MIT](LICENSE)
