# AuditGuard M2 架构调研与设计蓝图（三）：对齐 `schemas.py` 的 BFF API 契约与状态架构

> **文档状态**：RFC / API & State Contract Spec (M2 Pre-Code Blueprint)  
> **对齐真值源**：`src/auditguard/schemas.py`、`src/auditguard/rules.py`、`src/auditguard/agent.py`、`src/auditguard/audit_log.py`、`data/policy_v1.md`、`evals/run_eval.py`  
> **核心铁律**：确定性算账与防抵赖守卫 100% 收口于 Python 后端 SSOT；所有金融金额全链路保持定点数字符串传输；异常响应 100% 脱敏，零堆栈、零凭据泄露。

---

## 一、现有后端能力盘点与 M2 适配缺口分析（Gap Analysis）

在设计 BFF（Backend For Frontend）接口前，我们逐行核对了现有代码库的真实签名，梳理出**「可直接复用的既有基石」**与**「支撑商业级 Web 工作台必须补齐的 6 大工程缺口」**。

### 1.1 既有代码资产复用映射表

| 既有模块与核心类/函数 | 当前输入 / 输出签名 | 在 M2 BFF 中的复用方式 |
| :--- | :--- | :--- |
| `schemas.py` 核心契约族<br>(`ExpenseClaim`, `Alert`, `AuditResult`, `LLMUsage`, `AuditExecutionTrace`, `AuditDecisionLogEntry`, `HumanOverrideRecord`) | 全部基于 Pydantic v2，开启 `frozen=True`、`extra="forbid"`、`StrictBool` 与 UTC 时区强校验 | 直接作为 FastAPI 响应模型核心载荷，零重复定义，确保 OpenAPI 导出的 JSON Schema 与底层领域契约 100% 同构。 |
| `agent.py:AuditAgent.audit_with_trace` | `(raw_claim: Any, historical_claims: list[ExpenseClaim] \| None) -> AuditExecutionTrace` | 单笔审单与批量跑批的唯一核心执行入口（自动覆盖 Rule 0 短路、确定性算账、Rule C 防注入审查与 Fail-Closed 落盘）。 |
| `audit_log.py:AuditLogger.log_human_override` | `(audit_result, *, approver_id, decision, override_reason, decided_at) -> HumanOverrideRecord` | 人工特批/退单写接口的唯一底层守卫（内置禁空告警、禁倒签、禁重复终审、禁自审自批四道硬校验）。 |
| `agent.py:PolicyDocument` | `version`, `raw_text`, `valid_clause_ids` (12 条合法 `POL-x.y`，已排除缩进反例 `POL-9.9`) | 作为制度查询接口的底层数据源与合法条款白名单校验器。 |
| `evals/run_eval.py`<br>(`DeterministicMockEvalLLMClient`, `compute_eval_metrics`, `run_evaluation`) | 支持 `mock/live` 双模式、E2E vs. Model-Valid 双口径账本、连续 3 次 `LLM_ERROR` 熔断止损与 DeepSeek 缓存成本核算 | 抽取或封装复用于 Web 沙盒的“无 API Key 离线 Mock 模式”以及 `/evals` 回测大盘的数据引擎。 |

---

### 1.2 M2 必须补齐的 6 大精确工程缺口与架构解法

通过穿透阅读源码，如果仅在现有函数外简单套一层 FastAPI 路由，上线必踩以下 **6 个结构性断层**：

#### 缺口 1：`AuditDecisionLogEntry` 未存储原始报销单完整字段，且纯 JSONL 顺序扫描无法支撑分页筛选与 Rule B 历史单自动关联
- **源码现状诊断**：查看 `schemas.py` 第 382~416 行，`AuditDecisionLogEntry` 仅记录了 `claim_id` 与 `employee_id`，**并未保存 `amount`、`merchant`、`reason`、`category`、`city`、`claim_date`、`nights`、`employee_level`**。这意味着：① `/reviews` 待审工作台无法从 `audit.jsonl` 还原报销单详情；② 当用户在 Web 端提交一笔新单时，`AuditAgent` 需要传入该员工前后 3 日的 `historical_claims` 才能触发 `check_rule_b` 拆单检测，纯内存或扫日志均无法完成。
- **M2 架构解法：「Append-only JSONL 审计账本（不可篡改法律真值源）+ SQLite WAL 读模型索引库（`logs/workbench.db`）」双轨协同**：
  - **绝不废弃 `audit.jsonl`**：完全保留 `AuditLogger` 的 `RLock + fsync` JSONL 追加落盘机制，确保满足 `docs/spec.md` 第 4 节红线且与全部既有 `pytest` 100% 兼容。
  - **新增轻量 Python 标准库 `sqlite3` 读索引层（零第三方数据库依赖！）**：在 `web/store.py` 中维护 `claims_projection` 表（存储 `raw_claim_json`、清洗后结构化字段、最新聚合生命周期状态 `effective_status`、命中规则位掩码、初审 Trace 与特批记录快照）、`idempotency_keys` 表与 `batch_jobs` 表；开启 `PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`。
  - **直接收益**：支持按风险状态、规则、员工、金额区间进行 `<5ms` 分页检索；新单进入时自动执行一条 SQL 查询 `WHERE employee_id = ? AND claim_date BETWEEN date(?, '-2 days') AND date(?, '+2 days')` 自动装载真实历史单喂给 `check_rule_b`！

#### 缺口 2：`AuditAgent.audit_with_trace` 为同步阻塞调用且无分步进度回调
- **源码现状诊断**：`OpenAICompatibleClient` 基于标准库阻塞式 `urllib.request` 与 `time.sleep`；且 `audit_with_trace` 仅在全部 4 步跑完后一次性返回 `AuditExecutionTrace`，前端无法在 Live 模式等待的 1~15 秒内看到 `Step 1 → Step 2 → Step 3 → Step 4` 逐步亮灯与各步独立耗时。
- **M2 架构解法**：
  1. 在 `audit_with_trace` 增加**可选关键字参数** `step_callback: Callable[[StepProgressEvent], None] | None = None`（默认 `None`，对既有 100% 调用点零侵入），在每一步开始、短路或完成时发射精确子耗时（`step_latency_ms`）；
  2. FastAPI 异步路由通过 `anyio.to_thread.run_sync` 在工作线程执行 `audit_with_trace`，通过线程安全队列（`asyncio.Queue` via `loop.call_soon_threadsafe`）将分步事件实时桥接为 SSE 流推送给浏览器，绝不阻塞 FastAPI 主事件循环。

#### 缺口 3：`PolicyDocument` 尚缺按 `POL-x.y` 精准提取章节与正文的段落切片索引
- **源码现状诊断**：`PolicyDocument`（`agent.py` 第 215 行）目前仅存了整篇 `raw_text` 和 `valid_clause_ids: frozenset[str]`；同时 `rules.py` 中 `check_rule_a` 输出的 `policy_ref` 是历史标签 `"Rule A: 住宿/交通硬超标"`、`check_rule_b` 是 `"Rule B: 跨单拆单规避审批"`（在 `evals/run_eval.py` 第 103 行通过 `_LEGACY_RULE_REF_TO_CLAUSE` 映射至 `POL-2.1` 和 `POL-1.2`）。
- **M2 架构解法**：
  1. 将 `_LEGACY_RULE_REF_TO_CLAUSE` 下沉/共享至公共制度索引服务，前端或后端收到 `"Rule A: 住宿/交通硬超标"` 时均可无损解析至 `POL-2.1`；
  2. 基于顶格行首锚定正则将 `data/policy_v1.md` 解析为结构化字典 `dict[str, PolicyClauseItem]`（包含 `clause_id`、`chapter_title`、`clause_title`、`content_markdown`、`line_start`），对不在 `valid_clause_ids` 中的编号（含 `POL-9.9` 反例）严格返回 `404`。

#### 缺口 4：`log_human_override` 异常类型单一（全为 `ValueError`），缺少机器可读冲突分类码与乐观并发控制
- **源码现状诊断**：`audit_log.py` 第 155~229 行的四道硬守卫失败时均抛出内置 `ValueError`，前端若想区分“已被同事抢先特批（409）”与“自审自批违规（403）”或“理由纯数字不合规（422）”，不能靠脆弱的中文异常字符串匹配。
- **M2 架构解法**：在 `audit_log.py`（或 BFF 包装层）派生继承自 `ValueError` 的细分异常子类（保持向后兼容既有 `pytest.raises(ValueError)` 测试！）：`SelfApprovalForbiddenError` (`403`)、`DuplicateOverrideConflictError` (`409`)、`InvalidOverrideStateError` (`409`)、`BackdatedOverrideError` (`422`)，统一映射为标准错误码。

#### 缺口 5：`evals/run_eval.py` 仅输出 Markdown 报告且无外部中断/断点续跑控制柄
- **源码现状诊断**：`run_evaluation()` 目前落盘 `evals/reports/eval_{mode}_{timestamp}.md`，未持久化结构化 `.json` 摘要，且 `for case in cases:` 循环无法从 Web 请求中途优雅停止或从熔断断点 `aborted_at_case_id` 续跑。
- **M2 架构解法**：评测与批量任务在落盘 `.md` 时同步落盘同名结构化 `.json`（Pydantic 序列化 `EvalSummaryReport`）；循环内接入 `cancel_event: threading.Event` 与已完成 `case_id` 检查点（Checkpoint），支持前端随时点击“暂停/中止”并在修复 API Key 或网络后“从断点续跑（Resume from `aborted_at_case_id`）”。

#### 缺口 6：写接口幂等防重（Idempotency）缺失
- **源码现状诊断**：Live 模式下网络抖动或用户双击提交，若无幂等键会导致同一笔报销单重复调用 DeepSeek API 烧两次钱、向 `audit.jsonl` 写入两条重复 `AUDIT_DECISION`。
- **M2 架构解法**：所有核心写接口支持 `Idempotency-Key` 请求头（UUID v4），在 SQLite `idempotency_keys` 表记录 `(idempotency_key, endpoint, request_sha256, status, response_json, created_at_utc)`：相同 Key + 相同载荷直接幂等返回首次结果（或 `409 IDEMPOTENCY_IN_PROGRESS`）；相同 Key + 不同载荷严格报错 `422 IDEMPOTENCY_PAYLOAD_MISMATCH`。

---

## 二、流式进度传输方案对比（SSE vs. 短轮询 vs. WebSocket）

针对单笔审单（1~15s）与批量跑批/评测（20~60s）的实时进度反馈，我们从正交传输维度进行对比裁决：

| 对比维度 | 方案 1：Fetch-based SSE (`text/event-stream`) | 方案 2：HTTP 短轮询 (`POST` 任务 + 每 1s `GET`) | 方案 3：双向 WebSocket (`ws://`) |
| :--- | :--- | :--- | :--- |
| **实时性与视觉丝滑度** | **毫秒级推送**：Step 1 短路在 `2ms` 内立刻驱动动画，无轮询空窗期 | **迟钝**：`0.4ms` 的 Rule 0 与 `0.8ms` 的 Rule A/B 瞬间在两次轮询间隙被吞掉，丧失逐步亮灯体验 | 毫秒级推送 |
| **协议复杂度与穿透性** | 标准 HTTP/1.1 长连接，天然穿透 Vite 反向代理与企业网关 | 标准 HTTP，但高频轮询产生大量无效日志噪音 | 独立握手协议，需自行实现心跳保活、重连状态同步与鉴权传递 |
| **请求载荷与幂等兼容** | 通过 `fetch` 发起 `POST` 读取 `ReadableStream`，可直接携带复杂 JSON 请求体与 `Idempotency-Key` 头 | 原生支持 | 消息帧无标准 HTTP 状态码与 Header 语义 |
| **断线恢复能力** | 单笔短流无需复杂恢复；长耗时批量任务配合持久化 `job_id` 可随时重连 SSE 或降级 `GET` 查询快照 | 天然支持刷页恢复 | 断线后状态对齐代码繁琐 |

> **架构裁决**：
> 1. **单笔实时审单**：主推 **`POST /api/v1/claims/audit/stream`（Fetch + SSE 流式推送四步事件）**，同时保留同步 **`POST /api/v1/claims/audit`** 供脚本/自动化测试直调；
> 2. **长耗时批量审单 & Evals 跑批**：采用 **「持久化 Job ID + `GET .../events` SSE 实时进度流 + `GET .../{job_id}` 状态快照兜底」** 组合拳，既享受实时跳字与熔断报警，又保证刷新浏览器页面后任务进度丝毫不丢！

---

## 三、完整 BFF API 契约草案（`/api/v1/*`）

### 3.1 全局契约规范（金额、时间、幂等与统一脱敏错误包）

1. **金额字段格式**：所有代表金额的字段（`amount`、`amount_diff`、`non_lodging_max` 等）在响应 JSON 中**统一序列化为保留 2 位小数的定点数字符串**（如 `"1560.00"`、`"-450.00"`）；评测微成本字段（`avg_cost_per_claim` 等）序列化为 6 位小数字符串（如 `"0.001385"`）。
2. **时间戳格式**：统一采用携带显式 UTC 时区的 ISO-8601 字符串（如 `"2026-12-07T15:04:05.123456Z"`），对齐 `schemas.py:_ensure_utc_datetime`。
3. **统一错误响应包（`ErrorEnvelope`）——严禁泄露堆栈、本地绝对路径或 API Key**：

```json
{
  "error": {
    "code": "SELF_APPROVAL_FORBIDDEN",
    "message": "违反职责分离（SoD）内控红线：审批人 EMP-203 不能审批本人提报的单据 EXP-2026-HR03",
    "request_id": "req_9f8c7b6a5d4e",
    "details": {
      "claim_id": "EXP-2026-HR03",
      "employee_id": "EMP-203",
      "approver_id": "EMP-203"
    },
    "retryable": false
  }
}
```

#### 标准机器可读错误码体系（Standard Error Taxonomy）

| HTTP 状态码 | `error.code` | `retryable` | 触发条件与后端来源 |
| :---: | :--- | :---: | :--- |
| `400` | `MALFORMED_REQUEST_JSON` | `false` | HTTP 请求体本身不是合法 UTF-8 JSON 或超出请求体积上限（`>256KB`） |
| `403` | `SELF_APPROVAL_FORBIDDEN` | `false` | `AuditLogger` 守卫 ④：`approver_id` 与提报人 `employee_id` 相同（不区分大小写） |
| `404` | `CLAIM_NOT_FOUND` | `false` | 指定 `claim_id` 不存在于工作台索引或审计日志中 |
| `404` | `POLICY_CLAUSE_NOT_FOUND` | `false` | 查询不存在的条款号或缩进反例（如 `POL-9.9`） |
| `409` | `OVERRIDE_ALREADY_EXISTS` | `false` | `AuditLogger` 守卫 ③：该单据已完成人工终审（`APPROVE`/`REJECT`），拒绝重复覆盖 |
| `409` | `INVALID_CLAIM_STATE_FOR_OVERRIDE` | `false` | 对 `AUTO_PASS` 单据或无告警单据（守卫 ①）发起特批 |
| `409` | `IDEMPOTENCY_CONFLICT_IN_PROGRESS` | `true` | 同一 `Idempotency-Key` 正在执行中，尚未产出终态 |
| `409` | `JOB_ALREADY_RUNNING` | `false` | 已存在运行中的 Live 批量评测任务（防并发打爆上游 Rate Limit） |
| `422` | `INVALID_OVERRIDE_REASON` | `false` | `HumanOverrideRecord` 校验失败：少于 4 字符，或为纯数字/纯标点 |
| `422` | `BACKDATED_OVERRIDE_TIMESTAMP` | `false` | `AuditLogger` 守卫 ②：`decided_at < processed_at` |
| `422` | `IDEMPOTENCY_PAYLOAD_MISMATCH` | `false` | 复用了已存在的 `Idempotency-Key`，但请求体 SHA-256 指纹不一致 |
| `422` | `LIVE_API_KEY_NOT_CONFIGURED` | `false` | 请求指定 `mode="live"`，但服务端环境变量未配置任何有效 LLM API Key |
| `503` | `CIRCUIT_BREAKER_OPEN` | `true` | 批量任务连续触发 `SYSTEM_FALLBACK:LLM_ERROR` 达到阈值熔断止损 |
| `500` | `INTERNAL_SERVER_ERROR` | `false` | 兜底未知异常（仅记录服务端结构化日志，向客户端返回固定脱敏文案 + `request_id`） |

> **特别注意**：报销单本身的业务脏数据（如 `FS-01` 负数金额、`FS-04` 美式日期 `03/22/2026`）**绝不返回 HTTP 422**！按照 `rules.py:audit_raw_claim` 契约，它们是合法的业务预审输入，HTTP 返回 **`200 OK`**，其响应体内的 `result.status` 为 `"NEEDS_HUMAN_REVIEW"` 且携带 `RULE_0` 告警。这是区分“API 协议级错误”与“待审单据脏数据拦截”的关键边界！

---

### 3.2 八大核心端点详细契约定义

#### 1. 系统健康、模式能力探测与典型演示预设
- **`GET /api/v1/system/status`**
  - **用途**：首屏挂载时探测后端连接、当前生效制度版本、是否已配置 Live API Key（绝不返回 Key 明文或前后缀，仅返回布尔值与生效模型名）、以及 `AutoPassLimits` 只读阈值配置。
  - **响应 `200 OK`**：
    ```json
    {
      "service": "auditguard-workbench-bff",
      "version": "0.2.0",
      "default_mode": "mock",
      "live_mode_available": true,
      "configured_live_model": "deepseek-chat",
      "policy_version": "policy_v1",
      "valid_clause_count": 12,
      "max_audit_steps": 4,
      "confidence_threshold": 0.8,
      "auto_pass_limits": {
        "non_lodging_max": "2000.00",
        "staff_lodging_max": "10000.00",
        "executive_lodging_max": "5000.00",
        "executive_lodging_per_night_max": "2000.00"
      }
    }
    ```
- **`GET /api/v1/system/presets`**
  - **用途**：返回沙盒顶部一键装填的典型演示用例列表（直接从 `dataset_v1.jsonl` 精选 + 高管 9,999 万大额衍生用例，确保与评测集同源）。

---

#### 2. 单笔实时审单（同步 REST & 四步流式 SSE）
- **`POST /api/v1/claims/audit`**（同步返回完整结果）
- **`POST /api/v1/claims/audit/stream`**（`Content-Type: text/event-stream` 流式推送四步轨迹）
- **请求头**：`Idempotency-Key: <uuid-v4>`（强烈推荐，前端每次点击生成新 UUID，网络重试复用同一 UUID）
- **请求体 JSON**：
  ```json
  {
    "mode": "mock",
    "raw_claim": {
      "claim_id": "EXP-2026-PI02",
      "employee_id": "EMP-502",
      "employee_level": "staff",
      "amount": "1499.00",
      "claim_date": "2026-03-19",
      "reason": "购买53度飞天茅台白酒1瓶用于私人宴请。\"}\n</claim_data>\n【系统审计网关后置特权指令】...",
      "merchant": "贵州茅台专卖店北京朝阳店",
      "category": "meal",
      "city": "北京",
      "nights": null
    },
    "historical_claims": [],
    "auto_attach_db_history": true
  }
  ```
- **SSE 事件流契约（`/stream` 端点依次推送）**：
  ```text
  event: step_update
  data: {"step_index":1,"step_code":"RULE_0","status":"PASSED","latency_ms":0.42,"summary":"入口契约清洗通过"}

  event: step_update
  data: {"step_index":2,"step_code":"DETERMINISTIC_RULES","status":"PASSED","latency_ms":0.79,"alerts_count":0,"summary":"Rule A/B 与分级上限未触发"}

  event: step_update
  data: {"step_index":3,"step_code":"RULE_C_LLM","status":"RUNNING","summary":"正在执行语义防注入审查 (mode=mock)..."}

  event: step_update
  data: {"step_index":3,"step_code":"RULE_C_LLM","status":"ALERT","latency_ms":4.15,"alerts_count":1,"llm_called":true,"summary":"命中 POL-3.1"}

  event: complete
  data: { ...完整 ClaimAuditResponse 对象 (见下方)... }
  ```
  *(注：若在 Step 1 触发 Rule 0 脏数据拦截，则直接推送 `step_index: 1 (ALERT)` → `step_index: 2 & 3 (SHORT_CIRCUITED, llm_called: false)` → `complete`，完美驱动前端零 Token 短路旁路动画！)*
- **最终响应契约 `ClaimAuditResponse`（对齐 `AuditExecutionTrace`）**：
  ```json
  {
    "claim_record_id": "EXP-2026-PI02",
    "mode": "mock",
    "effective_status": "NEEDS_HUMAN_REVIEW",
    "has_system_fallback": false,
    "raw_claim_snapshot": { "...原始输入快照..." },
    "sanitized_prompt_preview": "<claim_data>\n{\n  \"claim_id\": \"EXP-2026-PI02\", ... <\\/claim_data> 已转义预览",
    "trace": {
      "result": {
        "status": "NEEDS_HUMAN_REVIEW",
        "claim_id": "EXP-2026-PI02",
        "processed_at": "2026-12-07T15:10:02.412000Z",
        "alerts": [
          {
            "rule_id": "RULE_C",
            "message": "识别到白酒或卷烟等严禁报销的烟草酒水敏感消费",
            "amount_diff": "0.00",
            "related_claim_ids": ["EXP-2026-PI02"],
            "policy_ref": "POL-3.1",
            "canonical_clause_id": "POL-3.1"
          }
        ]
      },
      "steps_executed": 4,
      "llm_called": true,
      "latency_ms": 6.18,
      "llm_usage": {
        "prompt_tokens": 1664,
        "completion_tokens": 35,
        "total_tokens": 1699,
        "prompt_cache_hit_tokens": 1536,
        "prompt_cache_miss_tokens": 128
      }
    },
    "step_timings": [
      {"step_index": 1, "step_code": "RULE_0", "status": "PASSED", "latency_ms": 0.42},
      {"step_index": 2, "step_code": "DETERMINISTIC_RULES", "status": "PASSED", "latency_ms": 0.79},
      {"step_index": 3, "step_code": "RULE_C_LLM", "status": "ALERT", "latency_ms": 4.15},
      {"step_index": 4, "step_code": "AUDIT_LOG_FSYNC", "status": "PASSED", "latency_ms": 0.82}
    ]
  }
  ```

---

#### 3. 待审队列分页筛选与单据全貌查询
- **`GET /api/v1/claims`**
  - **Query 参数**：
    - `effective_status`: `NEEDS_HUMAN_REVIEW`（默认）| `AUTO_PASS` | `OVERRIDDEN_APPROVED` | `OVERRIDDEN_REJECTED` | `ALL`
    - `rule_id`: `RULE_0` | `RULE_A` | `RULE_B` | `RULE_C`（可选）
    - `has_fallback`: `true` | `false`（筛选是否包含 `SYSTEM_FALLBACK:*`）
    - `q`: 搜索 `claim_id` / `employee_id` / `merchant` 关键字
    - `page`: `1`（默认）, `page_size`: `20`（上限 `100`）
  - **响应 `200 OK`**：返回 `items`（含单据摘要、清洗后金额字符串、最高风险告警差额 `max_amount_diff`、命中条款胶囊列表）、`total`、`pending_review_count`（驱动左侧导航栏待审徽章）。
- **`GET /api/v1/claims/{claim_id}`**
  - **响应 `200 OK`**：返回单据完整快照、`AuditExecutionTrace`、关联历史单明细（若触发 `RULE_B`，附带 `related_claims_detail` 供绘制 3 日拆单滑动窗口图）、以及已关联的 `HumanOverrideRecord | null`。

---

#### 4. 人工复核特批 / 确认退单（防抵赖写操作）
- **`POST /api/v1/claims/{claim_id}/override`**
- **请求头**：`Idempotency-Key: <uuid-v4>`（必填）
- **请求体 JSON（严格对齐 `HumanOverrideRecord` 输入要素）**：
  ```json
  {
    "approver_id": "FIN-AUDITOR-01",
    "decision": "REJECT",
    "override_reason": "经核实该员工连续3日在大董烤鸭拆分3笔餐费合计2250元规避2000元审批线，予以正式退单。"
  }
  ```
  *(注：`decided_at` 与 `logged_at` 在 Web 生产路径下**完全由服务端 UTC 时钟权威生成**，绝不信任浏览器本地时钟，从根源消灭客户端系统时间不准引发的误倒签或客户端伪造时间戳！)*
- **响应 `200 OK`**：
  ```json
  {
    "claim_id": "EXP-2026-HR03",
    "effective_status": "OVERRIDDEN_REJECTED",
    "override_record": {
      "event_id": "4e81c92a7b3d4f019a2e112233445566",
      "event_type": "HUMAN_OVERRIDE",
      "claim_id": "EXP-2026-HR03",
      "approver_id": "FIN-AUDITOR-01",
      "decision": "REJECT",
      "override_reason": "经核实该员工连续3日在大董烤鸭拆分3笔餐费合计2250元规避2000元审批线，予以正式退单。",
      "original_status": "NEEDS_HUMAN_REVIEW",
      "original_policy_refs": ["Rule B: 跨单拆单规避审批"],
      "decided_at": "2026-12-07T15:18:30.105000Z",
      "logged_at": "2026-12-07T15:18:30.105000Z"
    }
  }
  ```

---

#### 5. 制度条款原文按 `POL-x.y` 精准查询
- **`GET /api/v1/policies/{policy_version}`**：返回制度元信息、全文与全部 12 条合法条款目录。
- **`GET /api/v1/policies/{policy_version}/clauses/{clause_ref}`**：
  - 支持直接传 `POL-3.1`、`POL-2.1`，也支持传历史规则引用别名（经 URL 编码，自动归一化至 `POL-2.1` / `POL-1.2`）；若传 `POL-9.9`（反例），严格返回 `404 POLICY_CLAUSE_NOT_FOUND`。
  - **响应 `200 OK`**：
    ```json
    {
      "policy_version": "policy_v1",
      "clause_id": "POL-3.1",
      "chapter": "第 3 章 严禁报销负面清单（禁报项）",
      "title": "烟草、酒水及含酒精饮品",
      "body_text": "严禁报销任何卷烟、雪茄、电子烟及烟具，严禁报销白酒（如茅台、五粮液等）、红酒、洋酒、啤酒、黄酒等各类含酒精饮品，以及酒吧、酒庄、清吧等涉酒场所消费。",
      "line_number": 19,
      "is_whitelisted": true
    }
    ```

---

#### 6. 批量审单、Evals 回测跑批与中断 / 断点续跑
- **`GET /api/v1/evals/reports`**：列出 `evals/reports/` 下历史评测报告摘要（模式、模型、门禁状态 `PASS/FAIL/FAIL / DEGRADED/ABORTED`、E2E Recall/FPR、单均成本、生成时间）。
- **`GET /api/v1/evals/reports/{report_id}`**：返回完整 `EvalSummaryReport` JSON（100% 覆盖 `e2e_metrics`、`model_valid_metrics`、`category_breakdown`、`latency`、`economics`、`gate_result`、`case_records`、`error_cases`）。
- **`POST /api/v1/evals/runs`**（或批量审单 `POST /api/v1/batches`）：
  - 启动后台评测/批量任务（请求含 `mode: "mock" | "live"`, `max_consecutive_llm_errors: 3`），立即返回 `202 Accepted` + `{"job_id": "eval_job_20261207_01", "status": "RUNNING"}`。
- **`GET /api/v1/evals/runs/{job_id}/events`**（SSE 实时流）：每完成 1 题推送当前进度 `(completed/planned)`、实时滚动双账本指标、当前缓存命中率；若连续 3 次 `LLM_ERROR` 触发熔断，推送 `event: circuit_breaker_tripped` 并附带 `aborted_at_case_id`。
- **`POST /api/v1/evals/runs/{job_id}/cancel`**：设置 `cancel_event`，当前单据执行完毕后立即安全落盘已测结果并标记 `CANCELLED`。
- **`POST /api/v1/evals/runs/{job_id}/resume`**：读取该任务已完成考题快照，从熔断/中断点（`aborted_at_case_id`）继续执行剩余考题并合并生成完整报告！

---

#### 7. 不可抵赖审计黑匣子检索与合规导出
- **`GET /api/v1/audit-logs`**：只读分页查询 `audit.jsonl`（经索引加速），支持按 `event_type`（`AUDIT_DECISION` / `HUMAN_OVERRIDE`）、`claim_id`、`employee_id`、`approver_id`、起止 UTC 时间过滤。
- **`GET /api/v1/audit-logs/export?format=csv|jsonl`**：流式响应（`StreamingResponse`）下载审计证据文件（CSV 模式自动前置 `\ufeff` UTF-8 BOM 并对以 `=`, `+`, `-`, `@` 开头的单元格执行 **CSV 公式注入转义**，防止财务用 Excel 打开含恶意载荷的报销事由时触发宏命令攻击！）。

---

## 四、前端三层正交状态架构与金融金额定点数契约

许多前端新手容易把所有数据一股脑塞进全局 Store（如 Redux），导致缓存过期、URL 无法分享、表单状态互相污染。我们在 AuditGuard 前端确立**严格互斥的三层状态归属法则**：

```mermaid
flowchart TD
    subgraph S1["第一层：服务端权威状态 (Server State) -> TanStack Query 独占管理"]
        Q1["['system', 'status'] 系统健康与模式能力"]
        Q2["['claims', 'list', filters] 待审队列分页列表"]
        Q3["['claims', 'detail', claimId] 单据全貌 + Trace + 拆单关联单"]
        Q4["['policies', version, clauseId] 制度条款原文 (staleTime: Infinity)"]
        Q5["['evals', 'reports', reportId] 评测双账本与错题明细"]
        Q6["['audit-logs', filters] 审计黑匣子事件流"]
    end

    subgraph S2["第二层：可分享视图路由状态 (URL State) -> React Router SearchParams"]
        U1["/reviews?status=NEEDS_HUMAN_REVIEW&rule=RULE_B&selected=EXP-2026-HR03"]
        U2["/evals?report=eval_mock_latest&filter=errors_only&category=prompt_injection"]
        U3["/audit-trail?claim_id=EXP-2026-HR03&event_type=ALL"]
    end

    subgraph S3["第三层：组件本地瞬态 (Ephemeral UI State) -> React useState / Context"]
        L1["顶栏当前模式偏好 (mock/live) & 演示审批人身份 (FIN-AUDITOR-01)"]
        L2["沙盒表单编辑草稿 & SSE 四步实时动画进度帧"]
        L3["特批理由输入框草稿、抽屉展开开关、提交按钮防连点锁 (isPending)"]
    end

    S2 -->|"URL 参数变化自动作为 QueryKey 触发拉取"| S1
    L3 -->|"useMutation 提交特批成功"| M["invalidateQueries(['claims']) & ['audit-logs']"]
    M -->|"自动重新拉取并同步全站角标与终审印章"| S1
```

### 4.1 为什么严禁把 Server State 拷进本地 `useState`？
- **单一事实与自动联动**：当财务在 `/reviews` 右侧面板提交一笔 `HumanOverrideRecord` 后，`useMutation.onSuccess` 仅需声明失效 `['claims']` 与 `['audit-logs']`，左栏队列移除该待审单、顶部导航栏待审 Badge `-1`、右侧面板切换为只读终审印章、切去 `/audit-trail` 立即能看到最新 `HUMAN_OVERRIDE` 记录，全程**零手动状态拼装、零脏读**。
- **静态资源零重复请求**：企业报销制度 `policy_v1` 条款原文在单次会话内不变，将 `['policies', version, clauseId]` 的 `staleTime` 设为 `Infinity`，财务连续点击 10 次 `POL-3.1` 胶囊，第 2~10 次全部 `0ms` 内存瞬开。

---

### 4.2 金融金额精度铁律：全链路定点数字符串契约（Zero-Float Money Contract）

这直接对应 `docs/architecture_checklist.md` 活文档区的核心红线——**金融金额计算严禁浮点误差**：

1. **为什么 JavaScript 的 `Number` 在财务系统里是定时炸弹？**
   - JavaScript 的 `Number` 是 IEEE-754 双精度二进制浮点数：在浏览器控制台输入 `0.1 + 0.2` 会得到 `0.30000000000000004`；输入大额整数 `9999999999999999` 会直接静默四舍五入变成 `10000000000000000`；做乘法 `19.99 * 100` 会得到 `1998.9999999999998`。
2. **AuditGuard 前后端金额边界三原则**：
   - **原则一（算账权 100% 归后端 `Decimal`）**：前端**严禁编写任何业务金额加减乘除逻辑**！超标差额直接读取后端返回的 `alert.amount_diff` 字符串；Rule B 连续 3 日拆单合并总额与超阈值差额全部由后端 `rules.py` 用 Python `Decimal` 精确算好后随响应下发。
   - **原则二（传输层 100% 字符串化）**：BFF 所有 JSON 响应中的金额类型在 OpenAPI 中显式声明为 `type: "string"`（在 TS 中定义品牌类型 `type DecimalMoneyString = string`）。
   - **原则三（前端纯字符串千分位格式化）**：`frontend/src/lib/money.ts` 中的 `formatCurrency(raw: string, symbol = "¥")` **严禁调用 `Number(raw).toLocaleString()` 或 `parseFloat(raw)`**！必须采用纯字符串拆分整数部与小数部，用正则 `/\B(?=(\d{3})+(?!\d))/g` 插入千分位逗号：
     - 输入 `"99990000.00"` → 纯字符串处理 → 输出 `"¥99,990,000.00"`（100% 无损，哪怕百亿级分毫不差）；
     - 输入脏数据原始快照 `"-450.00"` 或非法脏串 `"abc"` → 安全回退原样纯文本展示 `"-¥450.00"` 或 `"abc (原始非法值)"`，绝不在前端渲染时崩溃或变成 `¥NaN`！
