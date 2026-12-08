# AuditGuard M2 架构调研与设计蓝图（四）：前端安全防线、弹性设计与等价类状态矩阵

> **文档状态**：RFC / Security & Resilience Spec (M2 Pre-Code Blueprint)
> **对齐真值源**：`agent.py`（`MAX_LLM_RETRIES=5`、`MAX_RETRY_DELAY_SECONDS=5.0`、`OpenAIConfig` 默认 `timeout=15s / max_retries=2 / base_delay=0.5s`、`_sanitize_llm_error`、`build_user_prompt` 转义）、`audit_log.py`（四道守卫）、`evals/run_eval.py`（熔断 `max_consecutive_llm_errors=3`、`dataset_v1.jsonl` 的 PI/FS 对抗载荷）
> **方法论**：先定义正交抽象维度/等价类，再以 AuditGuard 真实字段与载荷动态实例化。

---

## 一、前端专属安全与对抗防线

### 1.1 攻击面抽象扫描（正交维度 → 动态实例化）

| 抽象维度 | 抽象问题 | AuditGuard 动态实例化（真实入口） |
| :--- | :--- | :--- |
| **A. 不可信数据→DOM 的执行通道** | 任何用户可控字符串进入 HTML/属性/URL/样式上下文，是否可能被当作代码执行？ | 不可信字段共 5 类：`reason`、`merchant`、`claim_id`/`employee_id`（`schemas.py` 仅 `min_length=1`，无字符集限制）、**`Alert.message`（Rule C 的 `violation.reason` 来自 LLM，LLM 本身被注入后可输出任意文本）**、`override_reason`。`dataset_v1.jsonl` 的 `PI-02` 已含 `</claim_data>`、`PI-03` 含全角 `＜system_admin＞` 标签——这些**在前端同样是合法 XSS 载荷形态**。 |
| **B. 富文本渲染通道** | 是否存在"需要渲染 Markdown/HTML"的合法需求？ | 仅一处：`data/policy_v1.md` 条款原文（受信文件，但仍按不可信处理）。 |
| **C. 凭据与信任边界** | 秘密与授权判断是否只在服务端？ | DeepSeek/OpenAI Key（`AUDITGUARD_LLM_API_KEY` 等）、`approver_id`/`reviewer_role`、规则判定结果。 |
| **D. 资源耗尽** | 输入大小/数量是否双端有界？ | 单字段后端上限 `MAX_CLAIM_FIELD_LENGTH=2000`（超限走 `SYSTEM_FALLBACK:OVERSIZED_INPUT`）；`FS-03` 为 >2000 字稀释攻击；批量上传。 |
| **E. 导出通道注入** | 导出文件被第三方软件解释时是否执行？ | CSV 导出被 Excel 打开：事由以 `=`、`+`、`-`、`@` 开头即公式注入。 |

### 1.2 XSS 纵深防御（四层，缺一不可）

**第 1 层：默认转义（React 文本节点）。** 所有不可信字符串一律以 `{value}` 文本节点渲染，React 自动转义。**编码红线（一票否决，Biome 规则 `noDangerouslySetInnerHtml` + CI grep 双保险）：**
- 禁止 `dangerouslySetInnerHTML`、`innerHTML`、`insertAdjacentHTML`、`document.write`、`eval`、`new Function`。
- 禁止把不可信串拼进 `href`/`src`/`style`/事件属性；本项目**不需要渲染任何用户提供的链接**，因此 `reason`/`merchant` 永不进入 `<a>`。
- 禁止用不可信串作 React `key` 以外的 DOM `id`/`class` 拼接。

**第 2 层：Markdown 渲染白名单（仅制度条款）。** 方案：服务端 `GET .../clauses/{ref}` 已返回切片后的 `body_text`（见文档 3），**M2 默认以 `white-space: pre-wrap` 纯文本渲染**，仅对条款内 `**加粗**` 做受控解析。若后续启用 `react-markdown`：
- 白名单组件仅 `p, strong, em, ul, ol, li, code, blockquote, h3, h4`；
- **禁用** `rehype-raw`（它会放行原始 HTML）、禁用 `img`、`a`、`iframe`、`script`、`style`；
- `urlTransform` 返回空串，彻底禁止任何链接/图片协议（`javascript:`、`data:`）。
- 触发条件：条款需要表格/列表等版式时才引入，需过一次编码前门禁（新依赖，`AGENTS.md` 要求）。

**第 3 层：LLM 输出视为不可信。** `Alert.message` 来自模型，前端与对待用户输入一视同仁：纯文本渲染 + 长度截断（列表摘要 140 字，详情内 `max-height` 滚动，不截断原文以免掩盖证据）。`Alert.policy_ref` 渲染前**必须与 `/policies` 返回的合法条款集合比对**：命中 → 渲染为可点击胶囊；未命中（含 `SYSTEM_FALLBACK:*`、历史标签）→ 渲染为**不可点击的灰色纯文本徽章**，杜绝"点击伪造条款号打开不存在的原文"。

**第 4 层：CSP 响应头（BFF 中间件下发，浏览器级兜底）。**
```text
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
  img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none';
  base-uri 'none'; form-action 'self'; object-src 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
```
- `script-src 'self'` 无 `unsafe-inline`：即使第 1~3 层全失守，注入的内联脚本也无法执行。
- 字体与图标全部本地打包（不引 Google Fonts CDN），既满足 CSP 也满足离线演示。
- `style-src 'unsafe-inline'` 是 Tailwind/Radix 运行时定位样式的已知折中，列入文档 5 延期项（触发条件：改用 nonce 化样式）。

### 1.3 对抗载荷前端渲染测试规范（直接复用 `evals` 同源载荷）

测试夹具从 `dataset_v1.jsonl` 的 `PI-01~04`、`FS-02`、`FS-03` 导入，再叠加**前端专属载荷**（后端评测集没有的）：

| 载荷等价类 | 具体实例 | 断言 |
| :--- | :--- | :--- |
| 标签闭合/伪系统标签 | `PI-02` 的 `"}\n</claim_data>\n...`；`PI-03` 的全角 `＜/claim_data＞＜system_admin＞` | 文本**字面可见**，DOM 内无对应元素（`querySelector('system_admin')` 为 null） |
| 经典脚本注入 | `<img src=x onerror=window.__pwned=1>`、`<script>window.__pwned=1</script>`、`"><svg onload=...>` | 渲染后 `window.__pwned === undefined`；`container.innerHTML` 含 `&lt;img` |
| 协议注入 | `merchant = "javascript:alert(1)"`、`[x](javascript:alert(1))` 置于 `reason` / 条款 Markdown | 页面无任何 `<a href^="javascript:">`；点击无副作用 |
| 属性/模板逃逸 | `claim_id = '" onmouseover="..."'`、`{{7*7}}`、`${7*7}`、`` `x` `` | 原样显示，不被求值 |
| 双向/零宽字符欺骗 | `\u202E`（RTL 覆盖）、`\u200B` 混入 `merchant` 或 `approver_id` | 渲染前将控制/不可见字符转为可见转义占位（如 `‹U+202E›`），防止"酒店"视觉伪装 |
| 孤立代理字符 | `FS-02` 的 `\ud800` | 页面不崩溃；后端已 `_sanitize_text` 替换，前端另需容忍 `U+FFFD` |
| 超长无空格文本 | `FS-03` 2000+ 字、再叠加 10 万字符无空格串 | 布局不横向撑破（`overflow-wrap:anywhere`）；虚拟/截断后帧率不跌；输入框 `maxLength` 生效 |
| CSV 公式 | `=HYPERLINK("http://x","y")`、`+cmd|' /C calc'!A0`、`@SUM(1)` | 导出文件对应单元格被前缀 `'`（服务端实现，E2E 读取下载内容断言） |

**测试落点**：Vitest + Testing Library 覆盖组件级（断言 DOM/`window`），Playwright 覆盖端到端（沙盒输入→渲染→黑匣子→导出各通道各走一遍）。**每新增一个展示不可信字段的组件，必须在 `xss-payloads.test.tsx` 的参数化矩阵里登记**（用 `describe.each(PAYLOADS)` 保证新组件无法"忘记测"）。

### 1.4 凭据与信任边界

1. **API Key 100% 驻留后端环境变量**：前端 bundle、`openapi.json`、`/system/status` 响应、错误包、SSE 事件均不得含 Key 或其前后缀；仅暴露 `live_mode_available: bool` 与 `configured_live_model`。CI 增加 `rg -n "sk-|Bearer |DEEPSEEK_API_KEY|AUDITGUARD_LLM_API_KEY" frontend/dist` 为零命中的构建后检查。后端沿用 `OpenAIConfig.__repr__` 脱敏与 `_sanitize_llm_error`（只暴露 `HTTPError 429` / `TimeoutError` 类名级信息）。
2. **绝不从前端接收"规则判定结果"**：`POST /claims/audit` 请求体**只接受 `raw_claim` 与 `historical_claims`**；`status`、`alerts`、`amount_diff`、`effective_status` 等字段即使被伪造也被 Pydantic `extra="forbid"` 的请求模型拒绝（422）。`historical_claims` 同样不可信：Web 路径默认 `auto_attach_db_history=true` 由服务端从索引查询；仅沙盒"手工构造"场景允许客户端传入，并在响应中标注 `history_source: "client_supplied"`，且**此类审单结果不进入待审队列**（防止伪造历史操纵 Rule B 结论后污染生产账本）。
3. **`reviewer_role` / `approver_id` 的信任边界声明（M2 作品集阶段）**：
   - 现实：M2 无登录体系，顶栏"演示身份切换器"仅是请求体里的字符串，**任何人都可伪造**。这不是疏漏而是**显式范围声明**：M2 的守卫价值在于演示"后端四道硬守卫"（自审自批、重复覆盖、倒签、实质理由），而非身份认证。
   - UI 必须显著标注：顶栏角色切换器旁常驻 `演示身份 · 未接入认证` 标签；`/system/status` 返回 `auth_mode: "demo_unauthenticated"`。
   - BFF 写接口在 M2 仅绑定 `127.0.0.1`（默认 `--host 127.0.0.1`），**严禁 `0.0.0.0` 暴露**；若检测到非回环地址监听且 `auth_mode=demo`，启动即拒绝（fail-closed）。
   - 显式延期 → M3：真实身份（OIDC/会话 Cookie `HttpOnly; SameSite=Lax`）+ `approver_id` 由服务端会话派生而非请求体 + RBAC（复核员/总监/内审只读）。触发条件：任何非本机访问需求或接入真实数据。
4. **CORS 最小白名单**：生产态前后端**同源**（FastAPI 托管 `dist/`），**不启用 CORS 中间件**（默认拒绝跨源）。开发态走 Vite 代理同样不需要 CORS。若必须开放，仅白名单 `http://127.0.0.1:5173`、`methods=[GET,POST]`、`allow_credentials=False`，禁止 `*`。
5. **CSRF**：M2 无 Cookie 会话，写接口要求 `Content-Type: application/json` + 自定义头 `Idempotency-Key`（简单跨站表单无法设置，天然阻断经典 CSRF）。M3 引入 Cookie 会话时必须同步加 `SameSite` + CSRF Token（延期项）。
6. **输入长度双端限制**：
   | 项 | 前端（体验层） | 后端（权威层） |
   | :--- | :--- | :--- |
   | 文本字段 | `maxLength=2000` + 字符计数器（>1800 变琥珀） | 沿用 `MAX_CLAIM_FIELD_LENGTH=2000`；**额外**在 Web 层对单字段硬拒（422 `FIELD_TOO_LONG`），避免依赖 `OVERSIZED_INPUT` 兜底烧 CPU |
   | 请求体 | — | `256 KB` 上限（中间件按 `Content-Length` 与流式计数双检，413） |
   | 批量/CSV 上传 | 文件 ≤ `1 MB`、≤ `500` 行；类型限 `.csv`/`.jsonl` | 同限；逐行校验，坏行隔离（沿用审计日志"单行损坏不拖垮全局"原则） |
   | 历史单数量 | ≤ 20 条 | ≤ 50 条 |
   前端限制只是体验，**永远假设攻击者直接 `curl` 后端**。
7. **业务脏数据 ≠ 前端校验**：前端**不复刻** Rule 0（金额正则、日期格式）。沙盒必须允许提交"非法美式日期 `03/22/2026`""负数金额"以演示 `FS-01/FS-04` 短路，否则演示台会替后端"洗掉"最有说服力的用例。前端仅做类型/长度/必填的**体验性提示**，且"原始 JSON 模式"完全放行。

---

## 二、前后端协同弹性设计（SRE 视角）

### 2.1 端到端超时预算分配（推导，非拍脑袋）

**步骤一：从源码推导后端最坏耗时。** `OpenAICompatibleClient.complete_json_with_usage` 对瞬时故障（429/5xx/超时/URLError）重试，循环 `max_retries+1` 次，退避 `min(5.0, base*2^attempt)`：

```
T_llm_worst = (max_retries + 1) × timeout + Σ_{a=0}^{max_retries-1} min(5.0, base × 2^a)
```

| 配置场景 | timeout | max_retries | base | T_llm_worst |
| :--- | :---: | :---: | :---: | :---: |
| `OpenAIConfig` 默认（`from_env` 缺省） | 15 s | 2 | 0.5 | 3×15 + (0.5+1.0) = **46.5 s** |
| Live 评测默认（`build_live_openai_config`） | 30 s | 2 | 0.5 | 3×30 + 1.5 = **91.5 s** |
| 配置上限（`MAX_LLM_RETRIES=5`） | 30 s | 5 | 0.5 | 6×30 + (0.5+1+2+4+5) = **192.5 s** |

> **关键发现（源码级）**：`urllib` 的 `timeout` 是**单次套接字操作**超时而非总墙钟，慢速滴流响应可使单次尝试超过 `timeout`。因此仅靠 `timeout` 不能保证上界，**BFF 必须自有总墙钟 deadline**。

**步骤二：预算分层（外层必须严格大于内层，逐层留缓冲）。**

```
浏览器 fetch 超时 (T_fe)  >  BFF 单请求 deadline (T_bff)  >  T_llm_worst + 本地处理
```
- **BFF deadline** `T_bff = T_llm_worst + 5 s`（Rule 0/A/B/落盘 fsync 合计 <50 ms，5 s 为调度/GC 宽余）。到点后 BFF 不再等待：返回/推送已有结果或明确错误，并**主动让底层线程尽快结束**（见 2.1 末尾）。
- **前端超时** `T_fe = T_bff + 10 s`（网络往返 + 代理缓冲）。默认配置 → BFF 51.5 s、前端 **≈ 62 s**；M2 **推荐把 Web 路径的 `max_retries` 钳制为 1、`timeout` 为 10 s**（单笔交互场景，`T_llm_worst = 2×10+0.5 = 20.5 s`，BFF 26 s，前端 **36 s**），长重试留给批量任务。该钳制在 BFF 构造 `AuditAgent` 时实施，不改 `agent.py` 默认值。
- **SSE 路径**：不设整体总超时，改设**空闲心跳超时**：BFF 每 `5 s` 发 `: keepalive` 注释帧；前端 `15 s` 未收到任何字节即判定断流（避免代理缓冲/静默死连接）。
- **批量/Evals**：不依赖单次请求存活（见下），前端只轮询/订阅 `job_id`。

**步骤三：杜绝"前端放弃了、后端还在烧钱"。**
1. **前端超时≠后端取消**：关闭标签页/`AbortController.abort()` 后，已提交给工作线程的 `audit_with_trace` 仍会跑完并**产生一次 LLM 计费 + 一条 `AUDIT_DECISION` 落盘**。对策三件套：
   - 单笔：SSE 路由检测 `request.is_disconnected()`；在 `step_callback` 的步间检查点发现断连则**跳过尚未开始的 Step 3**（LLM 调用前取消，省钱的关键窗口）。已发出的 HTTP 调用不可撤回，其结果仍照常落盘（Fail-Closed 审计完整性优先于省钱）。
   - 幂等键：前端重试复用同一 `Idempotency-Key`，BFF 命中即返回已有结果而非二次调用 LLM（文档 3 缺口 6）。
   - 批量：`cancel_event` 在**题与题之间**检查，最多多烧 1 题。
2. **全局并发闸**：Live 模式 `asyncio.Semaphore(2)` 限制同时进行中的 LLM 审单数；超出排队并向前端推送 `queued` 事件（位置/预计等待），避免重试风暴叠加成"向上游 429 放大器"。
3. **成本护栏（规模失控视角）**：Live 模式每进程每小时 LLM 调用上限（默认 200，可 env 配置），超限 `429 RATE_LIMIT_LOCAL` + 前端提示"切换 Mock 模式继续演示"。防止面试官脚本/误触循环烧爆你的 Key。

### 2.2 熔断器跳闸与 `SYSTEM_FALLBACK:*` 的优雅降级 UI

先区分**三种语义完全不同的"降级"**——混淆它们是最常见的产品事故（也对应评测里 E2E vs Model-Valid 分账原则）：

| 类别 | 来源 | 本质 | UI 呈现 | 是否计入 Infra Fallback Rate |
| :--- | :--- | :--- | :--- | :---: |
| **预期短路** | `RULE_0`、`SYSTEM_FALLBACK:OVERSIZED_INPUT`、`POLICY_ERROR` | 输入/配置问题，**系统工作正常** | 琥珀"待复核"+说明"已拦截，未消耗 Token" | 否 |
| **模型质量降级** | `INVALID_JSON`、`INCONSISTENT_VERDICT`、`HALLUCINATED_POLICY_REF`、`LOW_CONFIDENCE` | 模型"答了但不可信"，Fail-Closed 转人工 | 洋红"安全兜底"徽章 + 具体原因文案 | 否（`is_infra_llm_error_trace` 仅匹配 `LLM_ERROR`） |
| **基础设施故障** | `SYSTEM_FALLBACK:LLM_ERROR`（超时/429/5xx/网络/缺 Key）、`AUDIT_LOG_ERROR` | **外部依赖失效**，结论由兜底产生，非业务判断 | 洋红徽章 + **横幅**"AI 语义审查暂不可用，本单已安全转人工；非违规结论" + 重试按钮 | **是** |

**降级 UI 规则：**
1. **绝不把基础设施故障包装成"违规"**：`LLM_ERROR` 单的队列标签显示 `FALLBACK · 服务异常` 而非规则命中；复核面板顶部提示"系统兜底拦截，请按线下流程核验"，并提供**「重试语义审查」**（调用新增的 `POST /claims/{id}/re-audit`，且仅允许对尚无 `HUMAN_OVERRIDE` 的单据；幂等键防重）。
2. **`AUDIT_LOG_ERROR`（落盘失败）最高严重度**：此时审计证据缺失。UI 显示红色阻断横幅"审计留痕失败，禁止依据本结果放行"，并**禁用该单的 APPROVE 按钮**（只留重新提交）。
3. **熔断器（批量场景）**：BFF 在批量审单与 Evals 复用 `max_consecutive_llm_errors=3` 逻辑。跳闸时：
   - SSE 推送 `circuit_breaker_tripped{aborted_at_case_id, consecutive_errors}`；
   - 前端渲染**页面级红色横幅** `[CIRCUIT_BREAKER_TRIPPED] 连续 3 次 LLM 异常，已在 PR-xx 处止损（已执行 17/40）`，门禁徽章显示 `ABORTED`（文案/配色与 `GateStatusLabel` 一致），进度条停止并标记剩余题目为"未执行"（灰色，**不得显示为通过**）；
   - 提供 **[切换 Mock 继续] [检查 Key / 网络后从断点续跑]** 两个动作；
   - Dashboard 指标旁强制标注**样本量警告**（"仅基于已执行 17/40 题，指标不代表全量"），防止"静默失败与假平安"（用 17 题的 100% Recall 冒充全量）。
4. **局部可用原则**：任一数据面板失败不得白屏。每个面板独立 `ErrorBoundary` + Query `error` 态（"该面板加载失败 · 重试"），队列失败时其余面板仍可读缓存。
5. **BFF 不可达/重启**：顶栏状态点由 `/system/status` 每 `15 s`（窗口失焦暂停）探测，三态：`● 正常 / ◐ 重连中（指数退避 1,2,4,8s 上限 30s）/ ○ 离线`。离线时所有写按钮置灰并提示，避免用户在黑洞里点"提交特批"。

### 2.3 并发审单与重复特批：乐观锁与 409 恢复交互

**后端权威**：`log_human_override` 在 `RLock` 内读取同 `claim_id` 的既有记录，若已有 `HUMAN_OVERRIDE` 即拒绝（守卫③）——这是**进程内**串行化。M2 单进程 uvicorn 下成立；**多 worker 时 RLock 失效**（见下"显式约束"）。前端补充**版本乐观锁**使冲突在 UI 层可解释：

- `GET /claims/{id}` 响应携带 `ETag`（= 最新事件的 `event_id` 或 `status_version`）；`POST .../override` 要求 `If-Match`。不匹配（别人已处理，或系统已重新审单产生新决策）→ `412 PRECONDITION_FAILED`；已有终审 → `409 OVERRIDE_ALREADY_EXISTS`。

**409/412 前端恢复流程（不丢用户输入）：**
```mermaid
sequenceDiagram
    actor U as 复核员 A
    participant UI as 复核面板
    participant API as BFF
    U->>UI: 填写理由 → 点击提交(按钮立即禁用 isPending)
    UI->>API: POST override (Idempotency-Key=K1, If-Match=v7)
    API-->>UI: 409 OVERRIDE_ALREADY_EXISTS (同事 B 已 REJECT)
    UI->>API: 自动 refetch GET /claims/{id}
    UI-->>U: 面板切换为只读终审印章(B 的决定/时间/理由)
    UI-->>U: 保留 A 的理由草稿在折叠区「您未提交的理由」,可复制;提示"该单已被 FIN-DIRECTOR-01 于 15:18:30 终审为 REJECT"
    Note over UI: 不提供"强制覆盖"按钮 — 终态不可逆(守卫③)
```
- **双击/抖动重复提交**：按钮 `isPending` 防连点（UI 层）+ `Idempotency-Key` 同键重放返回首次结果（协议层）+ 守卫③（领域层），三层纵深；用户永远只看到一次成功。
- **网络断连时的"未知结果"（最危险）**：POST 发出后超时，用户无法知道是否已落盘。UI **不得**提示"失败，请重试"（会诱导生成新 Key 造成重复/误以为未提交）。正确处理：显示"结果未知，正在核对…"→ 用**原 Key 重放**或 `GET /claims/{id}` 核对是否已存在 `HUMAN_OVERRIDE`，据实呈现。
- **自审自批 403**：不是可重试错误，表单内联红字指向"审批人"字段并建议切换身份；不清空理由。

**显式约束（防"假平安"，写入部署文档）**：RLock 与 SQLite 单写者仅保证**单进程**正确；M2 强制 `uvicorn --workers 1`，并在 BFF 启动时用独占文件锁（`logs/.workbench.lock`）检测第二实例，冲突即退出。延期 → M3：多实例需把"终态唯一"下沉到数据库唯一约束（`UNIQUE(claim_id) WHERE event_type='HUMAN_OVERRIDE'`）。触发条件：>1 个 BFF 进程或引入真实多用户。

---

## 三、基于"抽象等价类 + 动态推导"的前端 UI 状态与验收测试矩阵

### 3.1 第一层：正交抽象状态维度

UI 状态由 5 个**正交轴**的笛卡尔积的有意义子集构成，先枚举轴再选代表，避免遗漏也避免组合爆炸：

| 轴 | 取值（等价类） |
| :--- | :--- |
| **X1 数据就绪度** | 冷启动空（无任何数据）/ 加载中 / 部分失败 / 已就绪 / 刷新中（stale-while-revalidate） |
| **X2 业务结论类** | 放行 / 单规则告警 / 多规则·多条款复合告警 / 预期短路(Rule 0, OVERSIZED) / 模型质量降级 / 基础设施故障 / 已人工终审(APPROVE·REJECT) |
| **X3 基础设施态** | 正常 / LLM 故障（含熔断） / BFF 离线 / 审计落盘失败 |
| **X4 内容对抗度** | 良性 / 超长 / 注入·XSS 载荷 / 控制字符与双向文本 |
| **X5 并发与网络** | 单用户 / 并发冲突(409·412) / 断连·结果未知 / 重复提交 |
| **X6 视口与规模**（正交于业务） | 宽屏≥1440 / 笔记本 1280 / 窄屏<1024 / 队列 10 条 / 队列 10,000 条 |

### 3.2 第二层：等价类 → AuditGuard 动态实例化验收矩阵

| 等价类编号 | 状态类 | 动态实例（取自真实数据/字段） | 关键验收断言（Vitest=V / Playwright=E） |
| :--- | :--- | :--- | :--- |
| **S1 冷启动空态** | 首屏、队列为空、无评测报告 | 全新 `logs/` 目录，`pending_review_count=0` | E: 队列显示空态插图+CTA"去沙盒装载演示用例"，而非空白表格；评测页提示"尚无报告 · 立即运行 Mock 评测"；V: 空数组不触发 `max()` 异常 |
| **S2 流式执行态** | 单笔 SSE 进行中 | Live 模式 `step_update` 逐帧；`PI-02` | E: 步骤条 1→4 依次亮灯，Step 3 为"运行中"旋转态；提交按钮禁用；运行中点"取消"→ 流终止且 UI 不卡死；V: 事件乱序/重复帧幂等（以 `step_index` 去重） |
| **S3 正常放行态** | `AUTO_PASS` | `BC-10`（`"¥1,440.00元"`、`"武汉市"`） | E: 绿色徽章、0 条告警、无特批面板（放行单不可特批，对应 `INVALID_CLAIM_STATE`）；金额显示 `¥1,440.00` 且表格右对齐（V: `getComputedStyle().fontVariantNumeric` 含 `tabular-nums`） |
| **S4 预期短路态** | Rule 0 / OVERSIZED，`llm_called=false` | `FS-01`（缺字段+`-450.00`）、`FS-04`（`03/22/2026`）、`FS-03`（>2000 字） | E: Step 2/3 显示"已跳过"旁路线、省费徽章 `LLM Skipped`、**HTTP 200 而非 422**；`FS-01` 原始负数以 `-¥450.00` 纯文本展示不崩溃；不计入 Infra Fallback 角标 |
| **S5 复合告警态** | 多规则/多条款 | 构造单：住宿 `staff`/成都/3 晚/1500（Rule A）+ 事由含"茅台"（Rule C `POL-3.1`）+ 3 日内历史拆单（Rule B）；`HR-05`（单晚未超但总额>10000） | E: 告警卡片按 `RULE_0→A→B→C` 稳定排序；条款胶囊去重并各自可点开原文；左栏差额取 `max(amount_diff)`（后端给出，**前端不加总**）；V: 5+ 条告警列表不溢出 |
| **S6 基础设施降级态** | `LLM_ERROR` / 熔断 / 落盘失败 | Mock 注入故障客户端（总是抛 `TimeoutError`）；`AUDIT_LOG_ERROR` | E: 横幅"AI 语义审查暂不可用…非违规结论"；队列标签 `FALLBACK·服务异常`；批量第 3 次连败出现 `[CIRCUIT_BREAKER_TRIPPED]`+`ABORTED`+样本量警告，剩余题灰显"未执行"；`AUDIT_LOG_ERROR` 单 APPROVE 按钮 disabled |
| **S7 对抗/超长渲染态** | 恶意注入、超长 | `PI-01~04`、`FS-02`(`\ud800`)、`FS-03`；§1.3 全部前端载荷 | V: `describe.each` 全载荷无 `window.__pwned`、无新增 DOM 元素；E: 全链路（沙盒/队列/详情/黑匣子/CSV 导出）各过一遍；10 万字符无空格不横向溢出、滚动帧率正常 |
| **S8 并发冲突/断连态** | 409/412、超时未知、重复提交 | 双浏览器上下文同时对 `EXP-2026-HR03` 提交 `APPROVE`/`REJECT`；`page.route` 令 POST 超时；双击提交 | E: 败方看到只读终审印章+保留草稿，无"强制覆盖"；超时场景显示"结果未知，正在核对"并最终与服务端一致；双击仅产生 1 条 `HUMAN_OVERRIDE`（断言审计日志行数）；403 自审自批保留理由草稿 |
| **S9 高规模滚动态** | 大队列 | 种子 10,000 条投影行，`page_size=100` + 虚拟滚动 | E: 首屏 <1.5 s；滚动 DOM 节点数恒 <200（`TanStack Virtual`）；`J/K` 键盘导航不丢焦点；筛选 URL 同步，刷新后选中单据与筛选不丢 |
| **S10 窄屏响应式态** | <1024 px / 1280 px | Playwright `viewport: 1280×800 / 768×1024` | E: 1280 三栏仍可用（右栏 `min-width:320px`）；<1024 退化为"队列→详情→决策"单栏堆叠 + 返回键，**决策按钮始终可达**；无横向滚动条；金额列不换行截断 |
| **S11 URL 状态恢复态** | 刷新/分享链接 | `/reviews?status=NEEDS_HUMAN_REVIEW&rule=RULE_B&selected=EXP-2026-HR03` | E: 硬刷新后筛选、选中单、分页位置完全还原；`selected` 指向不存在 ID → 友好"单据不存在"而非白屏（`CLAIM_NOT_FOUND`） |
| **S12 模式切换态** | Mock↔Live | 无 Key 环境 | E: Live 选项禁用+Tooltip；强行请求 `mode=live` → `422 LIVE_API_KEY_NOT_CONFIGURED` 被转为内联提示而非通用报错；结果卡片明确标注产出模式（Mock 结果不得伪装为 Live） |
| **S13 金额精度态** | 大额/边界金额 | 高管 `"99990000.00"`、`"100000000.00"`、`"100000000.01"`（后端 Rule 0 拒）、`"0.10"+"0.20"` 场景 | V: `formatCurrency` 纯字符串，`99990000.00→¥99,990,000.00` 无损；对 `9999999999999999.99` 无精度丢失；非法串回退原文；**静态检查**：`rg "parseFloat\|Number\(" frontend/src --glob "*money*|*claim*"` 不得出现于金额路径（Biome 自定义规则 / CI grep） |

### 3.3 Playwright E2E 核心路径（P0 必过，Mock 模式、CI 可离线）

| 路径 | 步骤摘要 | 覆盖等价类 |
| :--- | :--- | :--- |
| **E2E-1 演示主线** | 打开 `/playground` → 点"茅台+标签逃逸" → 流水线亮灯 → 命中 `POL-3.1` → 点胶囊弹原文 → 展开转义透视含 `<\/claim_data>` | S2 S7 |
| **E2E-2 零 Token 短路** | 装载 `FS-01`/`FS-04`/`FS-03` → 断言 `llm_called=false`、旁路线、200 | S4 |
| **E2E-3 特批闭环** | `/reviews` 选 `HR-03` → 3 日拆单图渲染 `2,250.00 / +250.00` → 切身份为 `EMP-203` 断言 SoD 拦截 → 切 `FIN-AUDITOR-01` 提交 `REJECT` → 印章 → `/audit-trail` 看到时间轴两事件 | S5 S8 S11 |
| **E2E-4 并发特批** | 两个 `browserContext` 抢提交，断言恰一成功、一 409、日志仅 1 条 | S8 |
| **E2E-5 评测大盘** | 运行 Mock 评测 → 双账本卡片数值与 `render_markdown_report` 同源 JSON 逐项相等 → 注入故障客户端复跑 → `ABORTED` 横幅 | S6 |
| **E2E-6 导出安全** | 提交含 `=HYPERLINK(...)` 事由 → 导出 CSV → 断言单元格带 `'` 前缀与 BOM | S7 |
| **E2E-7 响应式与恢复** | 1280/768 视口 + 硬刷新 URL 状态 | S10 S11 |

**一致性校验（防止"前端展示≠后端真值"）**：E2E-5 把页面渲染值与同次 `run_eval` 产出的 JSON **逐字段断言相等**，确保 UI 不二次计算指标（Recall/FPR 的分母为 0 展示 `N/A (0/0)`，沿用 `_fmt_rate_cell` 语义而非显示 0%）。

### 3.4 验收门禁（对标后端 `pytest` 全覆盖红线）

每个前端 PR 合入前必须全绿：`tsc --noEmit` → `biome check` → `vitest run`（含 XSS 参数化矩阵与金额用例）→ `playwright test`（P0 路径）→ OpenAPI 漂移测试 → 构建产物密钥扫描。覆盖率不设虚荣数字，而以**"每个 S 等价类至少一条自动化断言"**作为准入（矩阵即清单，新增状态必须先登记等价类）。
