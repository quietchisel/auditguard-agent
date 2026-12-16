# 编码前四步架构门禁（Pre-Code Architecture Gate）

> **适用时机**：任何新项目立项、新 PR 启动、核心模块重构或引入外部依赖之前，**必须在编写代码或下发编码指令前执行**。

---

## 三条顶层铁律（Meta-Rules）

1. **严禁“静默裁剪”**：任何业界成熟防线若因阶段克制暂不实现，必须显式列出延期理由与未来触发条件，交由架构师（用户）拍板，绝不允许在脑内悄悄省略。
2. **“抽象视角 + 动态推导”双层原则**：凡涉及风险排查、参数边界校验、工具选型或测试用例设计，**禁止用静态例子替代独立思考**。必须先通过正交的抽象维度完成全貌扫描，再结合当前任务上下文动态推导出具体场景、参数与方案；严禁照抄通用模板交差。
3. **质量防线左移**：架构体检与故障推演必须在编码前闭环，避免事后靠线上踩坑或局部 Code Review 被动补漏。

---

## 第一步：6 维全景架构体检（抽象不变量 + 动态映射）

逐一对照以下 6 个正交抽象维度扫描本次变更；对每个命中的维度，必须**结合当前语言、技术栈与业务上下文动态推导**出具体约束与选型，而非套用固定答案：

| 抽象维度 | 核心不变量（保底视角） | 动态推导要求（落地动作） |
| :--- | :--- | :--- |
| **1. 业务与领域边界** | 确定性规则是否 100% 收口于单一事实来源（SSOT）？高低风险是否分层授权？状态流转是否不可逆、防抵赖？ | 推导本次变更的职责边界、越权路径与状态机合法跃迁约束。 |
| **2. 分布式与 SRE 韧性** | 只要存在跨进程/跨网络/外部依赖调用，是否覆盖超时控制、有界退避重试、熔断止损、幂等性与失败恢复路径？ | 推导上游失效时的耗时放大上限、重试白名单/黑名单及批量止损策略。 |
| **3. 安全与对抗防线** | 是否守住数据与指令隔离、输出强契约校验、最小权限、资源耗尽防护、敏感凭据防泄露与级联故障拦截？ | 结合当前攻击面（输入入口、外部交互、模型输出），动态推导具体对抗手段。 |
| **4. 可观测性与指标解耦** | 是否将“业务/模型效果”与“基础设施可用性”分账统计？关键耗时分布、资源成本、缓存效率与异常降级率能否量化？ | 推导本次变更需要埋点的关键指标、双口径统计公式及防指标失真的红线门禁。 |
| **5. 数据与持久化契约** | Schema 演进是否兼容历史数据？并发读写是否安全落盘？局部脏数据或损坏记录是否被隔离而不拖垮全局？ | 推导边界字段约束、并发冲突面与异常数据降级/自愈策略。 |
| **6. 造轮子 vs. 成熟生态** | 当前模块应采用“轻量手写”还是“引入业界成熟开源方案”？ | **强制动态对比**：基于当前技术栈列出主流成熟方案类别与手写方案的权衡，写清当前选型理由及未来切换成熟库的触发条件。 |

---

## 第二步：事前验尸（Pre-Mortem：5 大物理视角 + 专属推演）

假设本次 PR 上线第一周即爆发严重生产事故，严格按两层执行推演：

1. **第一层：扫遍 5 大抽象故障视角（保底不漏大类）**
   - **依赖失效**：外部服务、网络、文件系统或上游接口出现延迟飙升、限流、中断或返回非预期畸形负载。
   - **边界与对抗**：输入处于参数空间极值/空值/异常编码、遭遇恶意对抗构造、或存在绕过主入口直连底层的路径。
   - **状态与并发**：重复触发（幂等失效）、并发竞争写冲突、执行中途崩溃遗留半残状态、新旧契约版本冲突。
   - **规模与成本失控**：请求量或单次负载放大两个数量级后，触发重试风暴、执行死循环、资源耗尽或费用失控。
   - **静默失败与假平安**：系统未抛异常、门禁显示通过，但核心结果悄悄算错，或大规模降级掩盖了真实质量退化。
2. **第二层：强制动态专属推演（破除锚定效应）**
   - 跳出上述抽象措辞，紧扣**本次 PR 的具体代码架构、接口签名与业务流**，现场推演 **2~3 个当前最隐蔽、最致命的专属翻车剧本**，并给出可落地的防线设计。

---

## 第三步：架构师显式裁决表（Explicit Triage）

将前两步推导出的所有工程项拆为三栏，呈现给用户拍板后方可生成编码指令：

- **`[本 PR 必做]`**：高风险隐患或低成本高回报防线，直接写入本次编码规格。
- **`[显式延期 → 后续里程碑]`**：明确写明**为何当前克制不做**与**未来必须启用的触发条件**（沉淀为简短架构决策记录）。
- **`[不适用]`**：必须写明书面不适用理由，防止真实盲区被草率跳过。

---

## 第四步：动态验证设计与活文档闭环

1. **参数与用例验证的双层法则**：
   - 设计单元测试、参数校验或评测集时，**禁止只凭感觉罗列零散样例**。先划分抽象等价类（如正常贴线态、越界非法态、对抗干扰态、依赖异常态、历史兼容态），再针对当前函数的真实参数与业务规则**动态实例化**具体测试矩阵。
2. **项目专属回归避坑库（活文档区）**：
   - 每次实测、跑批或红队审查暴露出新类型的领域暗坑后，仅将**不可违背的领域红线**追加记录到本节作为回归守卫（明确其仅为历史防线，绝非穷举清单）：
   - *(待按各项目实战持续追加，例如：金融金额计算严禁浮点误差、正则提取严禁误匹配嵌套附注等)*

   - **[红线 1｜指标口径解耦]** 「纯模型口径」子集（Model-Valid）必须以 `llm_called ∧ ¬LLM_ERROR ∧ ¬确定性规则告警(RULE_0/A/B)` 定义，不得随 `skip_llm_on_deterministic_alert` 等短路开关漂移；确定性规则命中的样本上若模型侧出现 `INVALID_JSON` / `LLM_ERROR` / `HALLUCINATED_POLICY_REF`，必须在错题诊断表以 `MODEL_ANOMALY` 显式暴露，严禁被规则命中静默掩蔽；注入考区出现 `LLM_ERROR` 不得计为有效防御并必须阻断门禁。
   - **[红线 2｜显式配置不得被默认值遮蔽 + 分母 0 不得假绿]** 所有 `timeout_seconds` 默认值一律为 `None`（显式值 → `config.timeout_seconds` → 兜底 15.0），非 `None` 入参统一严格校验（非 bool、有限、> 0）；凡分母为 0 的指标（Recall/FPR/注入防御/降级率）报告状态一律渲染 `N/A`，`[ABORTED]` 总门禁恒失败；降级率分母取实际 LLM 调用数，不得被本地短路题稀释。
   - **[红线 3｜计费守恒与 Live 前置 Fail-Fast]** `usage` 必须满足 `total ≥ prompt + completion`、`hit + miss == prompt`（不守恒视为畸形返回 `None`），成本核算处保底 `hit + miss == prompt_tokens`；TLS/证书类 `ssl.SSLError` 为确定性安全故障，零重试立即失败；评测集 `historical_claims` 等脏数据必须在加载期校验，禁止 Live 跑到末尾才崩溃白烧 API 费；环境变量回退链必须逐项 `strip()` 后再 `or` 短路，空白值视为缺省。
   - **[红线 4｜流式中间件体消费陷阱（PR #6 前置硬要求）]** 当前 256KB 流式限流基于 Starlette `BaseHTTPMiddleware` 调用 `request.stream()`，仅适用于全只读 GET 端点；PR #6 引入任意 `POST` / `PUT` / `PATCH` 写接口前，必须将其重构为纯 ASGI 中间件并正确转发 body chunk，严禁导致下游路由收到空请求体。
   - **[红线 5｜静态类型门禁不得被终端忽略]** `ruff` 与 `pytest` 无法覆盖所有静态类型推演问题（VS Code Pylance 默认仅扫描已打开文件）；核心源码 `src/` 交付前必须确保静态类型检查 0 报错，严禁使用 `# type: ignore` 敷衍屏蔽，后续须在终端引入 `pyright src/` 纳入强制交卷门禁。
   - **[红线 6｜前端代理断连分账 + Disabled 查询防假加载]** Vite/反向代理在后端未启动时返回的 502/503/504 或非 `ErrorResponse` 结构的 500 纯文本/HTML，必须归类为网络/代理断连而非后端业务错误；2xx 非 JSON 响应（`SyntaxError`）必须归类为不可重试的协议错误。TanStack Query v5 中 `enabled: false` 的查询其 `isPending` 恒为 `true`，加载态与骨架屏必须以 `isPending && fetchStatus === "fetching"` 门控，防止上游未同步时永久假加载。
   - **[红线 7｜前端零浮点全目录扫描 + 跨平台契约脚本防漂移]** 前端金额展示严禁 `Number(` / `parseFloat(` 与静默四舍五入（须保留超 2 位历史小数、负零归一化、脏串消毒回退），静态扫描必须递归覆盖 `frontend/src/` 全量源码而非仅单个工具文件；`api:check` 等校验脚本在失败分支禁止直接 `process.exit()` 绕过 `finally` 临时目录清理，且比对前须归一化 `\r\n` → `\n` 防 Windows `autocrlf` 误报。
   - **[红线 8｜异步线程墙钟超时、持久化幂等恢复与降级状态一致性]**
     1. **阻塞线程墙钟超时必须允许脱离（`abandon_on_cancel=True`）**：凡使用 `anyio.move_on_after(...)` 包裹 `anyio.to_thread.run_sync(...)` 实现总墙钟 Deadline 时，必须显式传入 `abandon_on_cancel=True`；默认 `False` 会屏蔽取消信号直到同步线程返回，导致墙钟护栏失效、拖穿前端超时并持续占用并发槽位。
     2. **持久化幂等 `IN_PROGRESS` 占位必须具备双保险恢复**：不能仅依赖 `except` 块回滚占位（进程 `SIGKILL` / OOM / 强杀不会执行清理）；单写者服务启动获取实例锁后必须清理遗留 `IN_PROGRESS` 行，且 `begin_idempotency` 必须支持对超陈旧 TTL（默认 60s）的 `IN_PROGRESS` 占位执行原子接管。
     3. **主账本落盘失败严禁写孤儿快照或虚报入队**：当 `audit.jsonl` 写入失败触发 `SYSTEM_FALLBACK:AUDIT_LOG_ERROR` 时，后端必须强制置 `queued_for_review = False` 并跳过 SQLite `claim_snapshots` 写入；前端必须渲染独立高危基础设施降级横幅，严禁包装为“已入待审队列”或普通业务违规。
     4. **前端多编辑模式切换须保护草稿并轮换幂等键**：表单与原始 JSON 切换可能改变字段序列化表示（如 `-450` 与 `"-450"`）从而改变后端载荷指纹，合法切换必须轮换 `Idempotency-Key` 防撞 `422 IDEMPOTENCY_PAYLOAD_MISMATCH`；JSON 语法非法时必须阻止切回表单，严禁静默丢弃用户草稿。
   - **[红线 9｜流式推帧原子落盘防 TOCTOU/分裂态、规则细粒度匹配与客户端流连接/状态防污染]**
     1. **流式取消检查与主账本落盘必须同处 `commit_lock` 临界区**：CheckPoint 2 的取消检查与 `audit.jsonl` 的 `fsync` 落盘必须在同一 `commit_lock` 临界区内完成，严禁在“检查未取消”与“真正写盘”之间留出 TOCTOU 窗口；一旦主账本已提交（`ledger_committed` 置位或 `done` 事件已出队），即使客户端随后断连也必须收口写入 `claim_snapshots` 快照与 `complete_idempotency`，禁止回滚幂等锁制造“已落盘但无幂等终态”的分裂态。
     2. **规则明细聚合禁止仅凭 `rule_id` 宽泛匹配**：多条制度条款共用同一 `rule_id` 时（如 `POL-1.2` 单笔大额与 3 日拆单均归属 `RULE_B`），聚合关联单据明细必须同时校验 `policy_ref` 与多单基数（`>= 2`），严禁仅凭 `rule_id` 命中就拼接跨条款明细；实现须显式排除单笔大额变体（`policy_ref != "POL-1.2"` 且 `len(related_claim_ids) >= 2`），防止口径串味与误报。
     3. **前端 Fetch-SSE 必须防连接泄漏与异步状态污染**：流式读取在 `event: error` 或解析异常提前退出时，`finally` 必须对未达 EOF 的 `reader` 调用 `cancel()`（再 `releaseLock()`）防连接泄漏；流式运行期间必须锁定模式/输入切换，且用户点击停止时必须立即递增单调 `runId` 并在所有异步续体处比对，防止晚到微任务或晚到 Promise 覆盖已中止状态。
   - **[红线 10｜跨端点账本路径共享锁、HITL 写接口裁决顺序与前端异步切单/IME/契约防漂移]**
     1. **跨端点账本写锁必须按规范化绝对路径共享同一 `RLock`，HITL 写接口的裁决顺序不可交换**：`audit_log.py` 的 `_PATH_LOCKS` 必须以 `os.path.normcase(str(path.resolve()))` 为键、在 `_PATH_LOCKS_GUARD` 保护下惰性创建 `threading.RLock`，所有指向同一 JSONL 的 `AuditLogger` 实例经 `_get_path_lock` 复用同一把锁，严禁各端点各自新建 `threading.Lock()` 造成跨端点并发写撕裂；`POST /claims/{claim_id}/override` 必须先完成持久化幂等裁决（`begin_idempotency` 的 `REPLAY` / `IN_PROGRESS` / `PAYLOAD_MISMATCH`，先于 `If-Match` 等值比对），进入 `override_write_lock` 后 409 `OVERRIDE_ALREADY_EXISTS`（终态冲突）必须先于 412 `PRECONDITION_FAILED`（陈旧 ETag）；`log_human_override` 已 `fsync` 落盘并置 `ledger_committed=True` 后，所有异常分支只允许在 `not ledger_committed` 时 `abort_idempotency`，已提交账本严禁回滚，杜绝“已落盘但幂等锁被回滚”的分裂态。
     2. **特批细分异常子类必须继承 `ValueError`，自审守卫必须双侧 `strip().casefold()`**：`ClaimNotFoundForOverrideError`、`InvalidClaimStateForOverrideError`、`OverrideAlreadyExistsError`、`SelfApprovalForbiddenError`、`InvalidOverrideReasonError`、`BackdatedOverrideTimestampError` 六个子类必须直接继承 `ValueError`，以保持既有 `pytest.raises(ValueError)` 契约不破并支撑 `_map_override_domain_error` 的 403/404/409/422 映射；`log_human_override` 守卫④必须对 `approver_id` 与历史 `employee_id` 双侧 `strip().casefold()` 后比较，严禁用 `lower()` 或裸比较放过大小写/首尾空白变体自审。
     3. **前端异步切单、IME 与契约边界必须与后端同源**：`ReviewDecisionPanel` 必须以 `activeClaimIdRef` + 单调递增 `submitSeqRef` 在所有异步续体（提交成功/失败、412 刷新成功/失败/`finally`）处比对，切换单据即递增序号并丢弃旧回调；412 刷新必须 `refetch({ throwOnError: true })`，失败经 `catch` 置 `refresh412Error` 并保留横幅，严禁成功分支误清 `conflict412Notice`；`ReviewsPage` 的 J/K 导航必须先判 `event.isComposing || event.keyCode === 229`；`reviewsUtils` 控制字符校验必须与后端一致为 `code < 0x20 || code === 0x7f`，URL `page` 钳制 `[1, 1_000_000]`、`q` 截断 200 字符，严禁前后端边界漂移。
   - **[红线 11｜SQLite 不可重建表原位增量迁移、批量任务有界并发/配额回滚与前端快照单调保护]**
     1. **SQLite 不可重建表必须原位增量迁移，启动必须自愈僵尸批量任务**：`src/auditguard/web/store.py` 的 `_ensure_schema` 在 `BEGIN IMMEDIATE` 事务内对 `schema_version == "2"` 且 `_V2_BASE_TABLES` 齐全的旧库执行 v2→v3 原位增量迁移（仅创建 `batch_jobs` 与索引并更新 `meta.schema_version = '3'`），严禁 `DROP TABLE` 销毁无法从 `audit.jsonl` 重建的 `claim_snapshots` 与 `idempotency_keys`；`recover_zombie_batch_jobs` 在 `WorkbenchStore` 启动时原子将遗留 `QUEUED`/`RUNNING` 任务翻转为 `ABORTED`（`abort_reason = 'SERVER_RESTARTED'`）并完整保留 `checkpoint_json` 以支持断点续跑。
     2. **批量评测并发槽位原子占位、有界内存资源与 Live 预扣配额回滚**：`src/auditguard/web/eval_service.py` 必须在 `_coord_lock` 下原子占位 `_active_job_id` 与 `_active_cancel_event`（`_launch_worker` 启动前与 `_run_worker` 线程入口双重检查 `cancel_event.is_set()` 防幽灵线程），Live 模式预扣配额在单活/状态冲突或启动异常时必须在 `except BaseException` 中调用 `LiveQuotaGate.refund_batch` 精确退回；SSE 订阅队列须设 `asyncio.Queue(maxsize=256)`，队满时优先淘汰最旧非终态帧保底终态帧（`circuit_breaker_tripped`/`done`/`error`）必达；`_seq_counters` 使用上限 256 的 `OrderedDict` 淘汰非活跃且无订阅者的历史任务键；`src/auditguard/audit_log.py` 须通过 `_PathLockBox` + `WeakValueDictionary` 使临时隔离评测账本的路径锁随 `AuditLogger` 实例 GC 自动回收。
     3. **评测指标零二次计算、断点防漂移与前端快照单调保护**：`src/auditguard/web/eval_schemas.py` 对全部 `*_width_css` 施加 `PercentWidthCss` 正则约束，前端零指标算术运算；`POST /api/v1/evals/runs/{job_id}/resume` 必须校验 `dataset_sha256`（漂移即拒返 409 `DATASET_DRIFT_DETECTED`）并将 `completed_count` 原子重置为剔除 `LLM_ERROR` 故障题后的有效题数；`frontend/src/pages/EvalsPage.tsx` 须收紧 `useEvalRun` 的 `enabled` 条件为 `Boolean(activeJobId) && (snapshotFallbackActive || (viewingLiveRun && !sseConnected))`，并在快照回填处强制执行 `snap.resume_count < prev.resume_count`（及同轮次终态/进度不倒退）保护，严禁陈旧快照倒退覆盖。
   - **[红线 12｜快照偏移零写锁流式导出、OWASP CSV 消毒、单实例索引重建与单端口 SPA 404 边界]**
     1. **SQLite 不可重建表原位迁移、单实例锁索引重建与坏行同步**：`src/auditguard/web/store.py` 的 `_ensure_schema` 必须在 `BEGIN IMMEDIATE` 事务内，对 `schema_version == "2"`/`"3"` 且基础表齐全的旧库执行 v2/v3→v4 原位增量迁移（`SCHEMA_VERSION = "4"`；新增 `audit_event_policy_refs(event_id, policy_ref)` 精确条款表与 `idx_audit_event_policy_refs_ref`，并回填历史事件条款），该**原位迁移分支内严禁任何 `DROP TABLE`**，以保护无法从 `audit.jsonl` 重建的 `claim_snapshots`/`idempotency_keys`/`batch_jobs`；仅当版本号无法识别或基础表缺失时，才允许进入整库 `DROP` 重建兜底分支（显式降级路径，必须与正常迁移严格区分）。存在非空账本（`log_path.is_file() and stat().st_size > 0`）时，迁移必须 `DELETE FROM meta WHERE key = 'source_fingerprint'`，迫使 `_sync_once` 在指纹失配时调用 `_rebuild`，由 `read_entries_with_stats(ignore_corrupted=True)` 重新写入真实 `corrupted_line_count`。`WorkbenchStore.__init__` 须保留 `recover_zombies: bool = True` 的启动僵尸自愈；`src/auditguard/web/__main__.py` 的 `_run_rebuild_index` 必须先 `SingleInstanceLock.acquire()` 防在线冲突，再以 `recover_zombies=False` 构造 `WorkbenchStore` 并调用 `rebuild_index_only()`；在现行 v4 或可迁移 v2/v3 库上，重建只清空/回填 `claims_projection`/`audit_events`/`audit_event_policy_refs`，**绝不改写 `batch_jobs` 行**。
     2. **快照偏移零写锁流式导出、OWASP CSV 消毒与前端下载分账**：`src/auditguard/audit_log.py` 的 `get_snapshot_size()` 仅在 `_lock` 内做一次 `seek(0, SEEK_END)+tell()` 取字节边界后立即释放；`iter_snapshot_lines`/`iter_snapshot_entries` **全程不持有 `_lock`**，以独立只读二进制句柄按 `remaining` 预算严格读取 `[0..snapshot_size]`，避免并发追加的尾部半截行。`src/auditguard/web/app.py` 与 `src/auditguard/web/audit_export_service.py` 必须在构造 `StreamingResponse` 前完成：空串归一化（`claim_id`/`employee_id`/`approver_id`/`policy_ref` 一律 `x or None`）、账本可读性探测失败映射 `503 AUDIT_LOG_READ_ERROR`、超 `MAX_EXPORT_ROWS` 映射 `422 EXPORT_LIMIT_EXCEEDED`。`sanitize_csv_cell` 必须以 `_FORMULA_TRIGGERS = ("=", "+", "-", "@")`、`_LEADING_CTRL_TRIGGERS = ("\t", "\r", "\n")` 与 `lstrip(" \t\r\n")` 拦截公式注入及前导空格/制表/换行绕过；仅 `amount_cny`/`latency_ms` 等纯数值列在 `^-\d+(?:\.\d+)?$` 全匹配时豁免合法负数，文本列严禁豁免 `-`。CSV 固定首字节 UTF-8 BOM（`b"\xef\xbb\xbf"`）并采用 `csv.writer(lineterminator="\r\n")` 的 RFC 4180 引号规则；JSONL 导出**不得调用 `get_claim_export_meta()` 加载 `claim_snapshots`**（仅流式扫描账本快照）。前端 `frontend/src/api/client.ts` 的 `exportAuditLogs` 必须严格先判 `!response.ok` 并解析 `ErrorResponse`，之后才 `response.blob()`，杜绝把错误 JSON 当 CSV 下载；`frontend/src/components/audit-trail/auditTrailUtils.ts` 的 `triggerBlobDownload` 必须 `setTimeout(..., 1000)` 延迟 `URL.revokeObjectURL`；`frontend/src/pages/AuditTrailPage.tsx` 必须在卸载清理中 `exportAbortRef.current?.abort()` 中止在途导出。
     3. **生产单端口 `frontend/dist` 托管边界**：`src/auditguard/web/app.py` 的 `_register_spa_dist_routes` 仅当 `(dist_dir / "index.html").is_file()` 时注册托管路由；`_SPA_RESERVED_PREFIXES = ("api", "docs", "redoc", "openapi.json")` 按首段匹配，`/api`、`/api/*`、`/docs`、`/redoc`、`/openapi.json` 对 `GET`/`HEAD` 必须返回真实 `404`（全局异常处理器转为 `NOT_FOUND` 错误包），带扩展名的未知路径（`"." in PurePosixPath(rel).name`，如 `/assets/missing.js`、`/unknown.png`）同样必须 `404`，严禁回落 `index.html`；静态路径必须经 `(dist_root / rel).resolve().is_relative_to(dist_root)` 防目录穿越（并拒绝反斜杠与 NUL）；缓存头必须按 `candidate.relative_to(dist_root).parts[:1] == ("assets",)` 判定 `/assets/*` 为 `public, max-age=31536000, immutable`，其余静态文件与 `index.html` 回落统一 `no-cache`。
   - **[红线 13｜双轨 `httpx` 韧性边界、在线熔断状态机与 Step 4 取消置位禁令（PR #15）]**
     1. **请求级禁重定向与流式 1 MiB 防 OOM**：`src/auditguard/agent.py :: OpenAICompatibleClient` 的 `complete_json_with_usage` / `acomplete_json_with_usage` 同步与异步路径均须以 `_build_httpx_timeout` 拆分超时，并在单次请求级显式锁定 `client.stream("POST", ..., follow_redirects=False)`，即使外部注入开启重定向的客户端也不得放行 3xx 跳转（`300 <= status_code < 400` 直接抛 `LLMHTTPError`）；响应体须先经 `_check_content_length_header` 预检，再经 `iter_bytes()` / `aiter_bytes()` 分块累加，超过 `MAX_LLM_RESPONSE_BYTES = 1_048_576` 时立即截断并抛 `LLMResponseFormatError`，严禁先全量读入内存；异常链须经 `_is_ssl_error` 递归穿透 `__cause__` / `__context__` / `args` 识别 `ssl.SSLError`，沿用红线 3 的 TLS 零重试策略，不得因传输层从 `urllib` 迁移为 `httpx` 而弱化；迁移同步移除 `urllib.request` / `urllib.error` 与 `_NoRedirectHandler` 的最后一处 `# type: ignore`，延续红线 5 的零 `# type: ignore` 静态类型门禁。
     2. **Full Jitter 退避与 `Retry-After` 超上限 Fail-Fast**：重试退避须经 `_compute_backoff_delay` 执行 Full Jitter（`cap = min(MAX_RETRY_DELAY_SECONDS, base_delay * 2**attempt)`，采样后仍钳制于 `[0, MAX_RETRY_DELAY_SECONDS]`）；`429/503` 须经 `_parse_retry_after` 兼容解析非负秒数与 RFC 9110 HTTP-Date（无时区按 UTC、过去时间钳制为 `0.0`、畸形/负值/NaN/Inf 返回 `None` 回退 Full Jitter），并在 `_decide_http_retry_delay` 中于 `parsed_ra > MAX_RETRY_DELAY_SECONDS (5.0s)` 时直接返回 `None` 触发 Fail-Fast 抛 `LLMHTTPError`，严禁按异常/恶意 `Retry-After` 长睡；末次尝试（`attempt == cfg.max_retries`）零休眠，不得再进入等待分支。
     3. **跨请求在线熔断与陈旧非探针隔离**：`OnlineCircuitBreaker` 须挂于 `app.state.llm_circuit_breaker`，并配合 `FastAPI lifespan` 托管共享 `app.state.llm_http_client`（共享 `httpx.AsyncClient` 连接池在 `finally` 中 `aclose()` 并置空），区别于红线 11.2 仅针对评测 SSE 订阅队列的终态帧保底；熔断键须经 `_normalize_circuit_key` 折叠默认端口（`https:443` / `http:80`）与尾斜杠；`OPEN -> HALF_OPEN` 仅放行单个探针，任何异常/取消退出且未记录结果时必须经 `finally` 调用 `release_probe` 释放许可防永久卡死；仅上游可用性故障经 `_is_circuit_availability_error` 计入熔断（400/404 等客户端错与取消不计入）；`record_success` 与 `record_failure` 在 `entry.state != "CLOSED" and not is_probe` 时必须直接忽略，防止陈旧在途非探针请求误将熔断器闭合或干扰当前探针状态机。
     4. **Step 4 派发期禁提前置位 `worker_done_event`**：`src/auditguard/agent.py :: AuditAgent.aaudit_with_trace` 的 `_run_step4` 须在派发 `anyio.to_thread.run_sync(_finalize_sync, abandon_on_cancel=True)` 严格之前触发 `on_step4_dispatched`（延续红线 8.1 的 `abandon_on_cancel=True` 约定），且 `on_step4_done` 仅允许由 `_finalize_sync` 的 `try...finally` 在 `on_trace_ready` 之后触发；`src/auditguard/web/app.py :: _audit_claim / _audit_claim_stream` 中 `_execute_audit_async` 的 `finally` 仅允许在 `finished or not step4_dispatched` 时置位 `worker_done_event`，以堵死红线 8.1 与红线 9.1 组合下异步取消提前唤醒等待方导致的主账本已落盘但响应/幂等收口分裂态；同时以共享 `waited_for_committed_worker` 保证所有收尾路径最多执行一次有界 5 秒 `worker_done_event.wait(timeout=5.0)`。
   - **[红线 14｜PostgreSQL 单库 ACID 事务、Outbox 逐条隔离、真 `REPEATABLE READ` 流式导出与受控容器边界（PR #16）]**
     1. **PG 单一真理源、统一咨询锁与多实例安全清理**：配置 `AUDITGUARD_DATABASE_URL` 时切换至 `src/auditguard/web/pg_store.py :: PostgresWorkbenchStore`（`src/auditguard/web/app.py :: create_app` 的 `lifespan` 跳过 `SingleInstanceLock`，`sync()` 为空操作，严禁从 `audit.jsonl` 反向同步/重建数据库）；Steps 1–3（含 LLM 外部 I/O）严禁持有 PG 连接或事务，Step 4 经 `src/auditguard/web/app.py :: _PostgresAtomicAuditLogger` 保留红线 13.4 的 `commit_lock` / `step4_dispatched` 护栏并经 `time.perf_counter()` 记录真实落账耗时；`commit_audit_decision` 与 `commit_human_override` 事务入口统一先取双参命名空间咨询锁 `pg_advisory_xact_lock(_CLAIM_LOCK_NS, hashtext(claim_id))`，再对 `claims_projection` 行锁 `FOR UPDATE`，单事务原子写入 `audit_events` / `claims_projection` / `claim_snapshots`（如适用）/ `audit_event_policy_refs` / `audit_outbox` / `idempotency_keys`（金额列保持 `TEXT` 零浮点）；多实例启动清理须按 TTL/租约阈值（`cleanup_orphaned_in_progress_keys`、`recover_zombie_batch_jobs`）回收过期记录，严禁无条件误杀并发活实例；连接池由 `_pool_lock` 与 `_closed` 保护，`close()` 后禁止隐式重建。
     2. **Transactional Outbox 逐条独立短事务与毒丸清洗**：`src/auditguard/web/outbox_relay.py :: OutboxRelay.drain_once` 必须按单条独立 `with conn.transaction():` + `FOR UPDATE SKIP LOCKED LIMIT 1` 认领、落盘 WORM `audit.jsonl` 并独立提交状态，严禁单事务包裹整批磁盘 `fsync`；失败异常须经 `src/auditguard/web/outbox_relay.py :: _sanitize_outbox_error` 依次执行 `redact_database_url` 脱敏、剔除 `\x00`、UTF-8 `errors="replace"` 清洗与截断后再写 `last_error`，达 `max_attempts` 转 `DEAD_LETTER` 隔离不阻塞后续事件；`src/auditguard/web/app.py :: create_app` 的 `lifespan` 停服须在 `store.close()` 之前优雅停止 Relay。
     3. **真 `REPEATABLE READ` 服务端命名游标导出与零连接泄露**：`src/auditguard/web/pg_store.py :: PostgresWorkbenchStore.open_audit_export_stream` 必须在 `conn.autocommit = False` 后以 `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY` 作为首句（严禁发嵌套 `BEGIN` 被 `psycopg 3` 静默忽略），并设 `SET LOCAL statement_timeout` 与 `SET LOCAL idle_in_transaction_session_timeout`；采用服务端命名游标（`itersize=500`）配合 `BoundedSemaphore` 并发限流（超限抛 `ExportConcurrencyLimitError` 返回 503）；通过 `PostgresAuditExportStream`、`weakref.finalize`、`_release_export_resources` 内层 `finally` 无条件归还连接与释放信号量，以及 `src/auditguard/web/app.py :: _export_audit_logs` 的 `BackgroundTask(byte_stream.close)` 根除未启动生成器或客户端断连泄露。
     4. **凭据 Fail-Closed 脱敏、受控容器绑定与非 root 多阶段交付**：`src/auditguard/web/pg_store.py :: redact_database_url` 须覆盖含 `#`/`?`/`/`/`[`/`@` 的未编码 URI 密码与 libpq `password=...`，无法安全解析时 Fail-Closed 返回 `<redacted-database-url>`；`src/auditguard/web/__main__.py` 仅在显式开启 `AUDITGUARD_ALLOW_CONTAINER_BIND` 时允许 `demo_unauthenticated` 绑定 `0.0.0.0`（且仍强锁 `--workers 1`），`docker-compose.yml` 宿主机端口锁死 `127.0.0.1:8000:8000` 且不外露 PG 5432；`Dockerfile` 以非 root 用户 `auditguard` 运行并完整打包 `evals/__init__.py`、`evals/run_eval.py`、`evals/dataset_v1.jsonl`；`GET /healthz`（`src/auditguard/web/app.py :: _healthz`，`include_in_schema=False`）不泄露 DSN 且保证 OpenAPI 零漂移；CI `postgres-and-docker` 强制校验真 PG 集成测试零跳过与容器内 `import evals.run_eval` 冒烟通过。
