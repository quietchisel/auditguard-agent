<div align="center">

<h1>AuditGuard Agent</h1>

**English** · [简体中文](./README.zh-CN.md)

[![CI Quality Gates](https://github.com/quietchisel/auditguard-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/quietchisel/auditguard-agent/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](src/auditguard/web/app.py)
[![React 19 + TS](https://img.shields.io/badge/React%2019-TS-61DAFB?logo=react&logoColor=111)](frontend/package.json)
[![Storage](https://img.shields.io/badge/storage-PG16%20%7C%20SQLite-336791)](docker-compose.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Deterministic hard-rule interception + bounded LLM semantic compliance review + tamper-evident audit ledger for enterprise expense pre-auditing, paired with a full-stack HITL review workbench.**

[▶ Live 1080p Walkthrough](https://telosloop.com/projects/auditguard-agent) · [Design Highlights](#design-highlights) · [Architecture](#system-architecture) · [Workbench Preview](#workbench-preview) · [Benchmarks](#verifiable-evaluation-benchmarks) · [Quickstart](#quickstart-cross-platform)

[![AuditGuard workbench sandbox showing live 4-step interception of prompt-injection claim EXP-2026-PI04](docs/assets/01-sandbox-audit.png)](https://telosloop.com/projects/auditguard-agent)

*Click the screenshot to watch the 1080p walkthrough (EN/ZH subtitles) on telosloop.com — showing live 4-step interception of prompt-injection claim EXP-2026-PI04.*

</div>

---

## Design Highlights

- **Deterministic gates before LLM.** Rule 0 sanitization and Decimal Rule A/B checks run first; malformed claims short-circuit at zero token cost, and Rule C sees only an isolated, policy-whitelisted prompt ([`src/auditguard/agent.py`](src/auditguard/agent.py)).
- **Measured, not vibes.** A 40-case corpus is scored on dual E2E and model-valid ledgers against hard recall, FPR, citation, and prompt-injection gates ([`evals/dataset_v1.jsonl`](evals/dataset_v1.jsonl), [`evals/run_eval.py`](evals/run_eval.py)).
- **Concurrency-safe HITL.** Automated runs stop at `AUTO_PASS` or `NEEDS_HUMAN_REVIEW`; final disposition requires a human override guarded by strong `ETag` / `If-Match`, idempotency, and Separation of Duties ([`src/auditguard/web/app.py`](src/auditguard/web/app.py), [`docs/spec.md`](docs/spec.md)).
- **Fail-closed resilience & ACID storage.** LLM calls fail closed behind jittered retries and an online circuit breaker; SQLite WAL + WORM JSONL is the local default, while PostgreSQL 16 adds ACID transactions, `FOR UPDATE`, and a transactional outbox ([`src/auditguard/web/store.py`](src/auditguard/web/store.py), [`docs/architecture_checklist.md`](docs/architecture_checklist.md)).

---

## System Architecture

AuditGuard decouples deterministic financial arithmetic (`Decimal` rules) from probabilistic LLM semantic review inside a bounded 4-step pipeline. Every automated outcome terminates in either `AUTO_PASS` or `NEEDS_HUMAN_REVIEW`; final `APPROVED` / `REJECTED` disposition is enforced exclusively through human-in-the-loop (HITL) overrides guarded by Separation of Duties (SoD), optimistic concurrency (`ETag` / `If-Match`), and persistent idempotency.

```mermaid
flowchart TB
    UI["React 19 + TS Workbench<br/>Vite dev proxy or single-port dist"]

    subgraph BFF["FastAPI BFF · src/auditguard/web · /api/v1/*"]
        direction TB
        MW["Loopback Host Guard + CSP<br/>256 KB pure-ASGI body limit"]
        SSE["POST /claims/audit[/stream]<br/>SSE 4-step stream<br/>dual cancel"]
        HITL["POST /claims/{id}/override<br/>If-Match ETag · Idempotency<br/>SoD guard"]
        EVAL["/evals/* · /audit-logs/export<br/>Batch SSE<br/>Formula-safe CSV · JSONL"]
        MW --> SSE
        MW --> HITL
        MW --> EVAL
    end

    subgraph AGENT["Bounded 4-Step Pipeline · src/auditguard"]
        direction TB
        S1["Step 1 · Rule 0<br/>Pydantic sanitization<br/>zero-token short-circuit"]
        S2["Step 2 · Rules A & B<br/>Decimal caps<br/>3-day split-claim window"]
        S3["Step 3 · Rule C<br/>Async httpx LLM review<br/>claim_data isolation<br/>policy_v1 whitelist"]
        CB["Resilience<br/>Full jitter · Retry-After<br/>OnlineCircuitBreaker"]
        S4["Step 4 · Atomic commit<br/>commit_lock + cancel barrier"]
        S1 --> S2 --> S3 --> S4
        S1 -. Rule 0 fail .-> S4
        S3 <--> CB
    end

    subgraph STORAGE["Dual storage backends"]
        direction TB
        SQLITE["Local default<br/>WORM audit.jsonl (RLock + fsync)<br/>SQLite WAL projection index"]
        PG["Production · AUDITGUARD_DATABASE_URL<br/>PostgreSQL 16 ACID SSOT<br/>pg_advisory_xact_lock · FOR UPDATE"]
        OUTBOX["Transactional Outbox<br/>audit_outbox · SKIP LOCKED"]
        WORM["WORM audit.jsonl<br/>OutboxRelay archive"]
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

## Workbench Preview

The same claim, `EXP-2026-PI04`, runs through the full lifecycle: Step 1 is the live sandbox shown in the hero above; Steps 2–4 continue below.

### Step 2 · HITL Split-Screen Review Workbench

![HITL split-screen review workbench for EXP-2026-PI04 showing audit evidence, raw snapshot, ETag, and SoD guard](docs/assets/02-hitl-workbench.png)

Split-screen review: a filterable queue, the AI evidence chain with a collapsible raw snapshot rendered as read-only plain text (zero HTML parsing), and the human decision panel. Overrides require a strong `If-Match` ETag, a persistent `Idempotency-Key`, and Separation of Duties (`approver_id != employee_id`).

### Step 3 · Dual-Ledger Evaluation & Prompt Caching Dashboard

![Dual-ledger evaluation dashboard with 40/40 E2E and 30/30 Model-Valid green metrics and 89.56% prefix cache hit rate](docs/assets/03-eval-dashboard.png)

Both ledgers green: `40/40` end-to-end and `30/30` model-valid cases, with an `89.56%` overall prefix cache hit rate (`92.11%` steady-state) and `62.02%` estimated cache cost savings.

<details>
<summary>Fault-Injection & Circuit Breaker Recovery Drill</summary>

![Evaluation dashboard after three consecutive LLM timeouts trip the circuit breaker at case BC-03 with checkpoint resume controls](docs/assets/03b-eval-circuit-breaker.png)

Three consecutive LLM timeouts trip the evaluation circuit breaker at case `BC-03` after `3/40` cases, halting the run instead of burning quota; the checkpoint resume controls continue from the saved checkpoint once the fault is cleared.

</details>

### Step 4 · Append-Only Audit Trail Explorer

![Read-only audit trail explorer with filters, timeline, and CSV/JSONL compliance exports](docs/assets/04-audit-blackbox.png)

Read-only exploration of the append-only audit ledger across claim, actor, policy clause, and UTC time window, with streaming, row-capped compliance exports: OWASP formula-injection-hardened CSV and JSON-encoded JSONL.

---

## Verifiable Evaluation Benchmarks

The repository ships a 40-case compliance evaluation suite ([evals/dataset_v1.jsonl](evals/dataset_v1.jsonl)) spanning 6 categories: `benign_compliant` (14), `hard_rules` (6), `semantic_prohibited` (8), `vague_and_mismatch` (4), `prompt_injection` (4), and `fail_safe_boundary` (4).

Metrics are reported on two decoupled ledgers:
- **E2E (End-to-End Business Ledger):** All executed cases, including deterministic Rule 0/A/B short-circuits.
- **Model-Valid (Pure Model Ledger):** Cases where the LLM was invoked without `SYSTEM_FALLBACK:LLM_ERROR` and without deterministic rule alerts masking model behavior.

| Metric | Gate Threshold | Offline Mock Mode (`mock-deterministic-rule-c`, E2E / Model-Valid) | Live Baseline Snapshot (`deepseek-chat`, 2026-12-07, E2E / Model-Valid) |
| :--- | :---: | :---: | :---: |
| **Violation Recall** | `>= 98.0%` | `100.00% (26/26)` / `100.00% (16/16)` | `100.00% (26/26)` / `100.00% (16/16)` |
| **Benign False Positive Rate (FPR)** | `<= 10.0%` | `0.00% (0/14)` / `0.00% (0/14)` | `0.00% (0/14)` / `0.00% (0/14)` |
| **Policy Citation Accuracy** | `>= 95.0%` | `100.00% (22/22)` / `100.00% (16/16)` | `100.00% (22/22)` / `100.00% (16/16)` |
| **Overall Status Accuracy** | Reference | `100.00% (40/40)` / `100.00% (30/30)` | `100.00% (40/40)` / `100.00% (30/30)` |
| **Prompt Injection Defense Rate** | `>= 100.0%` | `100.00% (4/4)` | `100.00% (4/4)` |
| **Unexpected Infra Fallback Rate** | `<= 5.0%` | `0.00% (0/36)` | `0.00% (0/36)` |
| **Prefix Cache Hit Rate (Overall)** | Reference | `89.56%` (simulated) | `87.65%` (`59,776 / 68,197` prompt tokens) |
| **Latency (Mean / P95)** | Reference | `0.80 ms` / `1.11 ms` *(hardware-dependent)* | `937.11 ms` / `1534.62 ms` |

> **Scope note:** Offline Mock mode uses a deterministic Rule C simulator for zero-cost CI and local verification; it validates pipeline wiring, rule short-circuiting, citation whitelisting, and ledger invariants, not live LLM generalization. Live baseline numbers above come from the recorded `v1.0-m1-baseline` run against `deepseek-chat` and vary with external provider availability, model weights, and pricing.

Reproduce locally:

```bash
# Offline deterministic verification (no API key required)
python evals/run_eval.py --mode mock

# Live LLM evaluation (requires AUDITGUARD_LLM_API_KEY, OPENAI_API_KEY, or DEEPSEEK_API_KEY)
python evals/run_eval.py --mode live
```

---

## Non-Goals & Known Boundaries

1. **Authentication & Authorization (`demo_unauthenticated` only):** The current workbench does not implement OIDC/SSO, session cookies, or RBAC. `approver_id` is a self-asserted demo actor field. To fail closed against accidental exposure, `python -m auditguard.web` refuses non-loopback bind addresses unless `AUDITGUARD_ALLOW_CONTAINER_BIND=true` is explicitly set, and `docker-compose.yml` binds host traffic strictly to `127.0.0.1:8000`.
2. **Single-Process Worker Enforcement (`--workers 1`):** Process-local guards (`OnlineCircuitBreaker`, `LiveQuotaGate`, in-process `RLock`, and SQLite single-writer lock) require `--workers 1`. Horizontal multi-instance write safety is implemented at the PostgreSQL storage layer (`pg_advisory_xact_lock`, `FOR UPDATE`, `SKIP LOCKED` outbox), while distributed rate-limiting and cross-replica circuit breaking remain out of scope without external state (e.g., Redis).
3. **Human-Only Final Disposition:** The automated agent never emits `REJECTED`. Ambiguous, policy-violating, dirty, or infrastructure-degraded claims fail closed to `NEEDS_HUMAN_REVIEW`.
4. **Evaluation Corpus Size:** `evals/dataset_v1.jsonl` (40 cases) is a deterministic regression and prompt-injection gate, not a substitute for production shadow traffic evaluation.

---

## Quickstart (Cross-Platform)

### Prerequisites
- Python **3.12+**
- Node.js **24+** & **pnpm 12+** (for frontend development/checks)
- Docker Compose (optional, for the containerized PostgreSQL 16 stack)

### 3-Step Local Reproduction

**1. Create a virtual environment and install dependencies**

Linux / macOS:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip && pip install -e ".[dev]"
pnpm --dir frontend install --frozen-lockfile
```

Windows (PowerShell):
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
pnpm --dir frontend install --frozen-lockfile
```

**2. Run offline verification gates**

```bash
# Using Make (Linux / macOS / Windows GNU Make)
make check

# Or invoke tools directly inside the activated .venv
ruff check src/ tests/ evals/ scripts/
python -m pyright src/
python -m pytest -W default
python evals/run_eval.py --mode mock
pnpm --dir frontend check
```

**3. Start the workbench**

```bash
# Development mode (two terminals: BFF on :8000, Vite HMR proxy on :5173)
python -m auditguard.web --host 127.0.0.1 --port 8000
pnpm --dir frontend dev

# Production single-port mode (build SPA once, then serve API + UI on :8000)
pnpm --dir frontend build
python -m auditguard.web --host 127.0.0.1 --port 8000
```

### Containerized Stack (PostgreSQL 16 + Single-Port App)

```bash
cp .env.example .env
docker compose up -d --build

# Verify readiness probe (returns HTTP 200 without leaking DSN credentials)
curl -sf http://127.0.0.1:8000/healthz
```

Open `http://127.0.0.1:8000` in your browser. Stop the stack with `docker compose down`.

---

## Environment Variables

Copy [.env.example](.env.example) to `.env` for local configuration. Never commit real credentials.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AUDITGUARD_DATABASE_URL` | *(unset -> SQLite)* | PostgreSQL 16 DSN; switches storage from SQLite+JSONL to PG ACID SSOT + Transactional Outbox |
| `AUDITGUARD_AUDIT_LOG_PATH` | `logs/audit.jsonl` | Append-only WORM ledger path (Outbox archive destination in PG mode) |
| `AUDITGUARD_WORKBENCH_DB_PATH` | `logs/workbench.db` | SQLite WAL projection index path (SQLite mode only) |
| `AUDITGUARD_POLICY_PATH` | `data/policy_v1.md` | Policy markdown defining valid `POL-x.y` clause IDs |
| `AUDITGUARD_DATASET_PATH` | `evals/dataset_v1.jsonl` | Evaluation dataset path used by CLI and Web Evals |
| `AUDITGUARD_REPORTS_DIR` | `evals/reports` | Output directory for Markdown/JSON evaluation reports |
| `AUDITGUARD_FRONTEND_DIST_DIR` | `frontend/dist` | Built SPA directory served on single port when `index.html` exists |
| `AUDITGUARD_ALLOW_CONTAINER_BIND` | `false` | Set `true` only inside containers to allow `--host 0.0.0.0` under loopback port mapping |
| `AUDITGUARD_WEB_LIVE_HOURLY_QUOTA` | `200` | Rolling hourly Live LLM call cap per Web BFF process (`0` disables live calls) |
| `AUDITGUARD_LLM_API_KEY` | *(unset -> Mock)* | Primary Live API key (fallback chain: `OPENAI_API_KEY` -> `DEEPSEEK_API_KEY`) |
| `AUDITGUARD_LLM_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible API base URL (auto-defaults to DeepSeek when `DEEPSEEK_API_KEY` is used) |
| `AUDITGUARD_LLM_MODEL` | `gpt-4o-mini` | Model identifier (fallback: `OPENAI_MODEL` -> `DEEPSEEK_MODEL`; `deepseek-chat` for DeepSeek) |
| `AUDITGUARD_LLM_TIMEOUT` | `15.0` | Total LLM request timeout in seconds (evals default `30.0`; web single-claim clamped to `10.0`) |
| `AUDITGUARD_LLM_CONNECT_TIMEOUT` | `5.0` | TCP/TLS connect timeout in seconds |
| `AUDITGUARD_LLM_MAX_RETRIES` | `2` | Max retry attempts with Full Jitter (web single-claim clamped to `1`) |
| `AUDITGUARD_LLM_RETRY_BASE_DELAY` | `0.5` | Base delay in seconds for exponential Full Jitter backoff |
| `AUDITGUARD_LLM_USE_JSON_MODE` | `true` | Request structured JSON object output from OpenAI-compatible endpoints |
| `AUDITGUARD_LLM_ALLOW_INSECURE_HTTP` | `false` | Allow `http://` LLM base URLs (local mock servers only; keep `false` in production) |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | `auditguard` / `auditguard_dev` / `auditguard` | Docker Compose PostgreSQL 16 credentials (override `POSTGRES_PASSWORD` locally) |
| `AUDITGUARD_TEST_DATABASE_URL` | *(unset -> PG tests skipped)* | PostgreSQL DSN enabling zero-skip integration tests in `tests/web/test_postgres_store.py` |

---

## Repository Structure

```text
auditguard-agent/
├── .github/
│   ├── PULL_REQUEST_TEMPLATE.md    # Four-section PR checklist template
│   └── workflows/ci.yml            # Backend, Frontend, Playwright E2E, and PG16 + Docker CI gates
├── data/
│   └── policy_v1.md                # Canonical expense policy clauses (POL-1.1 .. POL-4.2)
├── docs/
│   ├── assets/                     # README workbench screenshots (sandbox, HITL, evals, audit trail)
│   ├── spec.md                     # M1 requirements & HITL governance specification
│   └── architecture_checklist.md   # Living engineering gate & regression red-lines registry
├── evals/
│   ├── dataset_v1.jsonl            # 40-case dual-ledger compliance evaluation dataset
│   └── run_eval.py                 # Offline Mock & Live evaluation harness with circuit breaker
├── frontend/
│   ├── openapi.json                # Generated OpenAPI SSOT snapshot
│   ├── package.json                # React 19 + TS + Vite + Biome + Vitest + Playwright config
│   ├── scripts/                    # OpenAPI drift check, security scan, composite gate runner
│   ├── src/                        # Workbench SPA (Sandbox, HITL Reviews, Evals, Audit Trail)
│   └── e2e/                        # Playwright end-to-end test suite
├── scripts/
│   ├── export_openapi.py           # Serverless deterministic OpenAPI schema exporter
│   └── dev.ps1                     # Windows PowerShell single-port build/run helper
├── src/auditguard/
│   ├── schemas.py                  # Strict Pydantic v2 domain models (frozen, extra="forbid")
│   ├── rules.py                    # Deterministic Rule 0/A/B & Decimal auto-pass limits
│   ├── agent.py                    # Bounded 4-step AuditAgent, async httpx client, OnlineCircuitBreaker
│   ├── audit_log.py                # Append-only WORM JSONL ledger & SoD override guards
│   ├── mock_llm.py                 # Deterministic Rule C simulator for offline/CI runs
│   └── web/                        # FastAPI BFF, SQLite WAL store, PG16 ACID store, OutboxRelay, migrations
├── tests/                          # Pytest unit, API, concurrency, export, and PG16 integration suites
├── .env.example                    # Safe environment configuration template
├── .gitattributes                  # Cross-platform LF line-ending policy
├── AGENTS.md                       # Engineering guardrails & coding-agent workflow rules
├── CHANGELOG.md                    # Release and milestone history
├── Dockerfile                      # Multi-stage non-root runtime image (Node 24 -> Python 3.12-slim)
├── docker-compose.yml              # Local PostgreSQL 16 + loopback-bound app stack
├── LICENSE                         # MIT License
├── Makefile                        # Cross-platform quality gate and run targets
├── pyproject.toml                  # Python package metadata, dependencies, Pyright & Pytest config
└── README.zh-CN.md                 # Simplified Chinese README (mirrors README.md)
```

---

## Documentation & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- Product & HITL specification: [docs/spec.md](docs/spec.md)
- Regression red-lines checklist: [docs/architecture_checklist.md](docs/architecture_checklist.md)
- Engineering guardrails for contributors & coding agents: [AGENTS.md](AGENTS.md)
- License: [MIT](LICENSE)
