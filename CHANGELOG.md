# Changelog

All notable changes to `auditguard-agent` are documented in this file.
Versioning follows [Semantic Versioning](https://semver.org/).

## [2.2.0] - 2026-12-16

### Added
- **PostgreSQL 16 ACID Storage & Transactional Outbox (PR #16):** Dual-backend storage abstraction preserving zero-config SQLite + JSONL by default while switching to PostgreSQL single-DB ACID transactions (`pg_advisory_xact_lock`, `FOR UPDATE` row locks, `REPEATABLE READ` streaming cursor export, and `FOR UPDATE SKIP LOCKED` `OutboxRelay` archiving to WORM `audit.jsonl`) when `AUDITGUARD_DATABASE_URL` is configured.
- **Containerized Delivery & Readiness Probe (PR #16):** Multi-stage non-root `Dockerfile`, `docker-compose.yml` (PostgreSQL 16 + loopback-bound `127.0.0.1:8000` app), `GET /healthz`, and GitHub Actions PostgreSQL 16 integration & Docker build CI job.
- **Async `httpx` Resilience & Online Circuit Breaker (PR #15):** Migrated LLM transport to dual-path `httpx` with split connect/read timeouts, streaming 1 MiB response guard, Full Jitter retry backoff, `Retry-After` Fail-Fast clamping, shared `OnlineCircuitBreaker`, and Step 4 async cancellation commit barriers.

### Changed
- **Concurrency & Eval Hardening (PR #14):** Offloaded blocking calls from the event loop, moved strong ETag and idempotency checks inside critical sections, and closed dual-ledger evaluation false-green gaps.

## [2.1.0] - 2026-12-12

### Added
- **Progressive Disclosure & Action-Linked Review Presets (PR #13):** Added business/engineering progressive disclosure view toggle and action-linked override reason presets in the frontend workbench (zero backend or OpenAPI contract changes).

## [2.0.0] - 2026-12-12

### Added
- **GitHub Actions Quality Gates (PR #12):** Automated backend (`ruff`, `pyright`, `pytest`), frontend (6-gate `pnpm check`), and Playwright E2E CI workflows on `ubuntu-latest`.
- **Audit Trail Blackbox, Streaming Export & Single-Port Hosting (PR #10):** Full lifecycle timeline search, snapshot-offset zero-write-lock streaming CSV (OWASP formula-injection sanitized) / JSONL export, in-place SQLite schema migrations (`v2/v3 -> v4`), single-instance `rebuild-index` CLI, and single-port FastAPI serving of `frontend/dist`.
- **Evals Dashboard & Batch Job Control (PR #9):** Persistent batch evaluation jobs with bounded SSE progress streams, live hourly quota reservation/refund, continuous-error circuit breaker, and dataset-SHA256-guarded checkpoint resume.
- **HITL Review Workbench & Override API (PR #8):** Paginated review queue, strong `ETag` / `If-Match` optimistic concurrency, persistent `Idempotency-Key` guards, four non-repudiation domain guards (including case-folded Separation of Duties), and 409/412 conflict recovery UX.
- **SSE 4-Step Audit Stream (PR #7):** Native Fetch-SSE streaming endpoint (`POST /api/v1/claims/audit/stream`) with heartbeat, dual-checkpoint cancellation, Rule 0 zero-token bypass visualization, and 3-day split-claim window chart.
- **Synchronous Audit Sandbox & Pure-ASGI Body Limit (PR #6):** `POST /api/v1/claims/audit` (Mock/Live), 256 KB pure-ASGI streaming request-size limit middleware, persistent idempotency, and dual Form/JSON sandbox UI.
- **Frontend Workbench Scaffold & OpenAPI SSOT (PR #5):** React + TypeScript + Vite workbench with unidirectional OpenAPI codegen (`frontend/openapi.json` -> `schema.d.ts`) and 6-stage frontend quality gate.
- **FastAPI BFF & SQLite WAL Index (PR #4):** Read-only BFF skeleton, SQLite WAL projection index over `audit.jsonl`, loopback host whitelist, and deterministic OpenAPI export.

### Fixed
- **M2 Acceptance Hardening (PR #11):** Lock acquisition ordering, sandbox defaults, latency formatting, and responsive layout refinements.

## [1.0.0] - 2026-12-08

Tagged as `v1.0-m1-baseline`.

### Added
- **Hybrid Expense Compliance Engine:** Deterministic Rule 0 (Pydantic schema/sanitization), Rule A (tiered lodging and auto-pass limits in `Decimal`), Rule B (3-day cross-claim split detection), and bounded Rule C LLM semantic review with `<claim_data>` prompt-injection isolation and strict `policy_v1` clause whitelisting.
- **Tamper-Evident Audit Ledger:** Append-only JSONL ledger (`RLock + fsync`) recording initial decisions and human overrides.
- **40-Case Dual-Ledger Evaluation Harness:** `evals/run_eval.py` and `evals/dataset_v1.jsonl` tracking E2E vs. Model-Valid metrics, prompt-caching cost accounting, and consecutive-error circuit breaking.
