---
description: AuditGuard Agent repository engineering rules and pre-code architecture gate
---

# AuditGuard Agent — Engineering & Agent Guidelines

These rules apply repository-wide across `auditguard-agent` and all subdirectories.

## 1. Pre-Code Architecture Gate (Shift-Left Review)

- **When required:** Before starting a new milestone, feature PR, core module refactor, or adding any external dependency, read and execute [`.agents/skills/pre-code-arch-gate/SKILL.md`](./.agents/skills/pre-code-arch-gate/SKILL.md) using the living checklist in [`docs/architecture_checklist.md`](./docs/architecture_checklist.md).
- **Mandatory rules:**
  1. Never silently drop established defenses; record any deferred guardrail with its rationale and future trigger condition.
  2. Derive risks, invariants, and test matrices dynamically from the current codebase rather than pasting static templates.
  3. Present **Step 1 (6-Dimension Review) -> Step 2 (Pre-Mortem) -> Step 3 (Explicit Triage Table)** and wait for explicit approval before editing business logic or adding dependencies.
- **Exemptions:** Read-only code inspection, non-behavioral documentation/hygiene edits, or running existing test/evaluation suites.

## 2. Cross-Platform Quality Gates

Always run Python tooling from the project virtual environment (`.venv`), never from a global Python installation. Activate `.venv` first (see [`README.md`](./README.md) for OS-specific activation), or invoke the unified `Makefile` targets:

| Check | Make Target | Direct Command (inside activated `.venv`) | Requirement |
| :--- | :--- | :--- | :--- |
| Backend lint | `make lint` | `ruff check src/ tests/ evals/ scripts/` | 0 warnings |
| Static typing | `make typecheck` | `python -m pyright src/` | 0 errors; zero `# type: ignore` in `src/` |
| Backend tests | `make test` | `python -m pytest -W default` | All non-PG tests pass (PG tests 0 skipped when `AUDITGUARD_TEST_DATABASE_URL` is set) |
| Offline evals | `make eval-mock` | `python evals/run_eval.py --mode mock` | 40/40 PASS (Recall 100%, FPR 0%, Injection 100%) |
| Frontend gates | `make frontend-check` | `pnpm --dir frontend check` | All 6 gates pass (`api:check`, `typecheck`, `lint`, `test`, `build`, `security:scan`) |

## 3. Non-Negotiable Repository Guardrails

- **No silent dependency additions:** Do not modify `pyproject.toml` dependencies or `frontend/package.json` dependencies without completing the architecture gate trade-off review.
- **Financial precision SSOT:** All monetary arithmetic stays in Python `Decimal`; wire payloads transmit money as strings; frontend code must not use `Number()`/`parseFloat()` on monetary fields.
- **OpenAPI SSOT:** Whenever FastAPI request/response schemas change, regenerate `frontend/openapi.json` (`python scripts/export_openapi.py`) and `frontend/src/api/generated/schema.d.ts` (`pnpm --dir frontend api:gen`).
- **Fail-closed security defaults:** Preserve loopback-only binding by default, explicit `AUDITGUARD_ALLOW_CONTAINER_BIND` opt-in for containers, redacted DSN logging, and Separation of Duties (`approver_id != employee_id`).
- **Line endings:** Follow `.gitattributes` (`eol=lf` for all text files).
- **No unsolicited live LLM calls or runtime artifacts:** Never run `--mode live` evaluations without explicit approval, and never commit `.env`, real API keys, or local `logs/` / database artifacts.
- **Git hygiene:** Never commit directly to `main`, push, or run destructive git commands (`reset --hard`, `push --force`) without explicit approval; omit `Co-Authored-By` trailers unless requested.
