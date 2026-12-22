## Why / Motivation

<!-- Describe the problem, architectural motivation, or milestone goal this PR addresses. -->

## Changes

<!-- Summarize the concrete code, config, contract, or documentation changes made in this PR. -->

-

## Trade-offs & Risks

<!-- Document non-goals, deferred items, compatibility boundaries, rollback considerations, and known risks. -->

- **Scope / Non-goals:**
- **Risks & Mitigations:**

## Verification

<!-- Paste exact commands run and observed results. Do not check boxes that were not actually executed. -->

- [ ] Backend lint (`ruff check src/ tests/ evals/ scripts/`)
- [ ] Backend static types (`python -m pyright src/` — 0 errors, zero `# type: ignore` in `src/`)
- [ ] Backend test suite (`python -m pytest`)
- [ ] Offline compliance evaluation (`python evals/run_eval.py --mode mock`)
- [ ] Frontend quality gates (`pnpm --dir frontend check`)
- [ ] Playwright E2E / PostgreSQL integration tests (if applicable)
