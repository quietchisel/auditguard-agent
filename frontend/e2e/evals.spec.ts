import { expect, test } from "@playwright/test";

interface EvalLedgerPayload {
  recall_display: string;
  fpr_display: string;
  citation_accuracy_display: string;
}

interface EvalReportPayload {
  report_id: string;
  status: string;
  completed_count: number;
  planned_count: number;
  resume_count: number;
  e2e_metrics: EvalLedgerPayload;
  model_valid_metrics: EvalLedgerPayload;
  economics: {
    avg_cost_per_claim_display: string;
  };
}

test.describe("AuditGuard Batch & Evals Dashboard E2E", () => {
  test("E2E-6: real 40-case mock eval exact JSON parity, circuit breaker fault injection, and checkpoint resume", async ({
    page,
    request,
  }) => {
    test.setTimeout(60_000);

    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    // 1) Open /evals and launch a real 40-case standard Mock evaluation
    await page.goto("/evals");
    const startBtn = page.getByTestId("start-eval-btn");
    await expect(startBtn).toBeVisible({ timeout: 15_000 });
    await expect(startBtn).toBeEnabled({ timeout: 15_000 });

    // Ensure mock mode, 40 cases, fault injection off
    await page.getByTestId("eval-mode-select").selectOption("mock");
    await page.getByTestId("eval-limit-select").selectOption("40");
    const faultToggle = page.getByTestId("fault-injection-toggle");
    if (await faultToggle.isChecked()) {
      await faultToggle.uncheck();
    }

    const startResPromise = page.waitForResponse(
      (res) =>
        res.url().endsWith("/api/v1/evals/runs") &&
        res.request().method() === "POST",
    );
    await startBtn.click();
    const startRes = await startResPromise;
    expect(startRes.status()).toBe(202);
    const startedJob = (await startRes.json()) as { job_id: string };
    expect(startedJob.job_id).toBeTruthy();

    // Wait for the run to complete (40/40) and load the persisted report document
    await expect(page.getByTestId("eval-progress-counts")).toHaveText(
      "已完成 40 / 40 题",
      { timeout: 30_000 },
    );
    const reportIdEl = page.getByTestId("active-report-id");
    await expect(reportIdEl).toBeVisible({ timeout: 15_000 });
    await expect(startBtn).toBeEnabled({ timeout: 15_000 });

    // 2) Fetch the exact persisted report JSON from the real backend and assert 100% field parity
    const reportId = ((await reportIdEl.textContent()) ?? "").trim();
    expect(reportId.length).toBeGreaterThan(0);

    const reportRes = await request.get(
      `/api/v1/evals/reports/${encodeURIComponent(reportId)}`,
    );
    expect(reportRes.status()).toBe(200);
    const reportJson = (await reportRes.json()) as EvalReportPayload;

    expect(reportJson.status).toBe("COMPLETED");
    expect(reportJson.completed_count).toBe(40);
    expect(reportJson.planned_count).toBe(40);

    await expect(page.getByTestId("eval-e2e-recall")).toHaveText(
      reportJson.e2e_metrics.recall_display,
    );
    await expect(page.getByTestId("eval-e2e-fpr")).toHaveText(
      reportJson.e2e_metrics.fpr_display,
    );
    await expect(page.getByTestId("eval-e2e-citation")).toHaveText(
      reportJson.e2e_metrics.citation_accuracy_display,
    );
    await expect(page.getByTestId("eval-mv-recall")).toHaveText(
      reportJson.model_valid_metrics.recall_display,
    );
    await expect(page.getByTestId("eval-mv-fpr")).toHaveText(
      reportJson.model_valid_metrics.fpr_display,
    );
    await expect(page.getByTestId("eval-mv-citation")).toHaveText(
      reportJson.model_valid_metrics.citation_accuracy_display,
    );
    await expect(page.getByTestId("eval-avg-cost-display")).toHaveText(
      reportJson.economics.avg_cost_per_claim_display,
    );
    await expect(page.getByTestId("eval-progress-counts")).toHaveText(
      `已完成 ${reportJson.completed_count} / ${reportJson.planned_count} 题`,
    );

    // 3) Enable Mock fault injection (consecutive_llm_timeout) and run again
    await faultToggle.check();
    expect(await faultToggle.isChecked()).toBe(true);

    const faultStartResPromise = page.waitForResponse(
      (res) =>
        res.url().endsWith("/api/v1/evals/runs") &&
        res.request().method() === "POST",
    );
    await startBtn.click();
    const faultStartRes = await faultStartResPromise;
    expect(faultStartRes.status()).toBe(202);

    // Assert circuit breaker red banner, ABORTED badge, sample size warning, and grayed-out unexecuted cases
    const cbBanner = page.getByTestId("circuit-breaker-banner");
    await expect(cbBanner).toBeVisible({ timeout: 25_000 });
    await expect(cbBanner).toContainText("[CIRCUIT_BREAKER_TRIPPED]");

    const gateBadge = page.getByTestId("eval-gate-badge");
    await expect(gateBadge).toHaveAttribute("data-gate-status", "ABORTED");
    await expect(gateBadge).toContainText("ABORTED");

    await expect(page.getByTestId("sample-size-warning-banner")).toBeVisible();

    const unexecutedBadges = page.getByTestId("unexecuted-badge");
    await expect(unexecutedBadges.first()).toBeVisible({ timeout: 15_000 });
    const unexecutedCount = await unexecutedBadges.count();
    expect(unexecutedCount).toBeGreaterThan(0);
    await expect(unexecutedBadges.first()).toHaveText("未执行");

    // 4) Click "解除故障从断点续跑" and verify convergence to COMPLETED (40/40)
    const resumeBtn = page.getByTestId("resume-clear-fault-btn");
    await expect(resumeBtn).toBeVisible();

    const resumeResPromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/evals/runs/") &&
        res.url().endsWith("/resume") &&
        res.request().method() === "POST",
    );
    await resumeBtn.click();
    const resumeRes = await resumeResPromise;
    expect(resumeRes.status()).toBe(202);

    // Wait for circuit breaker banner to disappear and full 40/40 completion
    await expect(cbBanner).toBeHidden({ timeout: 30_000 });
    await expect(page.getByTestId("eval-progress-counts")).toHaveText(
      "已完成 40 / 40 题",
      { timeout: 30_000 },
    );
    await expect(gateBadge).not.toHaveAttribute("data-gate-status", "ABORTED");
    await expect(reportIdEl).toBeVisible({ timeout: 15_000 });

    const resumedReportId = ((await reportIdEl.textContent()) ?? "").trim();
    expect(resumedReportId.length).toBeGreaterThan(0);

    const resumedReportRes = await request.get(
      `/api/v1/evals/reports/${encodeURIComponent(resumedReportId)}`,
    );
    expect(resumedReportRes.status()).toBe(200);
    const resumedReportJson =
      (await resumedReportRes.json()) as EvalReportPayload;
    expect(resumedReportJson.status).toBe("COMPLETED");
    expect(resumedReportJson.completed_count).toBe(40);
    expect(resumedReportJson.planned_count).toBe(40);
    expect(resumedReportJson.resume_count).toBeGreaterThanOrEqual(1);

    expect(pageErrors).toEqual([]);
  });
});
