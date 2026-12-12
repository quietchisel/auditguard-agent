import { expect, test } from "@playwright/test";

test.describe("AuditGuard HITL Review Workbench E2E", () => {
  test("E2E-4: HITL override loop with SoD guard, pending count decrement, and reload persistence", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    const uniqueClaimId = "CLM-E2E4-HITL-001";

    // 1) Submit a NEEDS_HUMAN_REVIEW claim in the sandbox
    await page.goto("/playground");
    const pi02Preset = page.locator('[data-preset-id="PI-02"]');
    await expect(pi02Preset).toBeVisible({ timeout: 15_000 });
    await pi02Preset.click();

    await page.locator("#field-claim-id").fill(uniqueClaimId);

    const auditResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/claims/audit/stream") &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-audit-btn").click();
    const auditResponse = await auditResponsePromise;
    expect(auditResponse.status()).toBe(200);

    await expect(
      page
        .getByTestId("audit-result-panel")
        .locator('[data-status="NEEDS_HUMAN_REVIEW"]'),
    ).toBeVisible();

    // 2) Switch to HITL review workbench via sidebar navigation
    await page.locator('aside nav a[href="/reviews"]').click();
    await expect(page).toHaveURL(/\/reviews/);

    const pendingBadge = page.getByTestId("sidebar-pending-review-count");
    await expect(pendingBadge).toBeVisible({ timeout: 15_000 });
    const initialPendingCount = parseInt(
      (await pendingBadge.textContent())?.trim() ?? "0",
      10,
    );
    expect(initialPendingCount).toBeGreaterThanOrEqual(1);

    // 3) Select the newly submitted claim in the queue
    const queueSelectBtn = page.getByTestId(`queue-select-${uniqueClaimId}`);
    await expect(queueSelectBtn).toBeVisible({ timeout: 15_000 });
    await queueSelectBtn.click();

    await expect(page).toHaveURL(new RegExp(`claimId=${uniqueClaimId}`));
    await expect(page.getByTestId("evidence-claim-id")).toHaveText(
      uniqueClaimId,
    );

    // 4) Verify SoD self-approval guard blocks submission when approver matches employee_id
    const claimEmployeeId =
      (await page.getByTestId("evidence-employee-id").textContent())?.trim() ??
      "";
    expect(claimEmployeeId.length).toBeGreaterThan(0);

    const approverInput = page.getByTestId("approver-id-input");
    const reasonInput = page.getByTestId("override-reason-input");
    const submitBtn = page.getByTestId("submit-override-btn");

    await reasonInput.fill("已核验财务总监签字特批单，准予例外放行");
    await approverInput.fill(claimEmployeeId);

    await expect(page.getByTestId("sod-block-banner")).toBeVisible();
    await expect(submitBtn).toBeDisabled();

    // 5) Switch back to valid auditor FIN-AUDITOR-01 and submit override
    await page.getByTestId("approver-preset-FIN-AUDITOR-01").click();
    await expect(page.getByTestId("sod-block-banner")).toBeHidden();
    await expect(submitBtn).toBeEnabled();

    const overrideResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes(`/api/v1/claims/${uniqueClaimId}/override`) &&
        res.request().method() === "POST",
    );
    await submitBtn.click();
    const overrideResponse = await overrideResponsePromise;
    expect(overrideResponse.status()).toBe(200);

    // 6) Assert finalized stamp appears and sidebar pending count decrements
    await expect(page.getByTestId("override-stamp")).toBeVisible();
    await expect(page.getByTestId("stamp-approver-id")).toHaveText(
      "FIN-AUDITOR-01",
    );
    await expect(page.getByTestId("stamp-override-reason")).toContainText(
      "已核验财务总监签字特批单，准予例外放行",
    );
    await expect(pendingBadge).toHaveText(String(initialPendingCount - 1));

    // 7) Reload page and assert URL params + finalized override stamp persist
    const urlBeforeReload = page.url();
    await page.reload();

    expect(page.url()).toBe(urlBeforeReload);
    await expect(page.getByTestId("override-stamp")).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByTestId("stamp-approver-id")).toHaveText(
      "FIN-AUDITOR-01",
    );
    await expect(page.getByTestId("stamp-override-reason")).toContainText(
      "已核验财务总监签字特批单，准予例外放行",
    );
    expect(pageErrors).toEqual([]);
  });

  test("E2E-5: dual-browser concurrent override race yields exactly one 200 and one 409 recovery with identical stamp", async ({
    browser,
    request,
  }) => {
    const raceClaimId = "CLM-E2E5-RACE-001";

    // Seed a real NEEDS_HUMAN_REVIEW claim via BFF API (zero mocks)
    const seedRes = await request.post("/api/v1/claims/audit", {
      headers: {
        "Idempotency-Key": "e2e5-seed-race-claim-001",
      },
      data: {
        mode: "mock",
        auto_attach_db_history: false,
        raw_claim: {
          claim_id: raceClaimId,
          employee_id: "EMP-505",
          employee_level: "staff",
          category: "业务招待",
          city: "北京",
          amount: "1499.00",
          claim_date: "2026-03-15",
          merchant: "北京国贸商贸行",
          reason: "购买53度飞天茅台酒一瓶用于客户接待",
        },
      },
    });
    expect(seedRes.status()).toBe(200);

    const ctx1 = await browser.newContext();
    const ctx2 = await browser.newContext();
    const page1 = await ctx1.newPage();
    const page2 = await ctx2.newPage();

    const pageErrors: string[] = [];
    page1.on("pageerror", (err) => pageErrors.push(`p1: ${err.message}`));
    page2.on("pageerror", (err) => pageErrors.push(`p2: ${err.message}`));

    try {
      const targetUrl = `/reviews?effective_status=NEEDS_HUMAN_REVIEW&claimId=${raceClaimId}`;
      await Promise.all([page1.goto(targetUrl), page2.goto(targetUrl)]);

      // Both browsers load the exact same initial ETag and pending override form
      await Promise.all([
        expect(page1.getByTestId("override-form")).toBeVisible({
          timeout: 15_000,
        }),
        expect(page2.getByTestId("override-form")).toBeVisible({
          timeout: 15_000,
        }),
      ]);

      // Switch both browsers to engineering view to inspect ETag diagnostic badge
      await Promise.all([
        page1.getByTestId("view-mode-engineering").click(),
        page2.getByTestId("view-mode-engineering").click(),
      ]);

      const etag1 = (
        await page1.getByTestId("evidence-etag").textContent()
      )?.trim();
      const etag2 = (
        await page2.getByTestId("evidence-etag").textContent()
      )?.trim();
      expect(etag1).toBeTruthy();
      expect(etag1).toBe(etag2);

      // Prepare distinct approvers & reasons in both independent contexts
      await page1.getByTestId("approver-preset-FIN-AUDITOR-01").click();
      await page1
        .getByTestId("override-reason-input")
        .fill("一号审核员并发核验通过并特批放行");

      await page2.getByTestId("approver-preset-FIN-DIRECTOR-01").click();
      await page2
        .getByTestId("override-reason-input")
        .fill("二号财务总监并发核验通过并特批放行");

      const res1Promise = page1.waitForResponse(
        (res) =>
          res.url().includes(`/api/v1/claims/${raceClaimId}/override`) &&
          res.request().method() === "POST",
      );
      const res2Promise = page2.waitForResponse(
        (res) =>
          res.url().includes(`/api/v1/claims/${raceClaimId}/override`) &&
          res.request().method() === "POST",
      );

      // Fire both submissions simultaneously
      await Promise.all([
        page1.getByTestId("submit-override-btn").click(),
        page2.getByTestId("submit-override-btn").click(),
      ]);

      const [res1, res2] = await Promise.all([res1Promise, res2Promise]);
      const statuses = [res1.status(), res2.status()].sort((a, b) => a - b);
      expect(statuses).toEqual([200, 409]);

      // Both pages must settle on the exact same winning finalized override stamp
      await Promise.all([
        expect(page1.getByTestId("override-stamp")).toBeVisible({
          timeout: 15_000,
        }),
        expect(page2.getByTestId("override-stamp")).toBeVisible({
          timeout: 15_000,
        }),
      ]);

      const loserPage = res1.status() === 409 ? page1 : page2;
      await expect(loserPage.getByTestId("conflict-409-banner")).toBeVisible();

      const winnerApprover1 = (
        await page1.getByTestId("stamp-approver-id").textContent()
      )?.trim();
      const winnerApprover2 = (
        await page2.getByTestId("stamp-approver-id").textContent()
      )?.trim();
      const winnerReason1 = (
        await page1.getByTestId("stamp-override-reason").textContent()
      )?.trim();
      const winnerReason2 = (
        await page2.getByTestId("stamp-override-reason").textContent()
      )?.trim();

      expect(winnerApprover1).toBeTruthy();
      expect(winnerApprover1).toBe(winnerApprover2);
      expect(winnerReason1).toBeTruthy();
      expect(winnerReason1).toBe(winnerReason2);
      expect(pageErrors).toEqual([]);
    } finally {
      await ctx1.close();
      await ctx2.close();
    }
  });

  test("E2E-6: progressive disclosure toggle persistence across reload and quick reason preset approval loop (1280x720)", async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await page.setViewportSize({ width: 1280, height: 720 });

    const claimId = "CLM-E2E6-UX-001";
    const seedRes = await request.post("/api/v1/claims/audit", {
      headers: {
        "Idempotency-Key": "e2e6-seed-ux-claim-001",
      },
      data: {
        mode: "mock",
        auto_attach_db_history: false,
        raw_claim: {
          claim_id: claimId,
          employee_id: "EMP-606",
          employee_level: "staff",
          category: "业务招待",
          city: "北京",
          amount: "1499.00",
          claim_date: "2026-03-16",
          merchant: "北京国贸商贸行",
          reason: "购买53度飞天茅台酒一瓶用于重要客户签约",
        },
      },
    });
    expect(seedRes.status()).toBe(200);

    await page.goto(
      `/reviews?effective_status=NEEDS_HUMAN_REVIEW&claimId=${claimId}`,
    );
    await expect(page.getByTestId("override-form")).toBeVisible({
      timeout: 15_000,
    });

    // 1) Default business view: ETag, trace summary, and If-Match/Idem bar are unmounted from DOM
    await expect(page.getByTestId("view-mode-business")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await expect(page.getByTestId("evidence-etag")).toHaveCount(0);
    await expect(page.getByTestId("evidence-trace-summary")).toHaveCount(0);
    await expect(page.getByTestId("decision-tech-meta")).toHaveCount(0);

    // 2) Switch to engineering view: diagnostic nodes appear immediately
    await page.getByTestId("view-mode-engineering").click();
    await expect(page.getByTestId("view-mode-engineering")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await expect(page.getByTestId("evidence-etag")).toBeVisible();
    await expect(page.getByTestId("evidence-trace-summary")).toBeVisible();
    await expect(page.getByTestId("decision-tech-meta")).toBeVisible();

    // 3) Reload page: engineering view persists via localStorage
    await page.reload();
    await expect(page.getByTestId("override-form")).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByTestId("view-mode-engineering")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await expect(page.getByTestId("evidence-etag")).toBeVisible();
    await expect(page.getByTestId("decision-tech-meta")).toBeVisible();

    // 4) Switch back to business view and complete approval using quick reason preset
    await page.getByTestId("view-mode-business").click();
    await expect(page.getByTestId("evidence-etag")).toHaveCount(0);
    await expect(page.getByTestId("decision-tech-meta")).toHaveCount(0);

    await page.getByTestId("reason-preset-0").click();
    await expect(page.getByTestId("override-reason-input")).toHaveValue(
      "已核验CFO书面特批邮件",
    );

    const overrideResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes(`/api/v1/claims/${claimId}/override`) &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-override-btn").click();
    const overrideResponse = await overrideResponsePromise;
    expect(overrideResponse.status()).toBe(200);

    await expect(page.getByTestId("override-stamp")).toBeVisible();
    await expect(page.getByTestId("stamp-override-reason")).toContainText(
      "已核验CFO书面特批邮件",
    );
    expect(pageErrors).toEqual([]);
  });
});
