import fs from "node:fs";
import { expect, test } from "@playwright/test";

test.describe("AuditGuard Read-Only Audit Trail & Compliance Export E2E", () => {
  test("E2E-7: real T0->T1 lifecycle timeline, S7 XSS defense, UTF-8 BOM CSV formula neutralization, and JSONL evidence export", async ({
    page,
    request,
  }) => {
    const pageErrors: string[] = [];
    const dialogs: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });
    page.on("dialog", async (dialog) => {
      dialogs.push(dialog.message());
      await dialog.dismiss();
    });

    const uniqueClaimId = `CLM-E2E7-AUDIT-${Date.now()}`;
    const adversarialClaimReason =
      '=HYPERLINK("http://x","y") <img src=x onerror=alert(1)> 购买53度飞天茅台酒用于客户接待';
    const adversarialOverrideReason =
      "+cmd|' /C calc'!A0 已核验财务总监签字特批单，准予例外放行";

    // 1) Seed a real NEEDS_HUMAN_REVIEW claim with formula + XSS payload (zero mocks)
    const seedRes = await request.post("/api/v1/claims/audit", {
      headers: {
        "Idempotency-Key": `e2e7-seed-${uniqueClaimId}`,
      },
      data: {
        mode: "mock",
        auto_attach_db_history: false,
        raw_claim: {
          claim_id: uniqueClaimId,
          employee_id: "EMP-707",
          employee_level: "staff",
          category: "lodging",
          city: "上海",
          amount: "2500.00",
          nights: 1,
          claim_date: "2026-03-18",
          merchant: "上海外滩精选酒店",
          reason: adversarialClaimReason,
        },
      },
    });
    expect(seedRes.status()).toBe(200);
    const seedBody = (await seedRes.json()) as { effective_status: string };
    expect(seedBody.effective_status).toBe("NEEDS_HUMAN_REVIEW");

    // 2) Complete real HITL override in /reviews to write T1 HUMAN_OVERRIDE event to audit.jsonl
    await page.goto(
      `/reviews?effective_status=NEEDS_HUMAN_REVIEW&claimId=${uniqueClaimId}`,
    );
    await expect(page.getByTestId("override-form")).toBeVisible({
      timeout: 15_000,
    });

    await page.getByTestId("approver-preset-FIN-AUDITOR-01").click();
    await page
      .getByTestId("override-reason-input")
      .fill(adversarialOverrideReason);

    const overrideResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes(`/api/v1/claims/${uniqueClaimId}/override`) &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-override-btn").click();
    const overrideRes = await overrideResponsePromise;
    expect(overrideRes.status()).toBe(200);
    await expect(page.getByTestId("override-stamp")).toBeVisible();

    // 3) Navigate to /audit-trail and filter by claim_id
    await page.locator('aside nav a[href="/audit-trail"]').click();
    await expect(page).toHaveURL(/\/audit-trail/);
    await expect(page.getByTestId("audit-readonly-badge")).toBeVisible({
      timeout: 15_000,
    });

    await page.getByTestId("filter-claim-id").fill(uniqueClaimId);
    const listResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/audit-logs?") &&
        res.url().includes(`claim_id=${uniqueClaimId}`) &&
        res.request().method() === "GET",
    );
    await page.getByTestId("apply-filters-btn").click();
    const listRes = await listResponsePromise;
    expect(listRes.status()).toBe(200);

    await expect(page.getByTestId("audit-total-count")).toContainText("2");

    // Assert zero XSS execution and strictly read-only UI (no modify/delete/override buttons)
    expect(dialogs).toEqual([]);
    await expect(page.locator("img[src='x']")).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: /特批|修改|删除|退单/ }),
    ).toHaveCount(0);

    // 4) Open T0 -> T1 lifecycle timeline drawer and assert full T0 + T1 contents
    const firstInspectBtn = page
      .locator('[data-testid^="inspect-timeline-btn-"]')
      .first();
    await expect(firstInspectBtn).toBeVisible();
    await firstInspectBtn.click();

    await expect(page.getByTestId("audit-timeline-drawer")).toBeVisible();
    await expect(page.getByTestId("timeline-event-AUDIT_DECISION")).toBeVisible(
      { timeout: 15_000 },
    );
    await expect(
      page.getByTestId("timeline-event-HUMAN_OVERRIDE"),
    ).toBeVisible();

    await expect(page.getByTestId("timeline-claim-reason")).toContainText(
      '=HYPERLINK("http://x","y")',
    );
    await expect(page.getByTestId("timeline-override-reason")).toContainText(
      adversarialOverrideReason,
    );
    await expect(
      page.getByTestId("timeline-original-policy-refs"),
    ).toContainText("POL-");

    // Close drawer via Escape
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("audit-timeline-drawer")).toBeHidden();

    // 5) Export CSV and inspect raw disk bytes: UTF-8 BOM + OWASP formula neutralization
    const csvDownloadPromise = page.waitForEvent("download");
    await page.getByTestId("export-csv-btn").click();
    const csvDownload = await csvDownloadPromise;
    const csvPath = await csvDownload.path();
    expect(csvPath).toBeTruthy();

    const csvBytes = fs.readFileSync(csvPath as string);
    // Strict UTF-8 BOM check: 0xEF 0xBB 0xBF
    expect(csvBytes[0]).toBe(0xef);
    expect(csvBytes[1]).toBe(0xbb);
    expect(csvBytes[2]).toBe(0xbf);

    const csvText = csvBytes.subarray(3).toString("utf8");
    // Formula cell must be single-quote neutralized
    expect(csvText).toContain(`'=HYPERLINK(""http://x"",""y"")`);
    expect(csvText).not.toContain(",=HYPERLINK(");
    expect(csvText).not.toContain(`",=HYPERLINK(`);
    expect(csvText).not.toContain(`,"=HYPERLINK(`);
    // Override reason starting with '+' must also be neutralized
    expect(csvText).toContain(`'+cmd|' /C calc'!A0`);
    expect(csvText).not.toContain(",+cmd|");
    expect(csvText).not.toContain(`",+cmd|`);
    expect(csvText).not.toContain(`,"+cmd|`);

    await expect(page.getByTestId("export-success-banner")).toBeVisible();

    // 6) Export JSONL and assert every line is valid JSON containing both T0 & T1 events
    const jsonlDownloadPromise = page.waitForEvent("download");
    await page.getByTestId("export-jsonl-btn").click();
    const jsonlDownload = await jsonlDownloadPromise;
    const jsonlPath = await jsonlDownload.path();
    expect(jsonlPath).toBeTruthy();

    const jsonlText = fs.readFileSync(jsonlPath as string, "utf8");
    const nonEmptyLines = jsonlText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    expect(nonEmptyLines.length).toBe(2);

    const parsedEvents = nonEmptyLines.map(
      (line) => JSON.parse(line) as { claim_id: string; event_type: string },
    );
    expect(parsedEvents.every((evt) => evt.claim_id === uniqueClaimId)).toBe(
      true,
    );
    const eventTypes = new Set(parsedEvents.map((evt) => evt.event_type));
    expect(eventTypes.has("AUDIT_DECISION")).toBe(true);
    expect(eventTypes.has("HUMAN_OVERRIDE")).toBe(true);

    expect(dialogs).toEqual([]);
    expect(pageErrors).toEqual([]);
  });
});
