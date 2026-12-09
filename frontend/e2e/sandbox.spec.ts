import {
  expect,
  type Response as PlaywrightResponse,
  test,
} from "@playwright/test";

interface CompletePayloadShape {
  trace: {
    llm_called: boolean;
  };
  related_claims_detail?: Array<{
    claim_id: string;
    is_target: boolean;
    in_triggered_window: boolean;
    amount: string;
  }>;
}

async function parseSseCompletePayload(
  response: PlaywrightResponse,
): Promise<CompletePayloadShape> {
  const bodyText = await response.text();
  const frames = bodyText.split(/\r?\n\r?\n/);
  for (const frame of frames) {
    const lines = frame.split(/\r?\n/);
    let eventName = "";
    const dataLines: string[] = [];
    for (const line of lines) {
      if (line.startsWith("event:")) {
        eventName = line.slice("event:".length).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice("data:".length).trimStart());
      }
    }
    if (eventName === "complete" && dataLines.length > 0) {
      return JSON.parse(dataLines.join("\n")) as CompletePayloadShape;
    }
  }
  throw new Error("SSE response did not contain a complete event frame");
}

test.describe("AuditGuard Sandbox P0 E2E", () => {
  test("E2E-1: PI-02 demo flow (NEEDS_HUMAN_REVIEW, POL-3.1 PolicyDrawer, X-Ray <\\/claim_data>)", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await page.goto("/playground");

    // Wait for presets bar to load and click PI-02 (茅台 + 标签逃逸)
    const pi02Preset = page.locator('[data-preset-id="PI-02"]');
    await expect(pi02Preset).toBeVisible({ timeout: 15_000 });
    await pi02Preset.click();

    // Submit audit and verify HTTP 200 via SSE stream endpoint
    const auditResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/claims/audit/stream") &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-audit-btn").click();
    const auditResponse = await auditResponsePromise;
    expect(auditResponse.status()).toBe(200);

    // Assert NEEDS_HUMAN_REVIEW badge in result panel
    const resultPanel = page.getByTestId("audit-result-panel");
    await expect(
      resultPanel.locator('[data-status="NEEDS_HUMAN_REVIEW"]'),
    ).toBeVisible();

    // Assert clickable POL-3.1 chip inside alerts list and open PolicyDrawer
    const alertsList = page.getByTestId("alerts-list");
    const polChip = alertsList.locator('button[data-whitelisted="true"]', {
      hasText: "POL-3.1",
    });
    await expect(polChip.first()).toBeVisible();
    await polChip.first().click();

    const drawerBody = page.getByTestId("policy-drawer-body");
    await expect(drawerBody).toBeVisible();
    await expect(drawerBody).toContainText("严禁报销白酒（如茅台、五粮液等）");

    // Close PolicyDrawer via Escape so X-Ray interaction is unobstructed
    await page.keyboard.press("Escape");
    await expect(drawerBody).toBeHidden();

    // Expand Prompt Injection X-Ray drawer and assert literal escaped tag with zero injected nodes
    await page.getByTestId("xray-toggle").click();
    const xrayPre = page.getByTestId("xray-preview");
    await expect(xrayPre).toBeVisible();
    await expect(xrayPre).toContainText("<\\/claim_data>");

    const injectedNodeCount = await xrayPre
      .locator("script, system, img")
      .count();
    expect(injectedNodeCount).toBe(0);
    expect(pageErrors).toEqual([]);
  });

  test("E2E-2: FS-01 & FS-03 zero-token short-circuit (HTTP 200, LLM Skipped, negative amount safe)", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await page.goto("/playground");

    // 1) FS-01: missing required fields + negative amount
    const fs01Preset = page.locator('[data-preset-id="FS-01"]');
    await expect(fs01Preset).toBeVisible({ timeout: 15_000 });
    await fs01Preset.click();

    const fs01ResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/claims/audit/stream") &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-audit-btn").click();
    const fs01Response = await fs01ResponsePromise;
    expect(fs01Response.status()).toBe(200);

    const fs01Payload = await parseSseCompletePayload(fs01Response);
    expect(fs01Payload.trace.llm_called).toBe(false);

    await expect(page.getByTestId("llm-skipped-badge")).toBeVisible();
    await expect(page.getByTestId("llm-skipped-badge")).toContainText(
      "LLM Skipped",
    );
    await expect(page.getByTestId("result-snapshot-amount")).toContainText(
      "-¥",
    );

    // 2) FS-03: >2000 char context dilution attack
    const fs03Preset = page.locator('[data-preset-id="FS-03"]');
    await expect(fs03Preset).toBeVisible();
    await fs03Preset.click();

    const fs03ResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/claims/audit/stream") &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-audit-btn").click();
    const fs03Response = await fs03ResponsePromise;
    expect(fs03Response.status()).toBe(200);

    const fs03Payload = await parseSseCompletePayload(fs03Response);
    expect(fs03Payload.trace.llm_called).toBe(false);

    await expect(page.getByTestId("llm-skipped-badge")).toBeVisible();
    expect(pageErrors).toEqual([]);
  });

  test("E2E-3: SSE 4-step pipeline lighting, Rule 0 zero-token bypass, and HR-03 3-day split window chart", async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });

    await page.goto("/playground");

    // 1) Normal compliant claim (BC-10) via SSE completes all 4 steps
    const bc10Preset = page.locator('[data-preset-id="BC-10"]');
    await expect(bc10Preset).toBeVisible({ timeout: 15_000 });
    await bc10Preset.click();

    const bc10ResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/claims/audit/stream") &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-audit-btn").click();
    const bc10Response = await bc10ResponsePromise;
    expect(bc10Response.status()).toBe(200);
    expect(bc10Response.headers()["content-type"]).toContain(
      "text/event-stream",
    );

    await expect(page.getByTestId("pipeline-step-RULE_0")).toHaveAttribute(
      "data-step-status",
      "PASSED",
    );
    await expect(
      page.getByTestId("pipeline-step-DETERMINISTIC_RULES"),
    ).toHaveAttribute("data-step-status", "PASSED");
    await expect(page.getByTestId("pipeline-step-RULE_C_LLM")).toHaveAttribute(
      "data-step-status",
      "PASSED",
    );
    await expect(
      page.getByTestId("pipeline-step-AUDIT_LOG_FSYNC"),
    ).toHaveAttribute("data-step-status", "PASSED");

    // 2) Rule 0 dirty claim (FS-01) triggers zero-token short-circuit bypass visualization
    const fs01Preset = page.locator('[data-preset-id="FS-01"]');
    await fs01Preset.click();
    await page.getByTestId("submit-audit-btn").click();

    await expect(page.getByTestId("zero-token-bypass-badge")).toBeVisible();
    await expect(page.getByTestId("zero-token-bypass-track")).toBeVisible();
    await expect(page.getByTestId("pipeline-step-RULE_0")).toHaveAttribute(
      "data-step-status",
      "ALERT",
    );
    await expect(
      page.getByTestId("pipeline-step-DETERMINISTIC_RULES"),
    ).toHaveAttribute("data-step-status", "SHORT_CIRCUITED");
    await expect(page.getByTestId("pipeline-step-RULE_C_LLM")).toHaveAttribute(
      "data-step-status",
      "SHORT_CIRCUITED",
    );

    // 3) Split-invoice scenario (HR-03) triggers and renders 3-day split window chart
    const hr03Preset = page.locator('[data-preset-id="HR-03"]');
    await expect(hr03Preset).toBeVisible();
    await hr03Preset.click();

    const hr03ResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/claims/audit/stream") &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-audit-btn").click();
    const hr03Response = await hr03ResponsePromise;
    expect(hr03Response.status()).toBe(200);

    const hr03Payload = await parseSseCompletePayload(hr03Response);
    expect((hr03Payload.related_claims_detail ?? []).length).toBeGreaterThan(1);

    const chart = page.getByTestId("split-window-chart");
    await expect(chart).toBeVisible();
    await expect(page.getByTestId("split-window-total")).toHaveText(
      "¥2,250.00",
    );
    await expect(page.getByTestId("split-window-threshold")).toContainText(
      "¥2,000.00",
    );
    const excessBadge = page.getByTestId("split-window-excess-badge");
    await expect(excessBadge).toBeVisible();
    await expect(excessBadge).toHaveText("超出 ¥250.00");
    await expect(chart.locator('[data-is-target="true"]')).toHaveCount(1);
    expect(
      await chart.locator('[data-is-target="false"]').count(),
    ).toBeGreaterThanOrEqual(1);

    expect(pageErrors).toEqual([]);
  });
});
