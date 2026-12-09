import { expect, test } from "@playwright/test";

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

    // Submit audit and verify HTTP 200
    const auditResponsePromise = page.waitForResponse(
      (res) =>
        res.url().includes("/api/v1/claims/audit") &&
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
        res.url().includes("/api/v1/claims/audit") &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-audit-btn").click();
    const fs01Response = await fs01ResponsePromise;
    expect(fs01Response.status()).toBe(200);

    const fs01Payload = (await fs01Response.json()) as {
      trace: { llm_called: boolean };
    };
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
        res.url().includes("/api/v1/claims/audit") &&
        res.request().method() === "POST",
    );
    await page.getByTestId("submit-audit-btn").click();
    const fs03Response = await fs03ResponsePromise;
    expect(fs03Response.status()).toBe(200);

    const fs03Payload = (await fs03Response.json()) as {
      trace: { llm_called: boolean };
    };
    expect(fs03Payload.trace.llm_called).toBe(false);

    await expect(page.getByTestId("llm-skipped-badge")).toBeVisible();
    expect(pageErrors).toEqual([]);
  });
});
