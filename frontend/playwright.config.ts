import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, devices } from "@playwright/test";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const E2E_BACKEND_PORT = 18000;
const E2E_FRONTEND_PORT = 15173;
const E2E_BACKEND_URL = `http://127.0.0.1:${E2E_BACKEND_PORT}`;
const E2E_FRONTEND_URL = `http://127.0.0.1:${E2E_FRONTEND_PORT}`;

const e2eTempDir = path.join(os.tmpdir(), "auditguard-playwright-e2e");
fs.mkdirSync(e2eTempDir, { recursive: true });

const e2eLogPath = path.join(e2eTempDir, "audit.jsonl");
const e2eDbPath = path.join(e2eTempDir, "workbench.db");

const venvPython =
  process.platform === "win32"
    ? path.join(repoRoot, ".venv", "Scripts", "python.exe")
    : path.join(repoRoot, ".venv", "bin", "python");

const backendCommand = `"${venvPython}" -m auditguard.web --host 127.0.0.1 --port ${E2E_BACKEND_PORT} --log-path "${e2eLogPath}" --db-path "${e2eDbPath}" --log-level warning`;
const frontendCommand = `pnpm exec vite --host 127.0.0.1 --port ${E2E_FRONTEND_PORT} --strictPort --bypass-lock`;

// P1-4: 清理临时目录，避免跨轮污染
if (!process.env.TEST_WORKER_INDEX) {
  for (const name of [
    "audit.jsonl",
    "workbench.db",
    "workbench.db-wal",
    "workbench.db-shm",
    ".workbench.lock",
  ]) {
    try {
      fs.rmSync(path.join(e2eTempDir, name), { force: true });
    } catch {
      // ignore
    }
  }
}

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  workers: 1,
  reporter: "list",
  timeout: 30_000,
  use: {
    baseURL: E2E_FRONTEND_URL,
    headless: true,
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: [
    {
      command: backendCommand,
      cwd: repoRoot,
      url: `${E2E_BACKEND_URL}/api/v1/system/status`,
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command: frontendCommand,
      cwd: __dirname,
      url: `${E2E_FRONTEND_URL}/playground`,
      reuseExistingServer: false,
      timeout: 30_000,
      env: {
        ...process.env,
        VITE_API_PROXY_TARGET: E2E_BACKEND_URL,
      },
    },
  ],
});
