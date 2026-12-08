import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const steps = [
  "api:check",
  "typecheck",
  "lint",
  "test",
  "build",
  "security:scan",
];

const isWin = process.platform === "win32";
const pnpmCmd = isWin ? "pnpm.cmd" : "pnpm";

for (const step of steps) {
  console.log(`\n=== [check] Running: pnpm run ${step} ===`);
  const result = spawnSync(pnpmCmd, ["run", step], {
    cwd: rootDir,
    stdio: "inherit",
    shell: isWin,
  });
  if (result.status !== 0) {
    console.error(
      `\n[check] Failed at step: ${step} (exit code ${result.status ?? 1})`,
    );
    process.exit(result.status ?? 1);
  }
}

console.log("\n=== [check] All frontend gates passed! ===");
