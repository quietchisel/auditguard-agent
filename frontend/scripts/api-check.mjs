import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const openapiPath = path.join(rootDir, "openapi.json");
const schemaPath = path.join(rootDir, "src", "api", "generated", "schema.d.ts");

function normalizeLineEndings(text) {
  return text.replace(/\r\n/g, "\n");
}

function runCheck() {
  if (!fs.existsSync(openapiPath)) {
    console.error(`[api:check] Missing OpenAPI spec: ${openapiPath}`);
    process.exitCode = 1;
    return;
  }

  if (!fs.existsSync(schemaPath)) {
    console.error(
      `[api:check] Missing generated schema: ${schemaPath}. Run "pnpm api:gen".`,
    );
    process.exitCode = 1;
    return;
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "auditguard-openapi-"));
  const tempOutputPath = path.join(tempDir, "schema.d.ts");

  try {
    const cliPath = path.join(
      rootDir,
      "node_modules",
      "openapi-typescript",
      "bin",
      "cli.js",
    );

    const result = spawnSync(
      process.execPath,
      [cliPath, openapiPath, "-o", tempOutputPath],
      {
        cwd: rootDir,
        encoding: "utf8",
      },
    );

    if (result.status !== 0) {
      console.error("[api:check] openapi-typescript failed:");
      if (result.stderr) console.error(result.stderr);
      if (result.stdout) console.error(result.stdout);
      process.exitCode = result.status ?? 1;
      return;
    }

    const expectedText = normalizeLineEndings(
      fs.readFileSync(tempOutputPath, "utf8"),
    );
    const actualText = normalizeLineEndings(
      fs.readFileSync(schemaPath, "utf8"),
    );

    if (expectedText !== actualText) {
      console.error(
        '[api:check] Drift detected: src/api/generated/schema.d.ts does not match openapi.json. Run "pnpm api:gen".',
      );
      process.exitCode = 1;
      return;
    }

    console.log(
      "[api:check] OK: src/api/generated/schema.d.ts matches openapi.json (LF-normalized).",
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}

runCheck();
