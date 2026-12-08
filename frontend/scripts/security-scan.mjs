import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const distDir = path.join(rootDir, "dist");
const srcDir = path.join(rootDir, "src");
const indexHtmlPath = path.join(rootDir, "index.html");
const tokensCssPath = path.join(rootDir, "src", "styles", "tokens.css");
const generatedSchemaPath = path.join(
  rootDir,
  "src",
  "api",
  "generated",
  "schema.d.ts",
);

const SECRET_RULES = [
  { name: "sk- token prefix", regex: /(?<![a-zA-Z0-9_-])sk-[a-zA-Z0-9]/ },
  { name: "Bearer ", regex: /Bearer / },
  { name: "DEEPSEEK_API_KEY", regex: /DEEPSEEK_API_KEY/ },
  { name: "AUDITGUARD_LLM_API_KEY", regex: /AUDITGUARD_LLM_API_KEY/ },
];

const CDN_PATTERNS = [
  "fonts.googleapis.com",
  "fonts.gstatic.com",
  "cdn.jsdelivr.net",
  "unpkg.com",
];

const EXTERNAL_URL_RULES = [
  { name: "external URL (http:// or https://)", regex: /https?:\/\//i },
];

const MONEY_FORBIDDEN_PATTERNS = ["Number(", "parseFloat("];

function walkFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(fullPath));
    } else if (entry.isFile()) {
      results.push(fullPath);
    }
  }
  return results;
}

function scanSubstrings(filePath, patterns, label) {
  const content = fs.readFileSync(filePath, "utf8");
  const hits = [];
  for (const pattern of patterns) {
    if (content.includes(pattern)) {
      hits.push({
        label,
        file: path.relative(rootDir, filePath),
        pattern,
      });
    }
  }
  return hits;
}

function scanRegexRules(filePath, rules, label) {
  const content = fs.readFileSync(filePath, "utf8");
  const hits = [];
  for (const rule of rules) {
    if (rule.regex.test(content)) {
      hits.push({
        label,
        file: path.relative(rootDir, filePath),
        pattern: rule.name,
      });
    }
  }
  return hits;
}

const failures = [];

if (!fs.existsSync(distDir)) {
  console.error(
    '[security:scan] dist/ directory does not exist. Run "pnpm build" first.',
  );
  process.exit(1);
}

const distFiles = walkFiles(distDir);
if (distFiles.length === 0) {
  console.error("[security:scan] dist/ directory is empty.");
  process.exit(1);
}

for (const file of distFiles) {
  failures.push(...scanRegexRules(file, SECRET_RULES, "secret"));
  failures.push(...scanSubstrings(file, CDN_PATTERNS, "external-cdn"));
}

if (!fs.existsSync(indexHtmlPath)) {
  console.error("[security:scan] Missing index.html");
  process.exit(1);
}
failures.push(...scanSubstrings(indexHtmlPath, CDN_PATTERNS, "external-cdn"));
failures.push(
  ...scanRegexRules(indexHtmlPath, EXTERNAL_URL_RULES, "external-url"),
);

if (!fs.existsSync(tokensCssPath)) {
  console.error("[security:scan] Missing src/styles/tokens.css");
  process.exit(1);
}
failures.push(...scanSubstrings(tokensCssPath, CDN_PATTERNS, "external-cdn"));
failures.push(
  ...scanRegexRules(tokensCssPath, EXTERNAL_URL_RULES, "external-url"),
);

if (!fs.existsSync(srcDir)) {
  console.error("[security:scan] Missing src/ directory");
  process.exit(1);
}
const srcFiles = walkFiles(srcDir).filter((filePath) => {
  if (path.resolve(filePath) === path.resolve(generatedSchemaPath)) {
    return false;
  }
  return filePath.endsWith(".ts") || filePath.endsWith(".tsx");
});
if (srcFiles.length === 0) {
  console.error("[security:scan] No TypeScript source files found in src/");
  process.exit(1);
}
for (const file of srcFiles) {
  failures.push(
    ...scanSubstrings(file, MONEY_FORBIDDEN_PATTERNS, "money-float"),
  );
}

if (failures.length > 0) {
  console.error("[security:scan] Security scan failed with forbidden matches:");
  for (const hit of failures) {
    console.error(`  - [${hit.label}] ${hit.file}: matched "${hit.pattern}"`);
  }
  process.exit(1);
}

console.log(
  `[security:scan] OK: scanned ${distFiles.length} dist files, index.html, src/styles/tokens.css, and ${srcFiles.length} src TS/TSX files with 0 violations.`,
);
