import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";

const DEFAULT_API_PROXY_TARGET = "http://127.0.0.1:8000";
const ALLOWED_LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost"]);

function resolveLoopbackProxyTarget(rawTarget: string | undefined): string {
  const candidate = rawTarget?.trim() || DEFAULT_API_PROXY_TARGET;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(
      `Invalid VITE_API_PROXY_TARGET "${candidate}": must be a valid loopback HTTP URL.`,
    );
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `Invalid VITE_API_PROXY_TARGET protocol "${parsed.protocol}": only http/https allowed.`,
    );
  }

  if (!ALLOWED_LOOPBACK_HOSTS.has(parsed.hostname)) {
    throw new Error(
      `Rejected non-loopback VITE_API_PROXY_TARGET host "${parsed.hostname}": only 127.0.0.1 or localhost is permitted.`,
    );
  }

  return parsed.origin;
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "VITE_");
  const apiProxyTarget = resolveLoopbackProxyTarget(env.VITE_API_PROXY_TARGET);

  return {
    plugins: [react(), tailwindcss()],
    server: {
      host: "127.0.0.1",
      port: 5173,
      strictPort: true,
      proxy: {
        "/api": {
          target: apiProxyTarget,
          changeOrigin: true,
        },
      },
    },
  };
});
