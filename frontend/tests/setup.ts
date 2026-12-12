import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(() => {
  cleanup();
  try {
    window.localStorage.removeItem("auditguard.view_mode");
  } catch {
    // Ignore storage errors in tests that stub throwing localStorage
  }
});
