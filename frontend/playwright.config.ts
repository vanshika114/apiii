import { defineConfig } from "@playwright/test";

/**
 * Browser-level smoke tests for API Sentinel.
 *
 * Prerequisites (must be running before `npx playwright test`):
 *   backend : uvicorn app.main:app --port 8000   (cwd: backend/)
 *   lab     : uvicorn app.lab.app:app --port 8001 (cwd: backend/)
 *   frontend: npm run dev                        (cwd: frontend/)
 *
 * Uses the system Chrome channel so no browser download is required.
 */
export default defineConfig({
  testDir: "./e2e",
  timeout: 120_000,
  retries: 0,
  workers: 1,
  reporter: [["list"]],
  use: {
    baseURL: "http://localhost:5173",
    channel: "chrome",
    headless: true,
  },
});
