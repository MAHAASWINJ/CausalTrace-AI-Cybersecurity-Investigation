import { defineConfig, devices } from "@playwright/test";

const BASE = process.env.E2E_BASE_URL ?? "http://localhost:5173";

export default defineConfig({
  testDir: "./e2e",
  timeout: 180_000,
  expect: { timeout: 30_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: BASE,
    // PW_TRACE=on records a step-by-step trace (screenshots + DOM + network) for every run
    trace: process.env.PW_TRACE === "on" ? "on" : "retain-on-failure",
    screenshot: process.env.PW_TRACE === "on" ? "on" : "only-on-failure",
    video: process.env.PW_TRACE === "on" ? "on" : "off",
    viewport: { width: 1600, height: 1000 },
    colorScheme: "dark",
    // PW_SLOWMO=<ms> slows every action down so a headed run can be watched live
    launchOptions: { slowMo: Number(process.env.PW_SLOWMO ?? 0) },
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1600, height: 1000 } } }],
  // In CI the servers are started here; locally already-running servers are reused.
  webServer: process.env.E2E_NO_SERVER ? undefined : [
    {
      command: process.env.E2E_API_CMD ?? "python -m uvicorn app.main:app --host 127.0.0.1 --port 8000",
      cwd: "../backend",
      url: "http://127.0.0.1:8000/health",
      reuseExistingServer: true,
      timeout: 120_000,
    },
    {
      command: "npx vite --port 5173 --strictPort",
      url: BASE,
      reuseExistingServer: true,
      timeout: 120_000,
    },
  ],
});
