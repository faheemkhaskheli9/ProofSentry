import { defineConfig, devices } from "@playwright/test";

// Runs against a full stack that is already up, for example `docker compose up`.
export default defineConfig({
  testDir: "e2e",
  timeout: 60_000,
  expect: { timeout: 35_000 },
  workers: 1,
  forbidOnly: true,
  reporter: "list",
  use: { baseURL: process.env.E2E_BASE_URL ?? "http://localhost:8080", trace: "retain-on-failure" },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] } },
    { name: "phone", use: { ...devices["Pixel 7"] }, grep: /@phone/ },
  ],
});
