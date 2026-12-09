import { defineConfig } from "@playwright/test";

// The claim consumes the only setup link. Each run owns one fresh installation.
export default defineConfig({
  testDir: ".",
  testMatch: "first-admin.journey.ts",
  workers: 1,
  retries: 0,
  timeout: 180_000,
  reporter: "list",
  use: { trace: "off", screenshot: "off", video: "off" },
});
