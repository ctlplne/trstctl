import { defineConfig } from "@playwright/test";
import firstRun from "./first-run.config";

// The resident authenticator is supplied by Chromium’s DevTools protocol.
export default defineConfig({ ...firstRun, testMatch: "first-passkey.journey.ts" });
