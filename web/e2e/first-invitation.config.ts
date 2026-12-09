import { defineConfig } from "@playwright/test";
import firstRun from "./first-run.config";

export default defineConfig({ ...firstRun, testMatch: "first-invitation.journey.ts" });
