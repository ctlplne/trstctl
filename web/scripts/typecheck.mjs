#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
//
// Type-checks the console that is being built: the two consoles are two
// TypeScript projects, because the seam resolves to another file in each.
// --build leaves out tests, as the production build does.

import { spawnSync } from "node:child_process";
import path from "node:path";
import { tsconfigFile, webRoot } from "../edition.mjs";

const project = tsconfigFile({ build: process.argv.includes("--build") });
const tsc = path.join(webRoot, "node_modules", "typescript", "bin", "tsc");
const result = spawnSync(process.execPath, [tsc, "-p", project, "--noEmit"], { cwd: webRoot, stdio: "inherit" });
process.exit(result.status ?? 1);
