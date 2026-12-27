#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
//
// ESLint takes no file above its working folder, so the paid screens are linted
// from ee/web with the same configuration and the same limit of zero warnings.

import { spawnSync } from "node:child_process";
import path from "node:path";
import { consoleEdition, paidSourceRoot, webRoot } from "../edition.mjs";

if (consoleEdition() === "official") {
  const eslint = path.join(webRoot, "node_modules", "eslint", "bin", "eslint.js");
  const args = [eslint, "--config", path.join(webRoot, "eslint.config.js"), "--max-warnings=0", "src", ...process.argv.slice(2)];
  const result = spawnSync(process.execPath, args, { cwd: path.dirname(paidSourceRoot), stdio: "inherit" });
  process.exit(result.status ?? 1);
}
