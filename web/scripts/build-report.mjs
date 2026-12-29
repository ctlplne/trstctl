// SPDX-License-Identifier: BUSL-1.1
//
// Which source files went into which file of the built console. The report stays
// in web/.build-report and never ships; check-core-console.mjs reads it.

import { mkdirSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { repoRoot, webRoot } from "../edition.mjs";

const relative = (file) => path.relative(repoRoot, file).split(path.sep).join("/");

function filesBelow(folder) {
  return readdirSync(folder, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile())
    .map((entry) => path.join(entry.parentPath, entry.name));
}

export function buildReport({ edition, reportFile = path.join(webRoot, ".build-report", `${edition}.json`), styleSources }) {
  return {
    name: "console-build-report",
    apply: "build",
    // After the plugin that writes index.html, so that the report names it too.
    writeBundle(_options, bundle) {
      const outputs = {};
      for (const item of Object.values(bundle)) {
        const sources = item.type === "chunk" ? Object.keys(item.modules) : (item.originalFileNames ?? []).map((name) => path.resolve(webRoot, name));
        outputs[item.fileName] = sources.map((source) => (source.startsWith("\0") ? source.slice(1) : relative(source.split("?")[0]))).sort();
      }
      const copied = this.environment.config.publicDir;
      for (const file of copied ? filesBelow(copied) : []) outputs[path.relative(copied, file)] = [relative(file)];
      mkdirSync(path.dirname(reportFile), { recursive: true });
      writeFileSync(reportFile, `${JSON.stringify({ edition, styleSources: styleSources.map(relative), outputs }, null, 2)}\n`);
    },
  };
}
