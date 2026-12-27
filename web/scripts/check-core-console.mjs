#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
//
// Builds the Core console into a throwaway folder and fails when the result
// holds anything from ee/: a source file in a chunk or asset, a sentence of the
// paid screens, a source map, or a file whose origin the build did not report.

import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { coreSourceRoot, messagesFile, paidSourceRoot, webRoot } from "../edition.mjs";
import { catalogEntriesOf } from "./catalog-keys.mjs";

const fromPaidTree = (source) => source === "ee" || source.startsWith("ee/") || source.includes("/ee/web/");

/** The sentences that only the paid screens have: their IDs, and their longer texts. */
export function paidSentences(paid, core) {
  const coreText = core.map(({ value }) => value).join("\n");
  return [...paid.map(({ key }) => key), ...paid.map(({ value }) => value).filter((value) => value.length >= 24 && !coreText.includes(value))];
}

export function findPaidContent(report, dist, sentences) {
  const problems = [];
  if (report.edition !== "core") problems.push(`the build report is for the ${report.edition} console`);
  for (const source of report.styleSources) problems.push(`styles were generated from ${source}`);
  for (const [output, sources] of Object.entries(report.outputs)) {
    for (const source of sources.filter(fromPaidTree)) problems.push(`${output} was built from ${source}`);
  }
  const files = readdirSync(dist, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile())
    .map((entry) => path.join(entry.parentPath, entry.name));
  for (const file of files) {
    const name = path.relative(dist, file).split(path.sep).join("/");
    if (!(name in report.outputs)) problems.push(`${name} is in the result, but the build did not report where it came from`);
    if (name.endsWith(".map")) problems.push(`${name}: the console ships no source maps`);
    const text = readFileSync(file, "utf8");
    if (text.includes("sourceMappingURL=")) problems.push(`${name} points at a source map`);
    for (const sentence of sentences.filter((candidate) => text.includes(candidate)))
      problems.push(`${name} holds the paid sentence ${JSON.stringify(sentence)}`);
  }
  return problems;
}

function main() {
  const work = mkdtempSync(path.join(tmpdir(), "trstctl-core-console-"));
  try {
    const dist = path.join(work, "dist");
    const reportFile = path.join(work, "report.json");
    const vite = path.join(webRoot, "node_modules", "vite", "bin", "vite.js");
    const env = { ...process.env, TRSTCTL_CONSOLE_EDITION: "core", TRSTCTL_CONSOLE_OUT: dist, TRSTCTL_CONSOLE_REPORT: reportFile };
    const built = spawnSync(process.execPath, [vite, "build", "--outDir", dist, "--emptyOutDir"], { cwd: webRoot, env, stdio: "inherit" });
    if (built.status !== 0) return built.status ?? 1;
    const paid = existsSync(paidSourceRoot) ? catalogEntriesOf(messagesFile(paidSourceRoot)) : [];
    const sentences = paidSentences(paid, catalogEntriesOf(messagesFile(coreSourceRoot)));
    const problems = findPaidContent(JSON.parse(readFileSync(reportFile, "utf8")), dist, sentences);
    for (const problem of problems) console.error(problem);
    if (problems.length === 0) console.log(`OK: the Core console holds nothing from ee/ (${sentences.length} paid sentences looked for).`);
    return problems.length === 0 ? 0 : 1;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main();
}
