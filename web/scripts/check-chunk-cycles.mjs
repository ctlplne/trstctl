// SPDX-License-Identifier: BUSL-1.1
//
// Refuses a built console in which the start file takes part in an import cycle.
// A file of such a cycle runs before the start file has made what it exports, so
// a page that uses it crashes, and only in the built console: tests and the
// development server load modules one by one.

import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** staticImports lists the files that a built file loads before it runs. */
export function staticImports(source) {
  return [...source.matchAll(/(?:^|[;}\n])import(?:[^"'();]*?from)?"\.\/([^"]+\.js)"/g)].map((match) => match[1]);
}

/** startCycle returns the files of the start file's import cycle, or an empty list. */
export function startCycle(files, start) {
  const reach = (from) => {
    const seen = new Set();
    const open = [...(files.get(from) ?? [])];
    while (open.length > 0) {
      const next = open.pop();
      if (seen.has(next)) continue;
      seen.add(next);
      open.push(...(files.get(next) ?? []));
    }
    return seen;
  };
  const fromStart = reach(start);
  return fromStart.has(start) ? [...fromStart].filter((name) => name === start || reach(name).has(start)).sort() : [];
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const dist = process.argv[2] ?? fileURLToPath(new URL("../../internal/webui/dist", import.meta.url));
  const start = /src="[^"]*\/(index-[^"]+\.js)"/.exec(readFileSync(path.join(dist, "index.html"), "utf8"))?.[1];
  if (!start) throw new Error("the page names no start file");
  const assets = path.join(dist, "assets");
  const files = new Map(
    readdirSync(assets)
      .filter((name) => name.endsWith(".js"))
      .map((name) => [name, staticImports(readFileSync(path.join(assets, name), "utf8"))]),
  );
  const cycle = startCycle(files, start);
  if (cycle.length > 0) {
    console.error(`The start file is part of an import cycle: ${cycle.join(", ")}`);
    console.error("A component that the frame needs lies in a file of the pages. Give it a group of its own in vite.config.ts.");
    process.exit(1);
  }
  console.log(`OK: no import cycle around the start file (${files.size} files read).`);
}
