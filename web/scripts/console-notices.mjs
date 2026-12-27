// SPDX-License-Identifier: BUSL-1.1
//
// The packages that the built console holds, with their license texts. The file is part
// of the build: the console serves it, and tools/notices copies it into every archive,
// package and image, none of which needs an npm install for that.

import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";

export const noticesFile = "third-party-notices.json";

const legalFile = /^(licen[cs]e|copying|notice|ofl|patents)([.-].*)?$/i;

/** The package that a file belongs to: the folder right below the last node_modules on its way. */
function packageOf(file) {
  const parts = file.split(path.sep);
  const top = parts.lastIndexOf("node_modules") + 1;
  if (top === 0) return null;
  const folder = parts.slice(0, top + (parts[top].startsWith("@") ? 2 : 1)).join(path.sep);
  const { name, version, license } = JSON.parse(readFileSync(path.join(folder, "package.json"), "utf8"));
  return { folder, name, version, license };
}

function textsOf({ folder, name, license }) {
  const texts = {};
  for (const entry of readdirSync(folder, { withFileTypes: true })) {
    if (entry.isFile() && legalFile.test(entry.name)) texts[entry.name] = readFileSync(path.join(folder, entry.name), "utf8");
  }
  if (Object.keys(texts).length === 0) {
    if (typeof license !== "string") throw new Error(`${name} is in the console and has no license file and names none`);
    texts["package.json"] = `License stated by the package: ${license}\n`;
  }
  return texts;
}

/** The files of the bundle that come from somewhere, without the marks that the bundler adds to their names. */
function sourcesOf(bundle, root) {
  return Object.values(bundle).flatMap((item) => {
    const names = item.type === "chunk" ? Object.keys(item.modules) : (item.originalFileNames ?? []).map((name) => path.resolve(root, name));
    return names.filter((name) => !name.startsWith("\0")).map((name) => name.split("?")[0]);
  });
}

export function consoleNotices(root) {
  return {
    name: "console-notices",
    apply: "build",
    generateBundle(_options, bundle) {
      const sources = sourcesOf(bundle, root);
      // The style sheet starts from Tailwind's own and carries no module of it.
      if (Object.keys(bundle).some((name) => name.endsWith(".css"))) sources.push(path.join(root, "node_modules/tailwindcss/index.css"));
      const packages = new Map();
      for (const source of sources) {
        const found = packageOf(source);
        if (found) packages.set(`${found.name}@${found.version}`, found);
      }
      if (![...packages.values()].some(({ name }) => name === "react-dom")) this.error("the bundle names no package, so its notices would be empty");
      const listed = [...packages.keys()].sort().map((key) => {
        const { name, version } = packages.get(key);
        return { name, version, texts: textsOf(packages.get(key)) };
      });
      this.emitFile({ type: "asset", fileName: noticesFile, source: `${JSON.stringify(listed, null, 1)}\n` });
    },
  };
}
