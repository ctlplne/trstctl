// SPDX-License-Identifier: BUSL-1.1
//
// The one place that decides which console is built. Vite, Vitest, Storybook,
// ESLint, the type check and the message tools ask here, so that no two of them
// can disagree about whether the paid screens are part of the console.
//
// The paid screens live in ee/web/src. A checkout without that folder builds the
// Core console from the empty twin of its one export. TRSTCTL_CONSOLE_EDITION=core
// builds the Core console while the folder is still there.

import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const webRoot = path.dirname(fileURLToPath(import.meta.url));
export const repoRoot = path.resolve(webRoot, "..");
export const coreSourceRoot = path.join(webRoot, "src");
export const paidSourceRoot = path.join(repoRoot, "ee", "web", "src");
/** The specifier under which Core code imports what the paid console adds. */
export const paidConsoleModule = "@paid-console";

export function consoleEdition(env = process.env, root = paidSourceRoot) {
  const wanted = env.TRSTCTL_CONSOLE_EDITION ?? "";
  if (wanted !== "" && wanted !== "core" && wanted !== "official") {
    throw new Error(`TRSTCTL_CONSOLE_EDITION must be "core", "official" or unset, not ${JSON.stringify(wanted)}`);
  }
  const present = existsSync(root);
  if (wanted === "official" && !present) throw new Error("TRSTCTL_CONSOLE_EDITION=official needs the folder ee/web/src");
  return wanted === "core" || !present ? "core" : "official";
}

/** The source folders that are part of the console being built. */
export function sourceRoots(edition = consoleEdition()) {
  return edition === "official" ? [coreSourceRoot, paidSourceRoot] : [coreSourceRoot];
}

export function seamEntry(edition = consoleEdition()) {
  return edition === "official" ? path.join(paidSourceRoot, "index.ts") : path.join(coreSourceRoot, "edition", "core.ts");
}

/** The TypeScript project of the console being built. */
export function tsconfigFile({ build = false, edition = consoleEdition() } = {}) {
  const name = ["tsconfig", build ? "build" : "", edition === "core" ? "core" : "", "json"].filter(Boolean).join(".");
  return path.join(webRoot, name);
}

/** The message catalog source of one console source folder. */
export function messagesFile(sourceRoot) {
  return path.join(sourceRoot, "i18n", "messages.ts");
}

export const isPaidSource = (file) => file.startsWith(paidSourceRoot + path.sep);

/**
 * Paid screens sit outside web/, where no node_modules folder is above them. A
 * bare import from there resolves as if it came from the console's own entry.
 */
export function resolvePaidDependencies() {
  return {
    name: "resolve-paid-console-dependencies",
    enforce: "pre",
    async resolveId(source, importer) {
      const bare = !/^(\.|\/|\0|@\/|virtual:)/.test(source) && source !== paidConsoleModule;
      if (!bare || !importer || !isPaidSource(path.resolve(importer))) return null;
      return this.resolve(source, path.join(coreSourceRoot, "main.tsx"), { skipSelf: true });
    },
  };
}

/** Tailwind looks for class names below web/ only; name the paid screens too. */
export function scanPaidStyles(edition = consoleEdition()) {
  const stylesheet = path.join(coreSourceRoot, "index.css");
  return {
    name: "scan-paid-console-styles",
    enforce: "pre",
    transform(code, id) {
      if (edition !== "official" || id.split("?")[0] !== stylesheet) return null;
      const folder = path.relative(coreSourceRoot, paidSourceRoot).split(path.sep).join("/");
      return { code: `${code}\n@source "${folder}";\n`, map: null };
    },
  };
}

export const consoleAliases = (edition = consoleEdition()) => ({
  "@": coreSourceRoot,
  [paidConsoleModule]: seamEntry(edition),
});
