// SPDX-License-Identifier: BUSL-1.1

import { existsSync } from "node:fs";
import path from "node:path";
import { coreSourceRoot, paidSourceRoot } from "../../edition.mjs";

/** The folders below web/src that a source guard reads, each with its counterpart among the paid screens. */
export function sourceFolders(below = ""): string[] {
  return [coreSourceRoot, paidSourceRoot].map((root) => path.join(root, below)).filter((folder) => existsSync(folder));
}
