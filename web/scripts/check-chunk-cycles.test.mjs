// SPDX-License-Identifier: BUSL-1.1

import assert from "node:assert/strict";
import test from "node:test";
import { startCycle, staticImports } from "./check-chunk-cycles.mjs";

test("reads what a built file loads first, and not what it loads later", () => {
  const source = 'import{r as e}from"./runtime-1.js";import"./side-2.js";const a=()=>import("./late-3.js");export{a};';
  assert.deepEqual(staticImports(source), ["runtime-1.js", "side-2.js"]);
});

test("names the cycle of the start file and ignores others", () => {
  const files = new Map([
    ["index.js", ["support.js", "icons.js"]],
    ["support.js", ["api.js"]],
    ["api.js", ["index.js"]],
    ["icons.js", []],
  ]);
  assert.deepEqual(startCycle(files, "index.js"), ["api.js", "index.js", "support.js"]);
  files.set("api.js", ["icons.js"]);
  files.set("late-a.js", ["late-b.js"]);
  files.set("late-b.js", ["late-a.js", "index.js"]);
  assert.deepEqual(startCycle(files, "index.js"), []);
});
