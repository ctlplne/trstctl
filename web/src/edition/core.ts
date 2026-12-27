// SPDX-License-Identifier: BUSL-1.1
//
// The empty twin of ee/web/src/index.ts, used when the console is built without
// the paid screens.

import type { PaidConsole } from "@/edition/types";

export const paidConsole: PaidConsole = {
  routes: [],
  navigation: [],
  panels: {},
  messages: () => Promise.resolve({ keys: [], values: [] }),
};

export const paidMessageSources = {};
