// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { describe, expect, it } from "vitest";
import { messages } from "@/i18n/messages";
import { paidConsole } from "..";

// The menu renders before the paid catalog loads, so a paid menu label that is
// not a Core sentence breaks every page that shows the menu.
describe("the paid menu entries", () => {
  it("are labelled by Core sentences", () => {
    expect(paidConsole.navigation.length).toBeGreaterThan(0);
    for (const entry of paidConsole.navigation) expect(Object.keys(messages)).toContain(entry.item.labelKey);
  });
});
