// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { describe, expect, it } from "vitest";
import { formatMessage } from "@/i18n/I18nProvider";

describe("the paid screens' catalog", () => {
  it("formats its arguments in the running console", () => {
    expect(formatMessage("provider.assurance.auditStream", { name: "soc", count: 3 })).toBe("Audit stream soc: 3 events sourced from this customer's lane.");
  });
});
