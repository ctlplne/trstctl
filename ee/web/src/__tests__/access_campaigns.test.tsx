// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AccessCampaigns } from "../pages/AccessCampaigns";
import { accessCampaignApi } from "../lib/accessCampaignApi";

vi.mock("../lib/accessCampaignApi", () => ({
  accessCampaignApi: {
    queue: vi.fn(),
    decide: vi.fn(),
  },
}));

const api = vi.mocked(accessCampaignApi);
const row = (id: string, name: string) => ({
  item_id: id,
  round_id: "r1",
  access_ref: `member:${name}`,
  kind: "person",
  display_name: name,
  resource: "this organization",
  entitlement: "member, roles: viewer",
  risk: "low" as const,
  facts: ["no sign-in recorded"],
  change: "new",
  reviewer_rule: "named reviewer",
  campaign_name: "Payments quarterly",
  ends_at: "2027-01-14T00:00:00Z",
});
const page = () =>
  render(
    <MemoryRouter>
      <AccessCampaigns />
    </MemoryRouter>,
  );

describe("the page for recurring access reviews", () => {
  beforeEach(() => vi.resetAllMocks());

  it("says why it is refused without a license", async () => {
    api.queue.mockRejectedValue(new Error(JSON.stringify({ detail: "Recurring access reviews need an Enterprise license." })));
    page();
    expect(await screen.findByText("Recurring access reviews need an Enterprise license.")).toBeVisible();
  });

  it("keeps every row at once, changes one, and records them in one request", async () => {
    api.queue.mockResolvedValue({ items: [row("a", "alice"), row("b", "bob")], exceptions: [] });
    api.decide.mockResolvedValue({ decided: ["a", "b"], refused: [] });
    const user = userEvent.setup();
    page();
    await user.click(await screen.findByRole("button", { name: "Set all open rows to keep" }));
    await user.selectOptions(screen.getByLabelText("Decision for bob"), "withdraw");
    await user.type(screen.getByLabelText("Reason for bob"), "left");
    await user.click(screen.getByRole("button", { name: "Record decisions" }));
    expect(await screen.findByText("2 decisions recorded.")).toBeVisible();
    expect(api.decide).toHaveBeenCalledWith("r1", [
      { item_id: "a", decision: "keep", reason: undefined },
      { item_id: "b", decision: "withdraw", reason: "left" },
    ]);
  });
});
