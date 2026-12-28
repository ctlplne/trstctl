// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { PolicyFleet } from "../pages/PolicyFleet";
import { policyFleetApi } from "../lib/policyFleetApi";

vi.mock("../lib/policyFleetApi", () => ({
  policyFleetApi: {
    releases: vi.fn(),
    sites: vi.fn(),
    rollouts: vi.fn(),
    installations: vi.fn(),
    centers: vi.fn(),
    exemptions: vi.fn(),
    preview: vi.fn(),
    apply: vi.fn(),
    leaveOut: vi.fn(),
  },
}));

const api = vi.mocked(policyFleetApi);
const page = () =>
  render(
    <MemoryRouter>
      <PolicyFleet />
    </MemoryRouter>,
  );
const site = {
  id: "s1",
  name: "berlin",
  asked_action: "follow",
  follows: 0,
  state: "not_heard_from",
  why: "Nothing has been heard from it.",
  drift: [],
  exemptions: [],
  failed_objects: [],
};

describe("the central policy page", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    api.releases.mockResolvedValue({ items: [] });
    api.sites.mockResolvedValue({ items: [site] });
    api.rollouts.mockResolvedValue({ items: [{ id: "r", release_id: "x", stages: [["s1"]], open_stages: 1, state: "running" }] });
    api.installations.mockResolvedValue({ items: [] });
    api.exemptions.mockResolvedValue({ items: [] });
  });

  it("says why it is refused without a license", async () => {
    api.releases.mockRejectedValue(new Error(JSON.stringify({ detail: "Central policy needs an Enterprise license." })));
    page();
    expect(await screen.findByText("Central policy needs an Enterprise license.")).toBeVisible();
  });

  it("says why a site does not follow and leaves it out with a reason", async () => {
    page();
    const user = userEvent.setup();
    expect(await screen.findByText("Not heard from. Nothing has been heard from it.")).toBeVisible();
    await user.type(screen.getByLabelText("Why (release x)"), "offline");
    await user.click(screen.getByRole("button", { name: "Leave out berlin" }));
    expect(api.leaveOut).toHaveBeenCalledWith("r", "s1", "offline");
  });

  it("previews a release, keeps a local setting with an exemption and applies", async () => {
    api.centers.mockResolvedValue({
      items: [
        {
          id: "c",
          name: "Security office",
          key_fingerprint: "AAAA",
          kinds: ["profiles"],
          offer_action: "follow" as const,
          offer_release: 1,
          offer_name: "web rules",
          state: "offered",
          follows: 0,
          items: [],
          drift: [],
          not_restored: [],
        },
      ],
    });
    api.preview.mockResolvedValue({
      action: "follow",
      release_name: "web rules",
      plan: { plan_digest: "d1", items: [{ kind: "profile", key: "web", action: "update", approvals: [] }] },
      conflicts: [{ kind: "profile", key: "web", why: "This installation holds something else here." }],
      exempted: [],
      not_restored: [],
    });
    page();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Centers this installation follows" }));
    const center = await screen.findByRole("region", { name: "Security office" });
    await user.click(within(center).getByRole("button", { name: "Preview" }));
    expect(await screen.findByText("This installation holds something else here.")).toBeVisible();
    await user.click(screen.getByRole("checkbox", { name: "Keep the local setting of profile web" }));
    await user.type(screen.getByLabelText("Accountable person (profile web)"), "Dana");
    await user.click(screen.getByRole("button", { name: "Apply" }));
    expect(api.apply).toHaveBeenCalledWith("c", "d1", [expect.objectContaining({ kind: "profile", key: "web", accountable_owner: "Dana" })], []);
  });
});
