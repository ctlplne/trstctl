// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { Estate } from "../pages/Estate";
import { estateApi } from "../lib/estateApi";

vi.mock("../lib/estateApi", () => ({
  estateApi: {
    picture: vi.fn(),
    items: vi.fn(),
    conflicts: vi.fn(),
    decide: vi.fn(),
    installations: vi.fn(),
    shares: vi.fn(),
    preview: vi.fn(),
    register: vi.fn(),
    confirm: vi.fn(),
  },
}));

const api = vi.mocked(estateApi);
const page = () =>
  render(
    <MemoryRouter>
      <Estate />
    </MemoryRouter>,
  );

describe("the page for several installations", () => {
  beforeEach(() => vi.resetAllMocks());

  it("says why it is refused without a license", async () => {
    const refusal = new Error(
      JSON.stringify({
        detail: "One CBOM across several installations needs an Enterprise license.",
      }),
    );
    api.picture.mockRejectedValue(refusal);
    api.items.mockRejectedValue(refusal);
    page();
    expect(await screen.findByText("One CBOM across several installations needs an Enterprise license.")).toBeVisible();
  });

  it("decides a disagreement with a reason", async () => {
    api.picture.mockRejectedValue(new Error("no"));
    api.items.mockResolvedValue({ items: [] });
    api.conflicts.mockResolvedValue({
      items: [
        {
          identity: "certificate:aa",
          attribute: "owner",
          name: "CN=shared.example",
          open: true,
          values: [
            { value: "team-de", installation_id: "1", installation: "germany" },
            { value: "team-us", installation_id: "2", installation: "usa" },
          ],
        },
      ],
    });
    page();
    const user = userEvent.setup();
    await user.click(screen.getByRole("tab", { name: "Disagreements" }));
    await user.selectOptions(await screen.findByLabelText("Value that holds"), "team-us");
    await user.type(screen.getByLabelText("Why"), "The service moved");
    await user.click(screen.getByRole("button", { name: "Decide" }));
    expect(api.decide).toHaveBeenCalledWith({
      identity: "certificate:aa",
      attribute: "owner",
      value: "team-us",
      reason: "The service moved",
    });
  });

  it("registers a card only after its fingerprint was compared", async () => {
    api.picture.mockRejectedValue(new Error("no"));
    api.items.mockResolvedValue({ items: [] });
    api.installations.mockResolvedValue({ items: [] });
    api.preview.mockResolvedValue({ center: "hq", key_fingerprint: "1A2B-3C4D-5E6F-7A8B", earlier: [] });
    page();
    const user = userEvent.setup();
    await user.click(screen.getByRole("tab", { name: "Installations" }));
    await user.type(screen.getByLabelText("Name"), "germany");
    await user.type(screen.getByLabelText("Business unit"), "emea");
    fireEvent.change(screen.getByLabelText("Card of the installation"), { target: { value: '{"share_id":"x"}' } });
    await user.click(screen.getByRole("button", { name: "Check the card" }));
    expect(await screen.findByText(/1A2B-3C4D-5E6F-7A8B/)).toBeVisible();
    const register = screen.getByRole("button", { name: "Register" });
    expect(register).toBeDisabled();
    await user.click(screen.getByLabelText("I compared the fingerprint and it is the same"));
    await user.click(register);
    expect(api.register).toHaveBeenCalledWith({ name: "germany", business_unit: "emea", card: { share_id: "x" }, fingerprint: "1A2B-3C4D-5E6F-7A8B" });
  });

  it("asks to confirm an agreement whose person can no longer agree", async () => {
    api.picture.mockRejectedValue(new Error("no"));
    api.items.mockResolvedValue({ items: [] });
    api.shares.mockResolvedValue({
      items: [
        {
          id: "s1",
          center: "hq",
          reader: "estate-hq",
          data: ["inventory"],
          expires_at: "2028-01-01T00:00:00Z",
          active: true,
          fetches: 0,
          needs_confirmation: true,
          why: "ada agreed to this and can no longer do so.",
        },
      ],
    });
    page();
    const user = userEvent.setup();
    await user.click(screen.getByRole("tab", { name: "Share this installation" }));
    await user.click(await screen.findByRole("button", { name: "Confirm this agreement" }));
    expect(api.confirm).toHaveBeenCalledWith("s1");
    expect(screen.getByText("Nothing was fetched yet.")).toBeVisible();
  });
});
