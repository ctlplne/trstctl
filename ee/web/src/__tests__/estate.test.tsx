// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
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
});
