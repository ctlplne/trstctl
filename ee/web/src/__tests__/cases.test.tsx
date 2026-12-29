// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/api";
import { Cases } from "../pages/Cases";
import { casesApi, type CaseDetail } from "../lib/casesApi";

vi.mock("../lib/casesApi", () => ({
  casesApi: {
    list: vi.fn(),
    get: vi.fn(),
    timeline: vi.fn(),
    review: vi.fn(),
    person: vi.fn(),
  },
}));

const api = vi.mocked(casesApi);
const page = (at = "/admin/privileged-access/cases") =>
  render(
    <MemoryRouter initialEntries={[at]}>
      <Cases />
    </MemoryRouter>,
  );

const detail: CaseDetail = {
  id: "c1",
  title: "Orders outage",
  state: "in_review",
  revision: 4,
  lead: "lena",
  member: true,
  finding: "A script dropped the table.",
  done: "Restored.",
  open_items: "Nothing.",
  may_change: true,
  may_manage_team: true,
  may_release_holds: true,
  may_review_alone: false,
  people: [{ subject: "lena", role: "lead" }],
  sessions: [
    {
      id: "s1",
      linked_by: "lena",
      withheld: "You do not have the right to read this session now.",
    },
  ],
  holds: [{ session_id: "s1", meaning: "Held by this case." }],
  evidence: [],
  looks: [],
};

describe("the page for access cases", () => {
  beforeEach(() => vi.resetAllMocks());

  it("says why it is refused without a license", async () => {
    api.list.mockRejectedValue(
      new ApiError(
        403,
        JSON.stringify({
          detail: "Cases for privileged access need an Enterprise license.",
        }),
      ),
    );
    page();
    expect(await screen.findByText("Cases for privileged access need an Enterprise license.")).toBeVisible();
  });

  it("shows what is withheld and asks about the holds before closing", async () => {
    api.list.mockResolvedValue({ items: [] });
    api.get.mockResolvedValue(detail);
    api.review.mockResolvedValue({});
    page("/admin/privileged-access/cases?case=c1");
    const user = userEvent.setup();
    expect(await screen.findByText(/do not have the right to read this session now/)).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Review and export" }));
    await user.selectOptions(screen.getByLabelText("Preserved recordings after closing"), "release");
    await user.click(screen.getByRole("button", { name: "Close the case" }));
    expect(api.review).toHaveBeenCalledWith("c1", {
      accept: true,
      comment: "",
      holds: "release",
      single_operator: false,
      revision: 4,
    });
  });

  it("offers nothing that the reader may not do, and says what a reviewer cannot read", async () => {
    api.list.mockResolvedValue({ items: [] });
    api.get.mockResolvedValue({
      ...detail,
      may_change: false,
      may_manage_team: false,
      may_release_holds: false,
      people: [
        {
          subject: "audra",
          role: "reviewer",
          cannot_read: ["the recording of session s1"],
        },
      ],
    });
    page("/admin/privileged-access/cases?case=c1");
    const user = userEvent.setup();
    await screen.findByText(/do not have the right to read this session now/);
    expect(screen.queryByRole("button", { name: "Release the holds" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Team" }));
    expect(screen.getByText(/the recording of session s1/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Review and export" }));
    expect(screen.queryByRole("checkbox")).toBeNull();
  });
});
