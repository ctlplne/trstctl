// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/api";
import { Cases } from "../pages/Cases";
import { casesApi, type CaseDetail } from "../lib/casesApi";

vi.mock("../lib/casesApi", () => ({
  casesApi: { list: vi.fn(), get: vi.fn(), timeline: vi.fn(), review: vi.fn(), person: vi.fn() },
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
  people: [{ subject: "lena", role: "lead" }],
  sessions: [{ id: "s1", linked_by: "lena", withheld: "You do not have the right to read this session now." }],
  holds: [{ session_id: "s1", meaning: "Held by this case." }],
  evidence: [],
  looks: [],
};

describe("the page for access cases", () => {
  beforeEach(() => vi.resetAllMocks());

  it("says why it is refused without a license", async () => {
    api.list.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "Cases for privileged access need an Enterprise license." })));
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
    expect(api.review).toHaveBeenCalledWith("c1", { accept: true, comment: "", holds: "release", single_operator: false, revision: 4 });
  });
});
