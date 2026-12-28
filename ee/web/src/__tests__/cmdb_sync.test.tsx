// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { CmdbSync } from "../pages/CmdbSync";
import { cmdbSyncApi } from "../lib/cmdbSyncApi";

vi.mock("../lib/cmdbSyncApi", () => ({
  cmdbSyncApi: {
    list: vi.fn(),
    get: vi.fn(),
    items: vi.fn(),
    decide: vi.fn(),
    preview: vi.fn(),
    enable: vi.fn(),
  },
}));

const api = vi.mocked(cmdbSyncApi);
const page = () =>
  render(
    <MemoryRouter>
      <CmdbSync />
    </MemoryRouter>,
  );
const instance = {
  id: "1",
  settings: {
    name: "production",
    url: "https://example.service-now.com",
    username: "trstctl.sync",
    class: "cmdb_ci_certificate",
    auth: "basic" as const,
    api: "cmdb_instance" as const,
    source: "trstctl",
    mode: "update" as const,
  },
  state: "draft" as const,
  previewed: false,
  counts: { conflict: 1 },
  waiting: 0,
};

describe("the ServiceNow sync page", () => {
  beforeEach(() => vi.resetAllMocks());

  it("says why it is refused without a license", async () => {
    api.list.mockRejectedValue(new Error(JSON.stringify({ detail: "It needs an Enterprise license." })));
    page();
    expect(await screen.findByText("It needs an Enterprise license.")).toBeVisible();
  });

  it("previews before it switches on", async () => {
    api.list.mockResolvedValue({ items: [instance] });
    api.preview.mockResolvedValue({
      total: 1,
      records: [
        {
          certificate_id: "c",
          name: "CN=web",
          action: "create",
          changes: ["state: issued"],
        },
      ],
    });
    page();
    const user = userEvent.setup();
    expect(screen.queryByRole("button", { name: "Switch on" })).toBeNull();
    await user.click(await screen.findByRole("button", { name: "Preview" }));
    await user.type(await screen.findByLabelText("Why you switch this on"), "CHG1");
    await user.click(screen.getByRole("button", { name: "Switch on" }));
    expect(api.enable).toHaveBeenCalledWith("1", "CHG1");
  });

  it("takes a decision about an edit, with a reason", async () => {
    api.list.mockResolvedValue({ items: [instance] });
    api.items.mockResolvedValue({
      items: [
        {
          item_id: "i",
          name: "CN=web",
          status: "conflict",
          conflicts: [{ field: "state", ours: "issued", theirs: "retired" }],
        },
      ],
    });
    page();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Records" }));
    await user.type(await screen.findByLabelText("Why (CN=web)"), "a mistake");
    await user.click(screen.getByRole("button", { name: "Write trstctl's state" }));
    expect(api.decide).toHaveBeenCalledWith("1", "i", "overwrite", "a mistake", "state");
  });
});
