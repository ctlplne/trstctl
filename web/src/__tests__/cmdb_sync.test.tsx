// SPDX-License-Identifier: BUSL-1.1

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RbacProvider } from "@/components/rbac";
import { MemoryRouter } from "react-router-dom";
import { CmdbSync } from "@/pages/CmdbSync";
import { cmdbSyncApi } from "@/lib/cmdbSyncApi";

vi.mock("@/lib/cmdbSyncApi", () => ({
  cmdbSyncApi: {
    ownerChoices: vi.fn(),
    list: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    get: vi.fn(),
    items: vi.fn(),
    decide: vi.fn(),
    preview: vi.fn(),
    enable: vi.fn(),
  },
}));

const api = vi.mocked(cmdbSyncApi);
const page = (permissions: string[] = ["*"]) =>
  render(
    <MemoryRouter>
      <RbacProvider permissions={permissions}>
        <CmdbSync />
      </RbacProvider>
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
  beforeEach(() => {
    vi.resetAllMocks();
    api.ownerChoices.mockResolvedValue({ items: [] });
  });

  it("creates the draft with protected columns in the first and only save", async () => {
    api.list.mockResolvedValue({ items: [] });
    api.create.mockResolvedValue(instance);
    api.update.mockRejectedValue(new Error("A second write can lose the operator's choices"));
    page();
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Name"), "test");
    await user.type(screen.getByLabelText("Instance address"), "https://example.service-now.com");
    await user.type(screen.getByLabelText("Integration user"), "sync");
    await user.type(screen.getByLabelText("Password of the integration user"), "fixture");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.type(await screen.findByLabelText(/Columns that are yours/), "state, name state u_team");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(await screen.findByRole("button", { name: "Add" }));
    expect(api.create).toHaveBeenCalledOnce();
    expect(api.update).not.toHaveBeenCalled();
    const fields = api.create.mock.calls[0][0].fields ?? [];
    expect(
      fields
        .filter((f) => f.ownership === "customer")
        .map((f) => f.column)
        .sort(),
    ).toEqual(["name", "state", "u_team"]);
    expect(fields.filter((f) => f.ownership === "trstctl").map((f) => f.column)).toEqual([
      "fingerprint",
      "fingerprint_algorithm",
      "serial_number",
      "subject_common_name",
      "subject_distinguished_name",
      "issuer_distinguished_name",
      "valid_from",
      "valid_to",
      "signature_algorithm",
      "key_size",
      "discovery_source",
    ]);
    expect(fields.every((f) => f.ownership === "customer" || f.column === f.value)).toBe(true);
  });

  it("separates instance reads, write permissions and certificate visibility", async () => {
    api.list.mockResolvedValue({ items: [instance] });
    page(["connectors:read"]);
    expect(await screen.findByRole("heading", { name: "production" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Records" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Preview" })).toBeNull();
    expect(screen.queryByLabelText("New password for production")).toBeNull();
    expect(screen.queryByText("Add a ServiceNow instance")).toBeNull();
    expect(api.items).not.toHaveBeenCalled();
  });

  it("requires a fresh preview after upgrade and links the waiting approval without claiming the write succeeded", async () => {
    const request = "11111111-1111-4111-8111-111111111111";
    api.list.mockResolvedValue({ items: [{ ...instance, state: "off", last_error: "Suspended after upgrade." }] });
    api.preview.mockResolvedValue({ total: 0, records: [] });
    api.enable.mockRejectedValue(new Error("Waiting for approval. Ben can decide it on the Approvals page (request " + request + "). (HTTP 403)"));
    page(["connectors:read", "connectors:write", "certs:read"]);
    const user = userEvent.setup();
    expect(await screen.findByText(/Suspended after upgrade/)).toBeVisible();
    expect(screen.getByText(/A second person must approve/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Switch on" })).toBeNull();
    expect(api.preview).not.toHaveBeenCalled();
    expect(api.enable).not.toHaveBeenCalled();
    await user.click(await screen.findByRole("button", { name: "Preview" }));
    await user.type(await screen.findByLabelText("Why you switch this on"), "CHG2");
    await user.click(screen.getByRole("button", { name: "Switch on" }));
    expect(await screen.findByRole("link", { name: "Open the request" })).toHaveAttribute("href", "/approvals?request=" + request);
    expect(screen.queryByText(/^Switched on/)).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("reports a failed status lookup for an enabled instance", async () => {
    api.list.mockResolvedValue({ items: [{ ...instance, state: "enabled" }] });
    api.get.mockRejectedValue(new Error("Status unavailable"));
    page(["connectors:read"]);
    expect(await screen.findByRole("alert")).toHaveTextContent("Status unavailable");
  });

  it("explains a role refusal from the server", async () => {
    api.list.mockRejectedValue(new Error(JSON.stringify({ detail: "Your role cannot view ServiceNow destinations." })));
    page();
    expect(await screen.findByText("Your role cannot view ServiceNow destinations.")).toBeVisible();
  });

  it("previews before it switches on", async () => {
    api.list.mockResolvedValue({ items: [instance] });
    api.enable.mockResolvedValue({ ...instance, state: "enabled" });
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
    expect(await screen.findByRole("button", { name: "Switch on" })).toBeDisabled();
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
