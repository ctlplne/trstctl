// SPDX-License-Identifier: BUSL-1.1

import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppQueryProvider } from "@/lib/query";
import { RbacProvider } from "@/components/rbac";
import { MemoryRouter } from "react-router-dom";
import { Estate } from "../pages/Estate";
import { estateApi } from "../lib/estateCbomApi";

vi.mock("../lib/estateCbomApi", () => ({
  estateApi: {
    picture: vi.fn(),
    items: vi.fn(),
    conflicts: vi.fn(),
    decide: vi.fn(),
    installations: vi.fn(),
    collect: vi.fn(),
    schedule: vi.fn(),
    shares: vi.fn(),
    preview: vi.fn(),
    register: vi.fn(),
    confirm: vi.fn(),
  },
}));

const api = vi.mocked(estateApi);
const page = (permissions: string[] = ["*"]) =>
  render(
    <AppQueryProvider>
      <MemoryRouter>
        <RbacProvider permissions={permissions}>
          <Estate />
        </RbacProvider>
      </MemoryRouter>
    </AppQueryProvider>,
  );

describe("the page for several installations", () => {
  beforeEach(() => vi.resetAllMocks());

  const dormant = {
    id: "1",
    name: "London",
    business_unit: "Retail",
    method: "network" as const,
    url: "https://london.example.test",
    share_id: "retail-agreement",
    key_fingerprint: "123",
    stale: false,
    schedule_enabled: false,
    items: 3,
    missing: [],
    why: "",
  };
  beforeEach(() => {
    api.picture.mockRejectedValue(new Error("No data yet"));
    api.items.mockResolvedValue({ items: [] });
    api.installations.mockResolvedValue({ items: [dormant] });
  });

  it("lets readers inspect installations without changing agreements or importing data", async () => {
    page(["estate:read"]);
    await userEvent.click(await screen.findByRole("tab", { name: "Installations" }));
    expect(await screen.findByText("London")).toBeVisible();
    expect(screen.queryByRole("tab", { name: "Share this installation" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Collect now" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Start scheduled/ })).toBeNull();
    expect(screen.queryByText("Register an installation")).toBeNull();
    expect(screen.queryByLabelText(/Export file of London/)).toBeNull();
    expect(api.shares).not.toHaveBeenCalled();
  });

  it("separates one-time collection from starting the reviewed network schedule", async () => {
    page(["estate:read", "estate:manage"]);
    await userEvent.click(await screen.findByRole("tab", { name: "Installations" }));
    expect(await screen.findByText(/Scheduled collection is paused/)).toHaveTextContent("https://london.example.test");
    expect(screen.getByText(/Scheduled collection is paused/)).toHaveTextContent("retail-agreement");
    expect(screen.queryByText("Current")).toBeNull();
    expect(api.collect).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Collect now" }));
    expect(api.collect).toHaveBeenCalledExactlyOnceWith("1");
    expect(api.schedule).not.toHaveBeenCalled();
    await userEvent.click(await screen.findByRole("button", { name: "Start scheduled collection for London" }));
    expect(api.schedule).toHaveBeenCalledExactlyOnceWith("1", true);
  });

  it("stops the active schedule without requesting collection", async () => {
    api.installations.mockResolvedValue({ items: [{ ...dormant, schedule_enabled: true }] });
    page();
    await userEvent.click(await screen.findByRole("tab", { name: "Installations" }));
    await userEvent.click(await screen.findByRole("button", { name: "Stop scheduled collection for London" }));
    expect(api.schedule).toHaveBeenCalledExactlyOnceWith("1", false);
    expect(api.collect).not.toHaveBeenCalled();
  });

  it("keeps a held file visible without offering network scheduling", async () => {
    api.installations.mockResolvedValue({
      items: [{ ...dormant, method: "file", import: { state: "held", entries: 0, to_record: 0, recorded: 0, added: 0, changed: 0, removed: 0 } }],
    });
    page();
    await userEvent.click(await screen.findByRole("tab", { name: "Installations" }));
    expect(await screen.findByText(/Submit the signed file again/)).toBeVisible();
    expect(screen.queryByRole("button", { name: /Start scheduled/ })).toBeNull();
    expect(api.schedule).not.toHaveBeenCalled();
  });

  it("explains a role refusal from the server", async () => {
    const refusal = new Error(
      JSON.stringify({
        detail: "Your role cannot read the consolidated inventory.",
      }),
    );
    api.picture.mockRejectedValue(refusal);
    api.items.mockRejectedValue(refusal);
    page();
    expect(await screen.findByText("Your role cannot read the consolidated inventory.")).toBeVisible();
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

  it("keeps earlier disagreements visible and retries the same cursor after a failed page", async () => {
    const entry = { identity: "certificate:one", attribute: "owner", open: true, values: [] };
    api.conflicts
      .mockResolvedValueOnce({ items: [entry], next_cursor: "opaque-cursor" })
      .mockRejectedValueOnce(new Error("Page unavailable"))
      .mockResolvedValueOnce({ items: [{ ...entry, identity: "certificate:two" }] });
    page(["estate:read"]);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("tab", { name: "Disagreements" }));
    const first = await screen.findByRole("heading", { name: "certificate:one: owner" });
    await user.click(screen.getByRole("button", { name: "Show more" }));
    expect(await screen.findByText(/Page unavailable/)).toBeVisible();
    expect(first).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Show more" }));
    expect(await screen.findByRole("heading", { name: "certificate:two: owner" })).toBeVisible();
    expect(first).toBeVisible();
    expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Decide" })).toBeNull();
    expect(api.conflicts.mock.calls.map(([cursor]) => cursor)).toEqual(["", "opaque-cursor", "opaque-cursor"]);
  });

  it("registers a card only after its fingerprint was compared", async () => {
    api.picture.mockRejectedValue(new Error("no"));
    api.items.mockResolvedValue({ items: [] });
    api.installations.mockResolvedValue({ items: [] });
    api.preview.mockResolvedValue({
      center: "hq",
      key_fingerprint: "1111-2222-3333-4444",
      earlier: [{ name: "previous", key_fingerprint: "1111-2222-3333-5555", removed: true }],
    });
    page();
    const user = userEvent.setup();
    await user.click(screen.getByRole("tab", { name: "Installations" }));
    await user.type(screen.getByLabelText("Name"), "germany");
    await user.type(screen.getByLabelText("Business unit"), "emea");
    fireEvent.change(screen.getByLabelText("Card of the installation"), { target: { value: '{"share_id":"x"}' } });
    await user.click(screen.getByRole("button", { name: "Check the card" }));
    expect(await screen.findByText(/1111-2222-3333-4444/)).toBeVisible();
    expect(screen.getByText(/1111-2222-3333-5555/)).toBeVisible();
    const register = screen.getByRole("button", { name: "Register" });
    expect(register).toBeDisabled();
    await user.click(screen.getByLabelText("I compared the fingerprint and it is the same"));
    await user.click(register);
    expect(api.register).toHaveBeenCalledWith({ name: "germany", business_unit: "emea", card: { share_id: "x" }, fingerprint: "1111-2222-3333-4444" });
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
