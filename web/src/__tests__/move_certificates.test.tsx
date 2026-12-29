import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { IntlProvider } from "@/i18n/I18nProvider";
import { MoveCertificates } from "@/pages/MoveCertificates";
import { api } from "@/lib/api";
import type { IssuerMove, IssuerMovePreview, IssuerSiteList } from "@/lib/api-types.gen";
import { issuerMovesApi } from "@/lib/issuerMovesApi";
import { AppQueryProvider } from "@/lib/query";

vi.mock("@/components/rbac", () => ({ useCan: () => true }));
vi.mock("@/lib/useExternalCAChoices", () => ({ useExternalCAChoices: () => ({ state: "ready", items: [], retry: () => {}, fetching: false }) }));

const site = (key: string, kind: "managed" | "found" | "cannot_move", name: string, extra: object = {}) => ({
  key,
  kind,
  name,
  certificate_id: key,
  fingerprint: "ab".repeat(32),
  ...extra,
});

const sites: IssuerSiteList = {
  authority: "distrust:Old CA",
  issuer_name: "Old CA",
  total: 3,
  items: [
    site("identity:1", "managed", "pay.example.test", { target_name: "pay nginx" }),
    site("file:a:/srv/hr.crt", "found", "hr.example.test", {
      agent_name: "web-1",
      cert_path: "/srv/hr.crt",
      proof: "person",
      proof_note: "Reported by web-1, whose agent cannot prove the key.",
    }),
    site("certificate:3", "cannot_move", "lb.example.test", { reason: "Seen only over the network." }),
  ],
};

function preview(withKey: boolean): IssuerMovePreview {
  return {
    authority: sites.authority,
    issuer_name: sites.issuer_name,
    digest: "sha256:reviewed",
    movable: withKey ? 2 : 1,
    blocked: withKey ? 1 : 2,
    total: 3,
    selected: 3,
    items: sites.items.map((item) => ({
      ...item,
      movable: item.kind === "managed" || (withKey && item.kind === "found"),
      current_key: "RSA-2048",
      new_key: "ECDSA P-256",
      reason: item.kind === "found" && !withKey ? "Still needed: the private key file." : item.reason,
    })),
  };
}

function move(state: IssuerMove["sites"][number]["state"], installed: boolean): IssuerMove {
  return {
    id: "move-1",
    authority: sites.authority,
    issuer_name: sites.issuer_name,
    created_by: "me",
    created_at: "2026-12-26T09:00:00Z",
    can_continue: true,
    way_back: "Taking a site back puts the certificate it had back on the host.",
    sites: [
      {
        ordinal: 0,
        key: "identity:1",
        name: "pay.example.test",
        place: "pay nginx",
        state,
        can_retry: state === "waiting_approval",
        can_rollback: installed,
      },
    ],
  };
}

beforeEach(() => {
  vi.spyOn(api, "owners").mockResolvedValue([{ id: "owner-1", name: "Web platform" } as never]);
  vi.spyOn(api, "profiles").mockResolvedValue([]);
  vi.spyOn(api, "caAuthorities").mockResolvedValue({
    items: [{ id: "ca-new", common_name: "New CA", kind: "root", status: "active", signer_handle: "new-ca" }],
  } as never);
  vi.spyOn(api, "connectorCatalog").mockResolvedValue({ items: [{ name: "nginx", target_vantage: "host_agent" }] } as never);
});

afterEach(() => vi.restoreAllMocks());

function open(path: string) {
  render(
    <IntlProvider>
      <AppQueryProvider>
        <MemoryRouter initialEntries={[path]}>
          <MoveCertificates />
        </MemoryRouter>
      </AppQueryProvider>
    </IntlProvider>,
  );
}

it("takes a person from a distrusted authority through one review and one confirmation to the progress", async () => {
  vi.spyOn(issuerMovesApi, "list").mockResolvedValue({ items: [] });
  const listSites = vi.spyOn(issuerMovesApi, "sites").mockResolvedValue(sites);
  const review = vi.spyOn(issuerMovesApi, "preview").mockImplementation(async (input) => preview(Boolean(input.sites?.some((s) => s.key_path))));
  const start = vi.spyOn(issuerMovesApi, "start").mockResolvedValue(move("waiting_approval", false));
  vi.spyOn(issuerMovesApi, "get").mockResolvedValue(move("waiting_approval", false));
  const proceed = vi.spyOn(issuerMovesApi, "proceed").mockResolvedValue(move("served", true));

  open("/move-certificates?distrust_entry=Old+CA");
  expect(await screen.findByText("3 sites hold a certificate from Old CA.")).toBeInTheDocument();
  expect(listSites).toHaveBeenCalledWith({ distrust_entry: "Old CA" }, "");
  expect(screen.getByText("Seen only over the network.")).toBeInTheDocument();

  fireEvent.change(await screen.findByLabelText(/New authority/), { target: { value: "private:ca-new" } });
  fireEvent.change(screen.getByLabelText(/Service on the scanned hosts/), { target: { value: "nginx" } });
  // A managed site is chosen. One that only a host's agent reported waits for a person.
  expect(screen.getByRole("checkbox", { name: "Move pay.example.test" })).toBeChecked();
  const found = screen.getByRole("checkbox", { name: "Move hr.example.test" });
  expect(found).not.toBeChecked();
  expect(screen.getByText("Reported by web-1, whose agent cannot prove the key.")).toBeInTheDocument();
  expect(screen.queryByLabelText(/Private key file for hr\.example\.test/)).not.toBeInTheDocument();
  fireEvent.click(found);
  fireEvent.click(screen.getByRole("button", { name: "Review the move" }));
  expect(await screen.findByText("Still needed: the private key file.")).toBeInTheDocument();

  // What only a person knows is filled in on the site, and any change needs a new review.
  fireEvent.change(screen.getByLabelText(/Private key file for hr\.example\.test/), { target: { value: "/srv/hr.key" } });
  expect(screen.queryByRole("button", { name: /Move \d+ sites/ })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Review the move" }));
  fireEvent.click(await screen.findByRole("button", { name: "Move 2 sites" }));

  await waitFor(() => expect(start).toHaveBeenCalledTimes(1));
  expect(start.mock.calls[0][0]).toMatchObject({
    distrust_entry: "Old CA",
    to_issuer: { source: "private", id: "ca-new" },
    connector: "nginx",
    preview_digest: "sha256:reviewed",
    // Once a choice is made every movable site is named: a request that names sites moves only those.
    sites: [{ key: "identity:1" }, { key: "file:a:/srv/hr.crt", confirmed: true, skip: false, key_path: "/srv/hr.key" }],
  });
  expect(review).toHaveBeenCalledTimes(2);

  expect(await screen.findByText("Waiting for approval")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Continue the move" }));
  await waitFor(() => expect(proceed).toHaveBeenCalledWith("move-1", { sites: undefined }, expect.any(String)));
});

it("chooses a found site whose host proves the key, and lets a person leave it out", async () => {
  const proven = site("file:a:/srv/wiki.crt", "found", "wiki.example.test", {
    agent_name: "web-1",
    cert_path: "/srv/wiki.crt",
    proof: "host",
    proof_note: "Reported by web-1; the host proves the key before it gets a certificate.",
  });
  vi.spyOn(issuerMovesApi, "list").mockResolvedValue({ items: [] });
  vi.spyOn(issuerMovesApi, "sites").mockResolvedValue({ ...sites, total: 1, items: [proven] });

  open("/move-certificates?distrust_entry=Old+CA");
  const box = await screen.findByRole("checkbox", { name: "Move wiki.example.test" });
  expect(box).toBeChecked();
  expect(screen.getByText(/the host proves the key before it gets a certificate/)).toBeInTheDocument();
  const summary = screen.getByRole("list", { name: "What the listed sites still need" });
  expect(summary).toHaveTextContent("Found sites whose host proves the key: 1.");
  expect(summary).not.toHaveTextContent("wait for your confirmation");
  fireEvent.click(box);
  expect(box).not.toBeChecked();
});

it("says how many more sites there are and moves the ones of a later page by name", async () => {
  vi.spyOn(issuerMovesApi, "list").mockResolvedValue({ items: [] });
  const page = (from: number, count: number, next?: string): IssuerSiteList => ({
    ...sites,
    total: 130,
    truncated: Boolean(next),
    next_cursor: next,
    items: Array.from({ length: count }, (_, i) => site(`identity:${from + i}`, "managed", `host-${from + i}.example.test`, { target_name: "nginx" })),
  });
  const listSites = vi.spyOn(issuerMovesApi, "sites").mockImplementation(async (_, cursor) => (cursor ? page(101, 30) : page(1, 100, "100")));
  const review = vi.spyOn(issuerMovesApi, "preview").mockResolvedValue(preview(false));

  open("/move-certificates?distrust_entry=Old+CA");
  expect(await screen.findByText(/Sites 1 to 100 of 130\. 30 more follow\./)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Next sites" }));
  expect(await screen.findByText(/Sites 101 to 130 of 130\. 0 more follow\./)).toBeInTheDocument();
  expect(listSites).toHaveBeenLastCalledWith({ distrust_entry: "Old CA" }, "100");
  fireEvent.change(await screen.findByLabelText(/New authority/), { target: { value: "private:ca-new" } });
  fireEvent.click(screen.getByRole("button", { name: "Review the move" }));
  await waitFor(() => expect(review).toHaveBeenCalled());
  expect(review.mock.calls[0][0].sites).toHaveLength(30);
  expect(review.mock.calls[0][0].sites?.[0]).toEqual({ key: "identity:101" });
});

it("shows the progress of a kept move after a reload and rolls a site back with a reason", async () => {
  vi.spyOn(issuerMovesApi, "get").mockResolvedValue(move("served", true));
  const rollback = vi.spyOn(issuerMovesApi, "rollback").mockResolvedValue(move("rolling_back", false));

  open("/move-certificates?move=move-1");
  expect(await screen.findByText("Installed and checked")).toBeInTheDocument();
  const one = screen.getByRole("button", { name: "Roll back pay.example.test" });
  expect(one).toBeDisabled();
  fireEvent.change(screen.getByLabelText(/Reason for rolling back/), { target: { value: "clients do not trust it yet" } });
  fireEvent.click(one);
  await waitFor(() => expect(rollback).toHaveBeenCalledWith("move-1", { sites: [0], reason: "clients do not trust it yet" }, expect.any(String)));
});

it("continues a move whose start was cut off before it asked for every site", async () => {
  vi.spyOn(issuerMovesApi, "get").mockResolvedValue(move("not_started", false));
  const proceed = vi.spyOn(issuerMovesApi, "proceed").mockResolvedValue(move("issuing", false));

  open("/move-certificates?move=move-1");
  expect(await screen.findByText("Not started")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Continue the move" }));
  await waitFor(() => expect(proceed).toHaveBeenCalledWith("move-1", { sites: undefined }, expect.any(String)));
});
