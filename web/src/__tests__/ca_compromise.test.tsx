import { afterEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { IntlProvider } from "@/i18n/I18nProvider";
import { CACompromise } from "@/pages/CACompromise";
import { api } from "@/lib/api";
import type { CAAuthority, FleetReissuancePreview, FleetReissuanceRun } from "@/lib/api-types.gen";
import { AppQueryProvider } from "@/lib/query";

vi.mock("@/components/rbac", () => ({ useCan: () => true }));

const authority = (id: string, name: string) => ({ id, common_name: name, kind: "intermediate", status: "active" }) as CAAuthority;

function open(path: string) {
  vi.spyOn(api, "caAuthorities").mockResolvedValue({ items: [authority("old", "Issuing 1"), authority("new", "Issuing 2")] });
  render(
    <AppQueryProvider>
      <IntlProvider>
        <MemoryRouter initialEntries={[path]}>
          <CACompromise />
        </MemoryRouter>
      </IntlProvider>
    </AppQueryProvider>,
  );
}

afterEach(() => vi.restoreAllMocks());

const site = (id: string, name: string, host: string) => ({
  identity_id: id,
  name,
  service: name,
  serial: "01",
  ca_name: "Issuing 1",
  host_name: host,
  agent_id: host,
  movable: true,
});

it("starts with the groups on screen, edited by hand, and holds every later group", async () => {
  vi.spyOn(api, "fleetReissuanceRuns").mockResolvedValue({ items: [] } as never);
  vi.spyOn(api, "previewFleetReissuance").mockResolvedValue({
    ready: true,
    blockers: [],
    counts: { certificates: 3, sites: 3, movable_sites: 3, hosts: 2, trusting_hosts: 0, unmovable_certificates: 0 },
    sites_per_run: 100,
    sites: [site("a", "shop", "web1"), site("b", "pay", "web2"), site("c", "crm", "web2")],
    cohorts: [
      { id: "first", ordinal: 1, members: [{ identity_id: "a" }] },
      { id: "host web2", ordinal: 2, members: [{ identity_id: "b" }, { identity_id: "c" }] },
    ],
  } as unknown as FleetReissuancePreview);
  const start = vi.spyOn(api, "startFleetReissuance").mockRejectedValue(new Error("stop here"));
  open("/ca-compromise?ca=old");

  fireEvent.change(await screen.findByLabelText(/CA that takes over/), { target: { value: "new" } });
  fireEvent.change(screen.getByLabelText(/What happened/), { target: { value: "key copied" } });
  fireEvent.click(screen.getByRole("button", { name: "See what it affects" }));
  fireEvent.change(await screen.findByLabelText("Group of crm"), { target: { value: "payments" } });
  fireEvent.click(screen.getByRole("button", { name: "Start with the first group (1)" }));

  await waitFor(() => expect(start).toHaveBeenCalled());
  const sent = start.mock.calls[0][0];
  expect(sent.issuer_id).toBe("old");
  expect(sent.cohorts?.map((wave) => [wave.id, wave.confirm, wave.members.map((member) => member.identity_id).join()])).toEqual([
    ["first", false, "a"],
    ["host web2", true, "b"],
    ["payments", true, "c"],
  ]);
});

it("takes one group back with a reason and offers revocation only when every site moved", async () => {
  const run = {
    id: "run-1",
    status: "moved",
    can_revoke_replaced: true,
    sites: [{ identity_id: "a", name: "shop", service: "shop", group: "first", state: "moved", can_take_back: true }],
  } as unknown as FleetReissuanceRun;
  vi.spyOn(api, "fleetReissuanceRuns").mockResolvedValue({ items: [run] } as never);
  vi.spyOn(api, "followFleetReissuanceRun").mockResolvedValue(run);
  const estate = vi.spyOn(api, "getFleetReissuanceRun").mockResolvedValue({
    ...run,
    anchors: [{ agent_id: "h1", host_name: "web1", path: "/etc/trust/old.pem", state: "can_remove" }],
  } as unknown as FleetReissuanceRun);
  const remove = vi.spyOn(api, "removeFleetReissuanceAnchors").mockResolvedValue(run);
  const back = vi.spyOn(api, "takeBackFleetReissuance").mockResolvedValue(run);
  const revoke = vi.spyOn(api, "revokeReplacedFleetReissuance").mockResolvedValue(run);
  open("/ca-compromise?ca=old");

  const takeBack = await screen.findByRole("button", { name: "Take back group first" });
  expect((takeBack as HTMLButtonElement).disabled).toBe(true);
  fireEvent.change(screen.getByLabelText(/Note for the record/), { target: { value: "an old client fails" } });
  fireEvent.click(takeBack);
  await waitFor(() => expect(back).toHaveBeenCalledWith("run-1", { group: "first", reason: "an old client fails" }));

  const revokeButton = screen.getByRole("button", { name: "Revoke 1 replaced certificates" });
  expect((revokeButton as HTMLButtonElement).disabled).toBe(true);
  fireEvent.click(screen.getByLabelText("Every service works. I know this cannot be undone."));
  await waitFor(() => expect((revokeButton as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(revokeButton);
  await waitFor(() => expect(revoke).toHaveBeenCalled());

  const before = estate.mock.calls.length;
  fireEvent.click(await screen.findByRole("button", { name: "Remove 1 trust files that trstctl wrote" }));
  await waitFor(() => expect(remove).toHaveBeenCalledWith("run-1", { reason: "an old client fails" }));
  expect(estate.mock.calls.length).toBeGreaterThanOrEqual(before);
});
