import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppRoutes } from "@/App";
import { IntlProvider } from "@/i18n/I18nProvider";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn(),
    owners: vi.fn(),
    owner: vi.fn(),
    expiryCoverage: vi.fn(),
    changeExpiryCoverage: vi.fn(),
    ownershipAttribution: vi.fn(),
    unownedIdentities: vi.fn(),
    createOwner: vi.fn(),
    updateOwner: vi.fn(),
    deleteOwner: vi.fn(),
    attestOwner: vi.fn(),
    importOwnership: vi.fn(),
    ownershipConflicts: vi.fn(),
    ownershipExceptions: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: apiMock };
});

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

function renderOwners(timeZone?: string, initialEntry = "/owners") {
  const routes = (
    <MemoryRouter initialEntries={[initialEntry]}>
      <AppRoutes />
    </MemoryRouter>
  );
  return render(
    <ThemeProvider>
      <AuthProvider>{timeZone ? <IntlProvider initialTimeZone={timeZone}>{routes}</IntlProvider> : routes}</AuthProvider>
    </ThemeProvider>,
  );
}

describe("route 029 decision-first ownership design", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.expiryCoverage.mockResolvedValue({ responder_id: "", revision: "" });
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "operator-29", tenant_id: "tenant-29" });
    apiMock.ownershipConflicts.mockResolvedValue({ items: [], refused: 0, guidance: "" });
    apiMock.owners.mockResolvedValue([
      {
        id: "owner-platform",
        name: "Platform team",
        kind: "team",
        application_id: "APP-29",
        environment: "production",
        ownership_complete: true,
        ownership_attested: true,
        ownership_current: true,
      },
    ]);
    apiMock.ownershipAttribution.mockResolvedValue({
      generated_at: "2026-08-21T08:00:00Z",
      summary: { total: 2, attributed: 1, orphaned: 1, team_owner: 1 },
      coverage: ["team_owner", "orphaned"],
      items: [
        {
          id: "identity/owned",
          tenant_id: "tenant-29",
          kind: "api_key",
          source: "identity",
          display_name: "release key",
          owner: { id: "owner-platform", tenant_id: "tenant-29", kind: "team", name: "Platform team" },
          attribution_status: "attributed",
          attribution_source: "owner_id",
          attribution_evidence: ["owner_id:owner-platform"],
          created_at: "2026-08-21T08:00:00Z",
        },
        {
          id: "finding/unowned",
          tenant_id: "tenant-29",
          kind: "token",
          source: "discovery_finding",
          display_name: "unowned deployer token",
          attribution_status: "orphaned",
          attribution_source: "unattributed",
          attribution_evidence: [],
          created_at: "2026-08-21T08:00:00Z",
        },
      ],
    });
    apiMock.unownedIdentities.mockResolvedValue({
      counts: { no_owner: 1, owner_missing_application_model: 0, ownership_never_attested: 0, ownership_attestation_stale: 0 },
      items: [{ identity_id: "unowned", name: "unowned deployer token", reason: "no_owner", detail: "No owner is assigned." }],
      guidance: "Assign a durable owner.",
    });
  });

  it.each([
    ["operator", ["*"]],
    ["viewer", ["owners:read"]],
  ] as const)("opens the exact owner behind an unconfirmed identity with the %s role without changing it", async (_role, permissions) => {
    apiMock.me.mockResolvedValue({ permissions, subject: "reviewer", tenant_id: "tenant-29" });
    const ownerID = "40000000-0000-4000-8000-000000000001";
    const otherID = "40000000-0000-4000-8000-000000000002";
    const owner = {
      id: ownerID,
      tenant_id: "tenant-29",
      name: "Orders",
      kind: "team",
      application_id: "Orders checkout",
      environment: "production",
      ownership_complete: true,
    };
    apiMock.owners.mockResolvedValue([owner, { ...owner, id: otherID, name: ownerID, application_id: "Wrong record" }]);
    apiMock.unownedIdentities.mockResolvedValue({
      items: [
        { identity_id: "a", name: "Checkout", reason: "ownership_never_attested", owner_id: ownerID, detail: "Review and confirm the owner." },
        { identity_id: "b", name: "Unknown", reason: "no_owner", detail: "Assign a person." },
        { identity_id: "c", name: "Former service", reason: "ownership_attestation_stale", owner_id: "unavailable", detail: "Review again." },
      ],
      counts: { ownership_never_attested: 1, no_owner: 1, ownership_attestation_stale: 1 },
      guidance: "Counts cover this page of managed identities.",
    });
    const user = userEvent.setup();
    renderOwners();
    await user.click(await screen.findByText("Coverage gaps and temporary exceptions", { exact: true }));
    const gaps = within(await screen.findByRole("region", { name: "Ownership gaps" }));
    const review = gaps.getByRole("button", { name: "Review owner Orders for Checkout" });
    expect(gaps.getAllByRole("button", { name: /^Review owner / })).toHaveLength(1);
    await user.click(review);
    const search = await screen.findByRole("searchbox", { name: "Search owners" });
    expect(search).toHaveValue(ownerID);
    await waitFor(() => expect(search).toHaveFocus());
    const directory = screen.getByRole("table", { name: "Credential owners" });
    expect(directory).toHaveTextContent("Orders checkout");
    expect(directory).not.toHaveTextContent("Wrong record");
    expect(apiMock.attestOwner).not.toHaveBeenCalled();
    expect(apiMock.updateOwner).not.toHaveBeenCalled();
    if (_role === "viewer") expect(within(directory).queryByRole("button", { name: /^Edit$|^Attest$/ })).toBeNull();
    else expect(within(directory).getByRole("button", { name: "Attest" })).toBeInTheDocument();
  });

  it("opens the assigned owner from Product help immediately for a reader and keeps the record read-only", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["owners:read"], subject: "reader", tenant_id: "tenant-29" });
    apiMock.owners.mockResolvedValue([
      { id: "owner-a", tenant_id: "tenant-29", name: "Orders", kind: "team", application_id: "Checkout" },
      { id: "owner-b", tenant_id: "tenant-29", name: "owner-a", kind: "team", application_id: "Another team" },
    ]);
    renderOwners(undefined, "/owners?owner=owner-a");
    const table = within(await screen.findByRole("table", { name: "Credential owners" }));
    expect(table.getByText("Checkout")).toBeVisible();
    expect(table.queryByText("Another team")).toBeNull();
    expect(table.queryByRole("button", { name: /Edit|Attest|Delete/ })).toBeNull();
    expect(apiMock.attestOwner).not.toHaveBeenCalled();
  });

  it("does not substitute a similar owner name when the linked record no longer exists", async () => {
    apiMock.owners.mockResolvedValue([{ id: "other", tenant_id: "tenant-29", name: "deleted-owner", kind: "team", application_id: "Unrelated" }]);
    renderOwners(undefined, "/owners?owner=deleted-owner");
    expect(await screen.findByText("This owner record is unavailable")).toBeVisible();
    expect(screen.queryByRole("table", { name: "Credential owners" })).toBeNull();
    expect(apiMock.attestOwner).not.toHaveBeenCalled();
  });

  it("keeps later ownership gaps and conflicts reachable, including a queue emptied by another operator", async () => {
    const gaps = "Coverage gaps and temporary exceptions";
    const review = "Sources, disagreements, and review history";
    apiMock.unownedIdentities.mockImplementation(async (page?: { cursor?: string }) => ({
      items: [{ identity_id: page?.cursor ? "b" : "a", name: page?.cursor ? "Last service" : "First service", reason: "no_owner", detail: "Needs assignment" }],
      counts: { no_owner: 1 },
      next_cursor: page?.cursor ? undefined : "gaps-next",
    }));
    apiMock.ownershipConflicts.mockImplementation(async (page?: { cursor?: string }) => ({
      items: page?.cursor ? [] : [{ id: "c1", field: "service", why: "Ownership changed", current_attested: true }],
      next_cursor: page?.cursor ? undefined : "conflict-next",
    }));
    const user = userEvent.setup();
    renderOwners();
    await user.click(await screen.findByText(gaps, { exact: true }));
    const gapsRegion = () => within(screen.getByRole("region", { name: "Ownership gaps" }));
    expect(await screen.findByText("First service")).toBeInTheDocument();
    await user.click(gapsRegion().getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("Last service")).toBeInTheDocument();
    expect(screen.queryByText("First service")).not.toBeInTheDocument();
    expect(apiMock.unownedIdentities).toHaveBeenCalledWith({ limit: 25, cursor: "gaps-next" });
    await user.click(gapsRegion().getByRole("button", { name: "Previous page" }));
    expect(await screen.findByText("First service")).toBeInTheDocument();
    await user.click(screen.getByText(review, { exact: true }));
    const conflicts = () => within(screen.getByRole("region", { name: "Ownership disagreements" }));
    expect(await screen.findByText("Ownership changed")).toBeInTheDocument();
    await user.click(conflicts().getByRole("button", { name: "Next page" }));
    expect(await screen.findByText("This page is empty. Go back to review earlier records.")).toBeInTheDocument();
    expect(apiMock.ownershipConflicts).toHaveBeenCalledWith({ limit: 25, cursor: "conflict-next" });
    await user.click(conflicts().getByRole("button", { name: "Previous page" }));
    expect(await screen.findByText("Ownership changed")).toBeInTheDocument();
  });

  it("saves one reviewed interim responder without assigning inventory and keeps the request key across a lost response", async () => {
    const user = userEvent.setup();
    const id = "976859ee-8691-4a4a-b26e-201c844fddbb";
    const owner = {
      tenant_id: "tenant-29",
      kind: "user",
      id,
      name: "Noor",
      email: "noor@example.test",
      escalation_chain: ["backup"],
      ownership_current: true,
      application_id: "payments",
    };
    apiMock.owners.mockResolvedValue([
      owner,
      { ...owner, id: "other", tenant_id: "different", name: "Other workspace" },
      { ...owner, id: "unattested", name: "Incomplete", ownership_current: false },
    ]);
    apiMock.owner.mockResolvedValue({ ...owner, expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: true } });
    apiMock.changeExpiryCoverage.mockRejectedValueOnce(new Error("Connection closed")).mockResolvedValue({ responder_id: id, revision: "r1" });
    renderOwners();
    const panel = within(await screen.findByRole("region", { name: "Unassigned certificate alerts" }));
    await user.click(await panel.findByRole("button", { name: "Review coverage" }));
    const list = panel.getByRole("combobox", { name: "Interim responder" });
    expect(within(list).queryByRole("option", { name: /Other workspace|Incomplete/ })).toBeNull();
    await user.selectOptions(list, id);
    expect(await panel.findByText(/Primary and backup are eligible/i)).toBeInTheDocument();
    expect(apiMock.changeExpiryCoverage).not.toHaveBeenCalled();
    const save = panel.getByRole("button", { name: "Save coverage" });
    await user.click(save);
    expect(await panel.findByRole("alert")).toBeInTheDocument();
    apiMock.expiryCoverage.mockResolvedValue({ responder_id: id, revision: "r1" });
    await user.click(save);
    expect(await panel.findByText("Interim responder is Noor.")).toBeInTheDocument();
    expect(apiMock.changeExpiryCoverage).toHaveBeenCalledTimes(2);
    expect(apiMock.changeExpiryCoverage.mock.calls[0]).toEqual([
      { action: "assign", responder_id: id, previous_revision: "" },
      expect.any(String),
      { tenant_id: "tenant-29", subject: "operator-29" },
    ]);
    expect(apiMock.changeExpiryCoverage.mock.calls[1]).toEqual(apiMock.changeExpiryCoverage.mock.calls[0]);
    expect(apiMock.createOwner).not.toHaveBeenCalled();
  });
  it("keeps an unreadable coverage setting distinct from an empty one", async () => {
    apiMock.expiryCoverage.mockRejectedValue(new Error("unavailable"));
    renderOwners();
    const panel = within(await screen.findByRole("region", { name: "Unassigned certificate alerts" }));
    expect(await panel.findByText("Could not check interim coverage.")).toBeInTheDocument();
    expect(panel.queryByText("No interim responder assigned.")).toBeNull();
    expect(panel.queryByRole("button", { name: "Review coverage" })).toBeNull();
  });
  it("does not read interim coverage without notification access", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["owners:read", "owners:write"], subject: "editor", tenant_id: "tenant-29" });
    renderOwners();
    await screen.findByRole("heading", { level: 1, name: "Ownership" });
    expect(screen.queryByRole("region", { name: "Unassigned certificate alerts" })).toBeNull();
    expect(apiMock.expiryCoverage).not.toHaveBeenCalled();
  });

  it("answers accountability before revealing owner machinery", async () => {
    const user = userEvent.setup();
    renderOwners();

    expect(await screen.findByRole("heading", { level: 1, name: "Ownership" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^Ownership$/ })).toHaveAttribute("href", "/owners");
    expect(screen.getByText("Which team is accountable for every identity and credential.", { exact: true })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { level: 2, name: "1 asset needs accountable ownership" })).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Accountability hierarchy" })).toHaveTextContent("Platform team");
    expect(screen.getByRole("table", { name: "Ownership action queue" })).toHaveTextContent("unowned deployer token");

    const actions = screen.getByTestId("page-depth-operate");
    expect(within(actions).getAllByRole("button")).toHaveLength(1);
    const assign = within(actions).getByRole("button", { name: /^Add owner$/ });
    expect(screen.queryByRole("searchbox", { name: "Search owners" })).not.toBeInTheDocument();

    const disclosures = [
      "Owner records, inheritance, and attestations",
      "Coverage gaps and temporary exceptions",
      "Sources, disagreements, and review history",
    ].map((title) => screen.getByText(title, { exact: true }).closest("details"));
    expect(disclosures.every((details) => details && !details.hasAttribute("open"))).toBe(true);

    await user.click(assign);
    const assignDialog = screen.getByRole("dialog");
    expect(within(assignDialog).getByRole("heading", { level: 2, name: "Add owner" })).toBeInTheDocument();
    expect(assignDialog).toHaveClass("max-h-[calc(100dvh-2rem)]", "overflow-y-auto", "overscroll-contain");
    expect(assignDialog).not.toHaveClass("motion-safe:animate-panel-in");
    expect(screen.getByText(/Create the accountable owner record first/, { exact: false })).toBeInTheDocument();
    expect(screen.getByLabelText("Name")).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "Cancel" }));

    await user.click(screen.getByText("Owner records, inheritance, and attestations", { exact: true }));
    expect(await screen.findByRole("searchbox", { name: "Search owners" })).toBeVisible();
    expect(screen.getByRole("table", { name: "Credential owners" })).toHaveTextContent("Platform team");

    await user.click(screen.getByText("Sources, disagreements, and review history", { exact: true }));
    expect(await screen.findByRole("table", { name: "NHI ownership attribution" })).toHaveTextContent("unowned deployer token");
    expect(screen.getByText(/Human attestation is never overwritten by an import/, { exact: false })).toBeInTheDocument();
  });

  it("shows the same selected-zone date in the hierarchy and owner record", async () => {
    const user = userEvent.setup();
    apiMock.owners.mockResolvedValueOnce([
      {
        id: "owner-platform",
        name: "Platform team",
        kind: "team",
        application_id: "APP-29",
        environment: "production",
        ownership_complete: true,
        ownership_attested: true,
        ownership_current: true,
        ownership_attestation_due_at: "2026-12-29T01:23:38Z",
        ownership_source: "service-now",
        ownership_source_observed_at: "2026-12-29T01:23:38Z",
      },
    ]);
    renderOwners("America/New_York");
    const hierarchy = within(await screen.findByRole("region", { name: "Accountability hierarchy" }));
    expect(hierarchy.getByText("Current until Dec 28, 2026")).toBeInTheDocument();
    await user.click(screen.getByText("Owner records, inheritance, and attestations", { exact: true }));
    const record = within(screen.getByRole("table", { name: "Credential owners" })).getByRole("row", { name: /Platform team/ });
    expect(record).toHaveTextContent("Current until Dec 28, 2026");
    expect(record).toHaveTextContent("service-now, last seen Dec 28, 2026");
  });

  it("attests a new owner as part of creating it, so deployments are not refused later", async () => {
    const user = userEvent.setup();
    const created = {
      id: "owner-new",
      name: "Partner Lab Web Team",
      kind: "team",
      application_id: "lab",
      environment: "test",
      tenant_id: "tenant-29",
      ownership_complete: true,
      ownership_attested: false,
      ownership_current: false,
    };
    apiMock.createOwner.mockResolvedValue(created);
    apiMock.attestOwner.mockResolvedValue({ ...created, ownership_attested: true, ownership_current: true });
    renderOwners();
    await screen.findByRole("heading", { level: 1, name: "Ownership" });

    await user.click(screen.getByRole("button", { name: /^Add owner$/ }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByRole("checkbox", { name: /I attest this ownership record is current/ })).toBeChecked();
    await user.type(within(dialog).getByLabelText("Name"), "Partner Lab Web Team");
    await user.click(within(dialog).getByRole("button", { name: "Create owner" }));

    expect(await within(dialog).findByText("Enter the application ID to attest this owner.")).toBeInTheDocument();
    expect(within(dialog).getByText("Enter the environment to attest this owner.")).toBeInTheDocument();
    expect(within(dialog).getByLabelText("Application ID")).toHaveFocus();
    expect(apiMock.createOwner).not.toHaveBeenCalled();
    expect(apiMock.attestOwner).not.toHaveBeenCalled();
    await user.type(within(dialog).getByLabelText("Application ID"), " lab ");
    await user.type(within(dialog).getByLabelText("Environment"), "   ");
    await user.click(within(dialog).getByRole("button", { name: "Create owner" }));
    expect(apiMock.createOwner).not.toHaveBeenCalled();
    await user.type(within(dialog).getByLabelText("Environment"), "test ");
    await user.click(within(dialog).getByRole("button", { name: "Create owner" }));
    const actor = { tenant_id: "tenant-29", subject: "operator-29" };
    await waitFor(() => expect(apiMock.attestOwner).toHaveBeenCalledWith("owner-new", expect.any(String), actor));
    expect(apiMock.createOwner).toHaveBeenCalledWith(
      expect.objectContaining({ name: "Partner Lab Web Team", application_id: "lab", environment: "test" }),
      expect.any(String),
      actor,
    );
    expect(apiMock.createOwner.mock.calls[0][1]).not.toBe(apiMock.attestOwner.mock.calls[0][1]);
    expect(apiMock.createOwner).toHaveBeenCalledTimes(1);
    expect(apiMock.createOwner.mock.invocationCallOrder[0]).toBeLessThan(apiMock.attestOwner.mock.invocationCallOrder[0]);
  });

  it("recovers the exact saved record if attestation fails without offering to create it again", async () => {
    const user = userEvent.setup();
    const created = {
      id: "owner-stored",
      tenant_id: "tenant-29",
      kind: "user",
      name: "Operator",
      application_id: "app",
      environment: "lab",
      ownership_complete: true,
      ownership_attested: false,
      ownership_current: false,
    };
    apiMock.createOwner.mockImplementation(async () => {
      apiMock.owners.mockResolvedValue([created]);
      return created;
    });
    apiMock.attestOwner.mockRejectedValueOnce(new Error("confirmation interrupted"));
    renderOwners();
    await user.click(await screen.findByRole("button", { name: "Add owner" }));
    const dialog = within(await screen.findByRole("dialog"));
    await user.type(dialog.getByLabelText("Name"), "Operator");
    await user.selectOptions(dialog.getByLabelText("Owner kind"), "user");
    await user.type(dialog.getByLabelText("Application ID"), "app");
    await user.type(dialog.getByLabelText("Environment"), "lab");
    await user.click(dialog.getByRole("button", { name: "Create owner" }));
    expect(await dialog.findByRole("alert")).toHaveTextContent(/owner saved/i);
    expect(dialog.getByRole("alert")).toHaveTextContent("owner-stored");
    expect(dialog.queryByRole("button", { name: "Create owner" })).not.toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Review saved owner" }));
    const target = await screen.findByRole("searchbox", { name: "Search owners" });
    expect(target).toHaveValue("owner-stored");
    const row = within(screen.getByRole("table", { name: "Credential owners" })).getByRole("row", { name: /Operator/ });
    expect(row).toHaveTextContent("Needs attestation");
    apiMock.attestOwner.mockResolvedValueOnce({ ...created, ownership_current: true, ownership_attested: true });
    await user.click(within(row).getByRole("button", { name: "Attest" }));
    await waitFor(() => expect(apiMock.attestOwner).toHaveBeenCalledTimes(2));
    expect(apiMock.attestOwner.mock.calls.map((args) => args[0])).toEqual(["owner-stored", "owner-stored"]);
    expect(apiMock.createOwner).toHaveBeenCalledTimes(1);
  });

  it("retains the request key when a contact save response is lost and resets the attestation choice for a new person", async () => {
    const user = userEvent.setup();
    apiMock.createOwner
      .mockRejectedValueOnce(new Error("response lost"))
      .mockResolvedValueOnce({ id: "once", tenant_id: "tenant-29", kind: "team", name: "Once", ownership_current: false });
    renderOwners();
    await user.click(await screen.findByRole("button", { name: "Add owner" }));
    const dialog = within(await screen.findByRole("dialog"));
    await user.type(dialog.getByLabelText("Name"), "Once");
    await user.click(dialog.getByRole("checkbox"));
    await user.click(dialog.getByRole("button", { name: "Create owner" }));
    expect(await dialog.findByRole("alert")).toHaveTextContent(/response lost/);
    await user.click(dialog.getByRole("button", { name: "Create owner" }));
    await screen.findByText("Owner created", { exact: true });
    expect(apiMock.createOwner.mock.calls[0][1]).toBeTruthy();
    expect(apiMock.createOwner.mock.calls[0]).toEqual(apiMock.createOwner.mock.calls[1]);
    expect(apiMock.attestOwner).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Add owner" }));
    expect(within(await screen.findByRole("dialog")).getByRole("checkbox")).toBeChecked();
  });

  it("leaves attestation to a later human only when the person opts out", async () => {
    const user = userEvent.setup();
    apiMock.createOwner.mockResolvedValue({
      id: "owner-later",
      tenant_id: "tenant-29",
      name: "Later team",
      kind: "team",
      ownership_complete: false,
      ownership_attested: false,
      ownership_current: false,
    });
    renderOwners();
    await screen.findByRole("heading", { level: 1, name: "Ownership" });

    await user.click(screen.getByRole("button", { name: /^Add owner$/ }));
    const dialog = screen.getByRole("dialog");
    await user.click(within(dialog).getByRole("checkbox", { name: /I attest this ownership record is current/ }));
    await user.type(within(dialog).getByLabelText("Name"), "Later team");
    await user.click(within(dialog).getByRole("button", { name: "Create owner" }));

    await waitFor(() => expect(apiMock.createOwner).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Owner created", { exact: true })).toBeInTheDocument();
    expect(apiMock.attestOwner).not.toHaveBeenCalled();
  });

  it("keeps the exact expert evidence named but closed on first view", async () => {
    const user = userEvent.setup();
    renderOwners();
    await screen.findByRole("heading", { level: 1, name: "Ownership" });

    const technical = screen.getByTestId("page-depth-prove");
    expect(technical).not.toHaveAttribute("open");
    await user.click(within(technical).getByText("Show exact evidence", { exact: true }));
    expect(technical).toHaveTextContent("Rules, inheritance, exceptions, review history.");
  });

  it("imports a reviewed CSV in the ownership sources disclosure and shows the refused count", async () => {
    const user = userEvent.setup();
    apiMock.importOwnership.mockResolvedValue({
      applied: 1,
      unchanged: 0,
      conflicts: [{ field: "service" }],
      detail: "",
      guidance: "Review the disagreement.",
    });
    renderOwners();
    await screen.findByRole("heading", { level: 1, name: "Ownership" });
    await user.click(screen.getByText("Sources, disagreements, and review history", { exact: true }));
    const csv = "owner,service,source_ref\nPlatform team,new-service,qa-row\n";
    const file = new File([csv], "ownership.csv", { type: "text/csv" });
    await user.upload(screen.getByLabelText("Choose ownership CSV"), file);
    expect(await screen.findByText(/ownership.csv/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Apply CSV import" }));
    await waitFor(() => expect(apiMock.importOwnership).toHaveBeenCalledWith(csv, expect.any(String)));
    expect(await screen.findByText(/1 applied, 0 unchanged, 1 disagreement/)).toBeInTheDocument();
  });

  it("keeps ownership evidence readable without offering administrator actions to a viewer", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["owners:read"], subject: "viewer-29", tenant_id: "tenant-29" });
    apiMock.ownershipConflicts.mockResolvedValue({
      items: [{ id: "conflict-1", current_value: "Platform", incoming_value: "Data", current_attested: true, why: "Current assignment preserved for review." }],
      refused: 1,
      guidance: "",
    });
    apiMock.ownershipExceptions.mockResolvedValue([
      {
        id: "evidence-29",
        identity_id: "unowned",
        active: true,
        reason: "Emergency review through the next shift",
        granted_by: "duty",
        expires_at: "2099-12-16T01:00:00Z",
      },
    ]);
    const user = userEvent.setup();
    renderOwners();
    const queue = await screen.findByRole("table", { name: "Ownership action queue" });
    expect(queue).toHaveTextContent("unowned deployer token");
    expect(screen.getByRole("region", { name: "Accountability hierarchy" })).toHaveTextContent("Platform team");
    await user.click(screen.getByText("Owner records, inheritance, and attestations", { exact: true }));
    expect(await screen.findByRole("table", { name: "Credential owners" })).toHaveTextContent("Platform team");
    await user.click(screen.getByText("Coverage gaps and temporary exceptions", { exact: true }));
    expect(await screen.findByRole("button", { name: "Inspect exception history" })).toBeVisible();
    expect(await screen.findByRole("button", { name: "Inspect exception history for unowned deployer token" })).toBeVisible();
    await user.click(screen.getByText("Sources, disagreements, and review history", { exact: true }));
    expect(await screen.findByText("Current assignment preserved for review.")).toBeVisible();
    expect(screen.queryByLabelText("Why was this decided? (required)")).not.toBeInTheDocument();
    expect(within(queue).queryByRole("checkbox")).not.toBeInTheDocument();
    expect(
      screen.queryAllByRole("button", { name: /^(Add owner|Assign .+|Reassign .+|Edit|Delete|Re-attest|Attest|Grant temporary exception|Revoke exception)$/i }),
    ).toHaveLength(0);
    expect(screen.getByText(/you have read-only access to ownership/i)).toBeVisible();
    expect(screen.getByText(/compare the record IDs/i)).toBeVisible();
    expect(screen.getByText(/check who owns each service/i)).toBeVisible();
    expect(screen.getByText(/review who granted each exception/i)).toBeVisible();
    expect(screen.queryByText(/Assign gaps or show all assets|Re-attest a record when|Fix the owner record first/i)).not.toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Assets shown" }), "certificate-people");
    expect(screen.getByText(/compare the record IDs/i)).toBeVisible();
    expect(screen.queryByText(/Choose a person responsible for these records/i)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Inspect exception history for unowned deployer token" }));
    const history = within(await screen.findByRole("dialog"));
    expect(await history.findByText("Emergency review through the next shift")).toBeVisible();
    expect(apiMock.ownershipExceptions).toHaveBeenCalledWith("unowned");
    expect(history.queryByRole("button", { name: "Revoke exception" })).not.toBeInTheDocument();
    expect(apiMock.updateOwner).not.toHaveBeenCalled();
    expect(apiMock.createOwner).not.toHaveBeenCalled();
    expect(apiMock.deleteOwner).not.toHaveBeenCalled();
  });

  it("shows a reader how to get help when there are no owner records", async () => {
    const user = userEvent.setup();
    apiMock.me.mockResolvedValue({ permissions: ["owners:read", "nhi:read"], subject: "viewer-29", tenant_id: "tenant-29" });
    apiMock.owners.mockResolvedValue([]);
    renderOwners();
    await user.click(await screen.findByText("Owner records, inheritance, and attestations", { exact: true }));
    expect(await screen.findByText("Ask someone with permission to edit owners to add the first contact.")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Add owner" })).not.toBeInTheDocument();
    expect(apiMock.createOwner).not.toHaveBeenCalled();
  });

  it("does not offer the CSV write to a read-only owner viewer", async () => {
    const user = userEvent.setup();
    apiMock.me.mockResolvedValue({ permissions: ["owners:read"], subject: "viewer-29", tenant_id: "tenant-29" });
    renderOwners();
    await screen.findByRole("heading", { level: 1, name: "Ownership" });
    await user.click(screen.getByText("Sources, disagreements, and review history", { exact: true }));
    expect(screen.queryByLabelText("Choose ownership CSV")).not.toBeInTheDocument();
  });

  it("retries an uncertain import with the same reviewed bytes and key", async () => {
    const user = userEvent.setup();
    apiMock.importOwnership.mockRejectedValueOnce(new Error("response lost")).mockResolvedValueOnce({
      applied: 1,
      unchanged: 0,
      conflicts: [],
      detail: "",
      guidance: "",
    });
    renderOwners();
    await screen.findByRole("heading", { level: 1, name: "Ownership" });
    await user.click(screen.getByText("Sources, disagreements, and review history", { exact: true }));
    const csv = "owner,service\nPlatform team,new-service\n";
    await user.upload(screen.getByLabelText("Choose ownership CSV"), new File([csv], "retry.csv", { type: "text/csv" }));
    await screen.findByText(/retry.csv/);
    await user.click(screen.getByRole("button", { name: "Apply CSV import" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("response lost");
    await user.click(screen.getByRole("button", { name: "Apply CSV import" }));
    await waitFor(() => expect(apiMock.importOwnership).toHaveBeenCalledTimes(2));
    expect(apiMock.importOwnership.mock.calls[1]).toEqual(apiMock.importOwnership.mock.calls[0]);
  });

  it("does not turn an empty inventory into a success claim", async () => {
    apiMock.owners.mockResolvedValue([]);
    apiMock.ownershipAttribution.mockResolvedValue({
      generated_at: "2026-08-21T08:00:00Z",
      summary: { total: 0, attributed: 0, orphaned: 0 },
      coverage: [],
      items: [],
    });
    renderOwners();

    expect(await screen.findByRole("heading", { level: 2, name: "No identities or credentials are known yet" })).toBeInTheDocument();
    expect(screen.queryByText("Every known identity and credential has an owner", { exact: true })).not.toBeInTheDocument();
  });
});
