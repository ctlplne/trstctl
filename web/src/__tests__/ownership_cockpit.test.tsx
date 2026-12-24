import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { axe } from "vitest-axe";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppRoutes } from "@/App";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn(),
    owners: vi.fn(),
    expiryCoverage: vi.fn(),
    changeExpiryCoverage: vi.fn(),
    owner: vi.fn(),
    ownershipAttribution: vi.fn(),
    unownedIdentities: vi.fn(),
    createOwner: vi.fn(),
    updateOwner: vi.fn(),
    deleteOwner: vi.fn(),
    attestOwner: vi.fn(),
    assignOwnership: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function renderOwners(path = "/owners") {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ThemeProvider>,
  );
}

describe("ownership operations cockpit", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.expiryCoverage.mockResolvedValue({ responder_id: "", revision: "" });
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "operator-ownership", tenant_id: "tenant-1" });
    apiMock.owners.mockResolvedValue([
      {
        id: "owner-platform",
        tenant_id: "tenant-1",
        kind: "team",
        name: "Platform Trust",
        email: "platform@example.test",
        application_id: "APP-PLATFORM",
        service: "Trust platform",
        business_unit: "Engineering",
        environment: "production",
        escalation_chain: ["platform-oncall@example.test", "security@example.test"],
        ownership_attested: true,
        ownership_complete: true,
        ownership_current: true,
        ownership_attestation_due_at: "2026-11-20T12:00:00Z",
        ownership_source: "service-now",
        ownership_source_observed_at: "2026-08-24T11:30:00Z",
      },
      {
        id: "owner-mobile",
        tenant_id: "tenant-1",
        kind: "service",
        name: "Mobile MDM",
        application_id: "APP-MDM",
        service: "Device enrollment",
        business_unit: "Product",
        environment: "production",
        escalation_chain: [],
        ownership_attested: false,
        ownership_complete: true,
        ownership_current: false,
      },
    ]);
    apiMock.ownershipAttribution.mockResolvedValue({
      generated_at: "2026-08-24T12:00:00Z",
      summary: { total: 5, attributed: 3, orphaned: 2, team: 2, service: 1 },
      coverage: ["team_owner", "service_owner", "orphaned"],
      items: [
        {
          id: "identity/identity-api",
          tenant_id: "tenant-1",
          kind: "certificate",
          source: "identity",
          display_name: "api.prod.example",
          owner: { id: "owner-platform", tenant_id: "tenant-1", kind: "team", name: "Platform Trust", email: "platform@example.test" },
          attribution_status: "attributed",
          attribution_source: "owner_id",
          attribution_evidence: ["owner_id:owner-platform"],
          created_at: "2026-08-24T10:00:00Z",
        },
        {
          id: "certificate/cert-api",
          tenant_id: "tenant-1",
          kind: "certificate",
          source: "certificate_inventory",
          display_name: "CN=api.prod.example",
          owner: { id: "owner-platform", tenant_id: "tenant-1", kind: "team", name: "Platform Trust", email: "platform@example.test" },
          attribution_status: "attributed",
          attribution_source: "owner_id",
          attribution_evidence: ["owner_id:owner-platform"],
          created_at: "2026-08-24T10:00:00Z",
        },
        {
          id: "agent/agent-1",
          tenant_id: "tenant-1",
          kind: "agent",
          source: "agent_fleet",
          display_name: "prod-relay-1",
          owner: { id: "owner-mobile", tenant_id: "tenant-1", kind: "service", name: "Mobile MDM" },
          attribution_status: "attributed",
          attribution_source: "asset_override",
          attribution_evidence: ["ownership.assignment:owner-mobile"],
          created_at: "2026-08-24T10:00:00Z",
        },
        {
          id: "finding/finding-token",
          tenant_id: "tenant-1",
          kind: "token",
          source: "discovery_finding",
          display_name: "unowned deploy token",
          attribution_status: "orphaned",
          attribution_source: "unattributed",
          attribution_evidence: [],
          created_at: "2026-08-24T10:00:00Z",
        },
        {
          id: "identity/identity-worker",
          tenant_id: "tenant-1",
          kind: "workload_identity",
          source: "identity",
          display_name: "payments worker",
          attribution_status: "orphaned",
          attribution_source: "unattributed",
          attribution_evidence: [],
          created_at: "2026-08-24T10:00:00Z",
        },
      ],
    });
    apiMock.unownedIdentities.mockResolvedValue({
      counts: {
        no_owner: 1,
        owner_missing_application_model: 0,
        ownership_never_attested: 1,
        ownership_attestation_stale: 0,
      },
      items: [
        { identity_id: "identity-worker", name: "payments worker", reason: "no_owner", detail: "No owner is assigned." },
        { identity_id: "identity-mobile", name: "mobile issuer", reason: "ownership_never_attested", detail: "Owner review is missing." },
      ],
      guidance: "Assign durable teams and review them on schedule.",
    });
    apiMock.assignOwnership.mockResolvedValue({
      owner_id: "owner-platform",
      assigned: ["finding/finding-token", "identity/identity-worker"],
      assigned_at: "2026-08-24T12:10:00Z",
      assigned_by: "operator-ownership",
    });
  });

  it("distinguishes unowned certificates with the same name in the default queue", async () => {
    const original = await apiMock.ownershipAttribution();
    const unassigned = { ...original.items[1], owner: undefined, attribution_status: "orphaned", attribution_source: "none", attribution_evidence: [] };
    apiMock.ownershipAttribution.mockResolvedValue({ ...original, items: [unassigned, { ...unassigned, id: "certificate/next" }] });
    renderOwners();
    const queue = within(await screen.findByRole("table", { name: "Ownership action queue" }));
    expect(queue.getAllByText("CN=api.prod.example")).toHaveLength(2);
    for (const id of ["certificate/cert-api", "certificate/next"]) {
      const row = queue.getByText(id).closest("tr");
      expect(row).toBeTruthy();
      expect(within(row!).getByRole("checkbox", { name: "Select CN=api.prod.example " + id })).toBeVisible();
    }
    const user = userEvent.setup();
    await user.click(queue.getByRole("checkbox", { name: "Select CN=api.prod.example certificate/next" }));
    expect(queue.getByRole("checkbox", { name: "Select CN=api.prod.example certificate/cert-api" })).not.toBeChecked();
    expect(queue.getByRole("checkbox", { name: "Select CN=api.prod.example certificate/next" })).toBeChecked();
    expect(apiMock.assignOwnership).not.toHaveBeenCalled();
  });

  it("shows hierarchy, accountable routes, readiness, and gap work without opening expert disclosures", async () => {
    const view = renderOwners();

    const cockpit = await screen.findByRole("region", { name: "Ownership operations" });
    expect(within(cockpit).getByRole("heading", { level: 2, name: "2 assets need accountable ownership" })).toBeInTheDocument();
    expect(within(cockpit).getByText("5", { selector: "[data-metric='known-assets']" })).toBeInTheDocument();
    expect(within(cockpit).getByText("2", { selector: "[data-metric='owner-gaps']" })).toBeInTheDocument();
    expect(within(cockpit).getByText("1", { selector: "[data-metric='review-gaps']" })).toBeInTheDocument();
    expect(within(cockpit).getByText("1", { selector: "[data-metric='route-gaps']" })).toBeInTheDocument();

    const hierarchy = within(cockpit).getByRole("region", { name: "Accountability hierarchy" });
    expect(within(hierarchy).getByRole("heading", { name: "Engineering" })).toBeInTheDocument();
    expect(within(hierarchy).getByText("Platform Trust")).toBeInTheDocument();
    expect(within(hierarchy).getByText("2 affected assets")).toBeInTheDocument();
    expect(within(hierarchy).getByText("platform@example.test → platform-oncall@example.test → security@example.test")).toBeInTheDocument();
    expect(within(hierarchy).getByText(/Current until Nov 20, 2026/)).toBeInTheDocument();
    expect(within(hierarchy).getByRole("heading", { name: "Product" })).toBeInTheDocument();
    expect(within(hierarchy).getByText("No reachable alert route")).toBeInTheDocument();

    const gaps = within(cockpit).getByRole("table", { name: "Ownership action queue" });
    expect(within(gaps).getByRole("row", { name: /unowned deploy token/i })).toHaveTextContent("No effective owner");
    expect(within(gaps).getByText("No effective owner")).toHaveClass("text-risk-critical");
    expect(within(gaps).getByRole("row", { name: /payments worker/i })).toHaveTextContent("No owner is assigned");

    expect(screen.getByText("Sources, disagreements, and review history").closest("details")).not.toHaveAttribute("open");
    expect(await axe(view.container)).toHaveNoViolations();
  });

  it("says which kinds of record were cut when the inventory holds more than it reads", async () => {
    const original = await apiMock.ownershipAttribution();
    apiMock.ownershipAttribution.mockResolvedValue({ ...original, complete: false, truncated_sources: ["certificates", "discovery_findings"] });
    renderOwners();

    const cockpit = await screen.findByRole("region", { name: "Ownership operations" });
    expect(within(cockpit).getByRole("status")).toHaveTextContent(/not complete.*certificates, discovery findings/);
  });

  it("distinguishes a current certificate assignment from gaps and checks only that person's response access", async () => {
    const original = await apiMock.ownershipAttribution();
    const people = await apiMock.owners();
    const person = { ...people[0], id: "person", kind: "user", name: "Isha Example", email: "isha@example.test" };
    apiMock.owners.mockResolvedValue([...people, person]);
    apiMock.ownershipAttribution.mockResolvedValue({
      ...original,
      items: [{ ...original.items[1], owner: person }, ...original.items.filter((item: { id: string }) => item.id !== "certificate/cert-api")],
    });
    apiMock.owner.mockResolvedValue({
      ...person,
      expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: true },
      expiry_response_access: { primary: "granted", next_backup: "missing" },
    });
    renderOwners("/owners?certificate=cert-api");
    const queue = within(await screen.findByRole("table", { name: "Ownership action queue" }));
    expect(queue.getByRole("columnheader", { name: "Ownership status" })).toBeVisible();
    const assigned = queue.getByText("Currently owned by Isha Example");
    expect(assigned.closest("td")).not.toHaveClass("text-risk-critical");
    expect(queue.getByText("person", { exact: true })).toBeVisible();
    expect(await queue.findByText("Primary has alert response permissions.")).toBeVisible();
    expect(queue.getByText("Next backup lacks alert response permissions.")).toBeVisible();
    expect(queue.getByRole("link", { name: "Review alert contacts (opens in new tab)" })).toHaveAttribute("href", "/owners?owner=person");
    expect(apiMock.owner).toHaveBeenCalledTimes(1);
    expect(apiMock.owner).toHaveBeenCalledWith("person");
    expect(apiMock.assignOwnership).not.toHaveBeenCalled();
  });
  it("lets a reader identify the current contact without inspecting response permissions", async () => {
    apiMock.me.mockResolvedValue({ permissions: ["owners:read", "nhi:read", "notifications:read"], subject: "reader", tenant_id: "tenant-1" });
    renderOwners("/owners?certificate=cert-api");
    const queue = within(await screen.findByRole("table", { name: "Ownership action queue" }));
    expect(queue.getByText("Currently owned by Platform Trust")).toBeVisible();
    expect(queue.getByText(/Only a person can be the primary recipient/)).toBeVisible();
    expect(queue.getByText(/Checking recipients requires permission/)).toBeVisible();
    expect(queue.getByText("owner-platform", { exact: true })).toBeVisible();
    expect(apiMock.owner).not.toHaveBeenCalled();
    expect(queue.queryByRole("button", { name: "Change owner" })).not.toBeInTheDocument();
  });

  it("focuses on the exact certificate from an expiry warning even when a namesake sorts first", async () => {
    const user = userEvent.setup();
    const original = await apiMock.ownershipAttribution();
    const existing = original.items[1];
    const people = await apiMock.owners();
    const person = { ...people[0], id: "person", name: "Isha Example", kind: "user", email: "isha@example.test" };
    apiMock.owners.mockResolvedValue([...people, person]);
    apiMock.ownershipAttribution.mockResolvedValue({
      ...original,
      items: [
        { ...existing, id: existing.id + "-different" },
        { ...existing, owner: person },
      ],
    });
    renderOwners("/owners?certificate=cert-api");
    const panel = within(await screen.findByRole("region", { name: "Ownership operations" }));
    const queue = within(panel.getByRole("table", { name: "Ownership action queue" }));
    expect(queue.getAllByRole("row")).toHaveLength(2);
    expect(queue.getByText("certificate/cert-api")).toBeInTheDocument();
    expect(panel.getByLabelText("Find an asset")).toHaveValue("certificate/cert-api");
    expect(apiMock.assignOwnership).not.toHaveBeenCalled();
    await user.click(queue.getByRole("button", { name: "Change owner" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.getByLabelText("Accountable owner")).toHaveValue("");
    expect(dialog.getByRole("option", { name: /Isha Example/ })).toBeInTheDocument();
    expect(dialog.queryByRole("option", { name: /Platform Trust/ })).not.toBeInTheDocument();
  });

  it("does not fall back to a different certificate when the alert target is gone", async () => {
    renderOwners("/owners?certificate=cert-ap");
    const panel = within(await screen.findByRole("region", { name: "Ownership operations" }));
    expect(panel.getByText(/cannot find the exact certificate/i)).toBeInTheDocument();
    expect(panel.queryByRole("table", { name: "Ownership action queue" })).not.toBeInTheDocument();
    expect(apiMock.assignOwnership).not.toHaveBeenCalled();
  });

  it("distinguishes an attributed certificate from a named person and from a tested alert route", async () => {
    const user = userEvent.setup();
    const original = await apiMock.ownershipAttribution();
    const owners = await apiMock.owners();
    const person = { ...owners[0], id: "owner-person", kind: "user", name: "Isha Example", email: "isha@example.test" };
    apiMock.owners.mockResolvedValue([...owners, person]);
    const assigned = original.items[1];
    apiMock.ownershipAttribution.mockResolvedValue({
      ...original,
      summary: { total: 2, attributed: 2, team: 1, user: 1, human_owner: 1 },
      items: [assigned, { ...assigned, id: "certificate/second", owner: person, display_name: "CN=second.prod.example" }],
    });
    renderOwners();
    const panel = within(await screen.findByRole("region", { name: "Ownership operations" }));
    expect(panel.getByText("0", { selector: "[data-metric='owner-gaps']" })).toBeInTheDocument();
    expect(panel.queryByText("Every known asset has an accountable owner")).not.toBeInTheDocument();
    expect(panel.getByText("Missing contact details")).toBeInTheDocument();
    expect(panel.getByRole("link", { name: "Check alert delivery" })).toHaveAttribute("href", "/notifications");
    await user.selectOptions(panel.getByLabelText("Assets shown"), "certificate-people");
    const queue = within(panel.getByRole("table", { name: "Ownership action queue" }));
    expect(queue.getByText(assigned.display_name)).toBeInTheDocument();
    expect(queue.queryByText("CN=second.prod.example")).not.toBeInTheDocument();
    await user.click(queue.getByRole("button", { name: "Change owner" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Assign accountable owner" }));
    expect(dialog.getByLabelText("Accountable owner")).toHaveValue("");
    expect(dialog.getByRole("option", { name: /Isha Example/ })).toBeInTheDocument();
    expect(dialog.queryByRole("option", { name: /Platform Trust/ })).not.toBeInTheDocument();
  });

  it("checks the selected person's expiry routes without sending or letting a late result approve somebody else", async () => {
    const user = userEvent.setup();
    const [base] = await apiMock.owners();
    const first = { ...base, id: "test-alex", name: "Alex Example", kind: "user", email: "alex@example.test" };
    const second = { ...base, id: "test-casey", name: "Casey Example", kind: "user", email: "", escalation_chain: [] };
    apiMock.owners.mockResolvedValue([first, second]);
    let finish!: (owner: unknown) => void;
    apiMock.owner
      .mockReturnValueOnce(
        new Promise((resolve) => {
          finish = resolve;
        }),
      )
      .mockResolvedValueOnce({ ...second, expiry_readiness: { status: "disabled", primary_eligible: false, backup_eligible: false } });
    renderOwners();
    const panel = within(await screen.findByRole("region", { name: "Ownership operations" }));
    await user.selectOptions(panel.getByLabelText("Assets shown"), "certificate-people");
    const queue = within(panel.getByRole("table", { name: "Ownership action queue" }));
    await user.click(queue.getAllByRole("button", { name: "Change owner" })[0]);
    const dialog = within(await screen.findByRole("dialog", { name: "Assign accountable owner" }));
    const selection = dialog.getByLabelText("Accountable owner");
    await user.selectOptions(selection, first.id);
    expect(dialog.getByText("Checking personal expiry alerts…")).toBeInTheDocument();
    await user.selectOptions(selection, second.id);
    expect(await dialog.findByText("Personal expiry email is disabled.")).toBeInTheDocument();
    expect(dialog.getByText(/No personal email is saved for Casey Example/)).toBeInTheDocument();
    await act(async () => finish({ ...first, expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: true } }));
    expect(dialog.queryByText("Primary and backup are eligible.")).not.toBeInTheDocument();
    expect(dialog.getByText("Personal expiry email is disabled.")).toBeInTheDocument();
    expect(apiMock.owner.mock.calls.map((call) => call[0])).toEqual([first.id, second.id]);
    const reason = dialog.getByLabelText("Why is this ownership correct?");
    await user.type(reason, "Verify availability before assigning");
    const review = dialog.getByRole("link", { name: /Review alert contacts/ });
    expect(review).toHaveAttribute("href", "/owners?owner=" + second.id);
    await user.click(review);
    expect(screen.queryByRole("region", { name: "Alert contacts for Casey Example", hidden: true })).not.toBeInTheDocument();
    expect(reason).toHaveValue("Verify availability before assigning");
    expect(review).toHaveAttribute("target", "_blank");
    expect(review).toHaveAttribute("rel", expect.stringContaining("noopener"));
    expect(apiMock.assignOwnership).not.toHaveBeenCalled();
  });

  it("separates receiving an expiry email from having both permissions to respond", async () => {
    const user = userEvent.setup();
    const [base] = await apiMock.owners();
    const person = { ...base, kind: "user", name: "Casey Example", email: "casey@example.test" };
    apiMock.owners.mockResolvedValue([person]);
    const mail = { ...person, expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: true } };
    apiMock.owner
      .mockResolvedValueOnce({ ...mail, expiry_response_access: { primary: "missing", next_backup: "granted" } })
      .mockResolvedValueOnce({ ...mail, expiry_response_access: { primary: "granted", next_backup: "missing" } })
      .mockResolvedValueOnce({ ...mail, expiry_response_access: { primary: "unknown", next_backup: "granted" } })
      .mockResolvedValueOnce({ ...mail, expiry_response_access: { primary: "granted", next_backup: "private-role-name" } })
      .mockResolvedValueOnce(mail);
    renderOwners("/owners?owner=" + person.id);
    await screen.findByRole("region", { name: "Ownership operations" });
    const focus = within(screen.getByRole("region", { name: "Alert contacts for Casey Example" }));
    const refresh = () => user.click(focus.getByRole("button", { name: "Check again" }));
    expect(await focus.findByText("Primary and backup are eligible.")).toBeVisible();
    expect(focus.getByText(/Primary lacks alert response permissions/)).toBeVisible();
    expect(focus.getByText(/Next backup has alert response permissions/)).toBeVisible();
    await refresh();
    expect(await focus.findByText(/Next backup lacks alert response permissions/)).toBeVisible();
    expect(focus.getByText(/Primary has alert response permissions/)).toBeVisible();
    await refresh();
    expect(await focus.findByText(/Primary response permissions are unconfirmed/)).toBeVisible();
    await refresh();
    expect(await focus.findByText(/Next backup response permissions are unconfirmed/)).toBeVisible();
    expect(focus.queryByText(/private-role-name/)).toBeNull();
    await refresh();
    expect(await focus.findByText(/Primary response permissions are unconfirmed/)).toBeVisible();
    expect(focus.queryByText(/has alert response permissions/)).toBeNull();
    expect(apiMock.assignOwnership).not.toHaveBeenCalled();
  });

  it("opens the exact owner and distinguishes routing eligibility from a receipt", async () => {
    const user = userEvent.setup();
    const [base] = await apiMock.owners();
    const person = { ...base, kind: "user", name: "Casey Example", email: "casey@example.test" };
    apiMock.owners.mockResolvedValue([person, { ...person, id: "same-name", email: "other@example.test" }]);
    apiMock.owner
      .mockResolvedValueOnce({ ...person, expiry_readiness: { status: "checked", primary_eligible: false, backup_eligible: true } })
      .mockResolvedValueOnce({ ...person, expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: true } });
    renderOwners("/owners?owner=" + person.id);
    await screen.findByRole("region", { name: "Ownership operations" });
    const focus = within(screen.getByRole("region", { name: "Alert contacts for Casey Example" }));
    expect(await focus.findByText("Only a backup is eligible.")).toBeInTheDocument();
    expect(focus.getByText("casey@example.test")).toBeInTheDocument();
    expect(focus.queryByText("other@example.test")).not.toBeInTheDocument();
    await user.click(focus.getByRole("button", { name: "Check again" }));
    expect(await focus.findByText("Primary and backup are eligible.")).toBeInTheDocument();
    expect(focus.getByText(/This check sends no email/)).toBeInTheDocument();
    expect(apiMock.owner.mock.calls.map((call) => call[0])).toEqual([person.id, person.id]);
    await user.click(focus.getByRole("button", { name: "Edit alert contacts" }));
    expect(document.querySelector("#owner-edit-email")).toHaveValue("casey@example.test");
    expect(apiMock.updateOwner).not.toHaveBeenCalled();
  });

  it("does not probe notification eligibility for a reader without notification visibility", async () => {
    const [base] = await apiMock.owners();
    apiMock.me.mockResolvedValue({ permissions: ["owners:read", "owners:write"], subject: "operator-ownership", tenant_id: "tenant-1" });
    renderOwners("/owners?owner=" + base.id);
    const focus = within(await screen.findByRole("region", { name: "Alert contacts for Platform Trust" }));
    expect(focus.getByText(/Checking recipients requires permission/)).toBeInTheDocument();
    expect(apiMock.owner).not.toHaveBeenCalled();
  });
  it("never shows an eligible result returned for a different tenant, and handles failure on refresh", async () => {
    const user = userEvent.setup();
    const [base] = await apiMock.owners();
    apiMock.owner
      .mockResolvedValueOnce({ ...base, tenant_id: "other", expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: true } })
      .mockResolvedValueOnce({ ...base, email: "other@example.test", expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: true } })
      .mockRejectedValueOnce(new Error("private provider error"));
    renderOwners("/owners?owner=" + base.id);
    const focus = within(await screen.findByRole("region", { name: "Alert contacts for Platform Trust" }));
    expect(await focus.findByText("Recipient eligibility could not be checked.")).toBeInTheDocument();
    await user.click(focus.getByRole("button", { name: "Check again" }));
    expect(await focus.findByText("Recipient eligibility could not be checked.")).toBeInTheDocument();
    await user.click(focus.getByRole("button", { name: "Check again" }));
    expect(await focus.findByText("Recipient eligibility could not be checked.")).toBeInTheDocument();
    expect(focus.queryByText("Primary and backup are eligible.")).not.toBeInTheDocument();
    expect(focus.queryByText(/private provider error/)).not.toBeInTheDocument();
    expect(apiMock.owner).toHaveBeenCalledTimes(3);
  });
  it("opens a person record when a certificate needs one and there are only teams", async () => {
    const user = userEvent.setup();
    renderOwners();
    const panel = within(await screen.findByRole("region", { name: "Ownership operations" }));
    expect(panel.queryByText("Certificate records without a person")).not.toBeInTheDocument();
    await user.selectOptions(panel.getByLabelText("Assets shown"), "certificate-people");
    const queue = within(panel.getByRole("table", { name: "Ownership action queue" }));
    await user.click(queue.getAllByRole("button", { name: "Change owner" })[0]);
    const dialog = within(await screen.findByRole("dialog", { name: "Assign accountable owner" }));
    await user.click(dialog.getByRole("button", { name: "Create owner" }));
    expect(document.querySelector("#owner-edit-kind")).toHaveValue("user");
  });

  it("bulk-assigns selected real inventory records with an audit reason", async () => {
    const user = userEvent.setup();
    renderOwners();
    const cockpit = within(await screen.findByRole("region", { name: "Ownership operations" }));
    const queue = cockpit.getByRole("table", { name: "Ownership action queue" });
    await user.click(within(queue).getByRole("checkbox", { name: /select unowned deploy token/i }));
    await user.click(within(queue).getByRole("checkbox", { name: /select payments worker/i }));
    await user.click(cockpit.getByRole("button", { name: "Assign 2 selected assets" }));

    const dialog = screen.getByRole("dialog", { name: "Assign accountable owner" });
    await user.selectOptions(within(dialog).getByLabelText("Accountable owner"), "owner-platform");
    await user.type(within(dialog).getByLabelText("Why is this ownership correct?"), "Platform Trust operates both production assets.");
    await user.click(within(dialog).getByRole("button", { name: "Assign owner" }));

    expect(apiMock.assignOwnership).toHaveBeenCalledWith(
      {
        owner_id: "owner-platform",
        inventory_ids: ["finding/finding-token", "identity/identity-worker"],
        reason: "Platform Trust operates both production assets.",
      },
      expect.any(String),
      { tenant_id: "tenant-1", subject: "operator-ownership" },
    );
    expect(await screen.findByText("2 assets now belong to Platform Trust")).toBeInTheDocument();
  });

  it("filters owned inventory and hands an existing asset to another durable owner", async () => {
    const user = userEvent.setup();
    apiMock.assignOwnership.mockResolvedValueOnce({
      owner_id: "owner-mobile",
      assigned: ["identity/identity-api"],
      assigned_at: "2026-08-24T12:15:00Z",
      assigned_by: "operator-ownership",
    });
    renderOwners();
    const cockpit = within(await screen.findByRole("region", { name: "Ownership operations" }));
    await user.selectOptions(cockpit.getByLabelText("Assets shown"), "all");
    await user.selectOptions(cockpit.getByLabelText("Current owner"), "owner-platform");

    const queue = cockpit.getByRole("table", { name: "Ownership action queue" });
    const identitySelection = within(queue).getByRole("checkbox", { name: "Select api.prod.example" });
    expect(identitySelection.closest("tr")).toHaveTextContent("Currently owned by Platform Trust");
    expect(within(queue).getAllByText("No individual is assigned to this certificate.")).toHaveLength(2);
    expect(apiMock.owner).not.toHaveBeenCalled();
    expect(within(queue).queryByText("prod-relay-1")).not.toBeInTheDocument();
    await user.click(identitySelection);
    await user.click(cockpit.getByRole("button", { name: "Change owner for selected asset" }));

    const dialog = screen.getByRole("dialog", { name: "Assign accountable owner" });
    await user.selectOptions(within(dialog).getByLabelText("Accountable owner"), "owner-mobile");
    await user.type(within(dialog).getByLabelText("Why is this ownership correct?"), "Mobile MDM now operates this production identity.");
    await user.click(within(dialog).getByRole("button", { name: "Assign owner" }));

    expect(apiMock.assignOwnership).toHaveBeenCalledWith(
      {
        owner_id: "owner-mobile",
        inventory_ids: ["identity/identity-api"],
        reason: "Mobile MDM now operates this production identity.",
      },
      expect.any(String),
      { tenant_id: "tenant-1", subject: "operator-ownership" },
    );
    expect(await screen.findByText("1 asset now belongs to Mobile MDM")).toBeInTheDocument();
  });

  it("makes ownership gaps beyond the first 25 reachable and searchable", async () => {
    const user = userEvent.setup();
    apiMock.ownershipAttribution.mockResolvedValueOnce({
      generated_at: "2026-08-24T12:00:00Z",
      summary: { total: 29, attributed: 0, orphaned: 29 },
      coverage: ["orphaned"],
      items: Array.from({ length: 29 }, (_, index) => ({
        id: `agent/agent-${index + 1}`,
        tenant_id: "tenant-1",
        kind: "agent",
        source: "agent_fleet",
        display_name: `qa-agent-${String(index + 1).padStart(2, "0")}`,
        attribution_status: "orphaned",
        attribution_source: "unattributed",
        attribution_evidence: [],
        created_at: "2026-08-24T10:00:00Z",
      })),
    });

    renderOwners();
    const cockpit = within(await screen.findByRole("region", { name: "Ownership operations" }));
    const queue = cockpit.getByRole("table", { name: "Ownership action queue" });
    expect(within(queue).getAllByRole("checkbox")).toHaveLength(25);
    expect(cockpit.getByText("Showing 1–25 of 29 assets")).toBeInTheDocument();
    await user.click(cockpit.getByRole("button", { name: "Next page" }));
    expect(within(queue).getAllByRole("checkbox")).toHaveLength(4);
    expect(within(queue).getByRole("checkbox", { name: "Select qa-agent-29" })).toBeInTheDocument();
    expect(cockpit.getByText("Showing 26–29 of 29 assets")).toBeInTheDocument();

    await user.type(cockpit.getByRole("searchbox", { name: "Find an asset" }), "agent-29");
    expect(within(queue).getAllByRole("checkbox")).toHaveLength(1);
    expect(within(queue).getByRole("checkbox", { name: "Select qa-agent-29" })).toBeInTheDocument();
    expect(cockpit.getByText("Showing 1–1 of 1 assets")).toBeInTheDocument();

    apiMock.assignOwnership.mockResolvedValueOnce({
      owner_id: "owner-platform",
      assigned: ["agent/agent-29"],
      assigned_at: "2026-08-24T12:20:00Z",
      assigned_by: "operator-ownership",
    });
    await user.click(within(queue).getByRole("button", { name: "Assign owner" }));
    const dialog = screen.getByRole("dialog", { name: "Assign accountable owner" });
    expect(within(dialog).getByText(/effective owner for 1 asset\./)).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText("Why is this ownership correct?"), "Platform Trust owns this agent.");
    await user.click(within(dialog).getByRole("button", { name: "Assign owner" }));
    expect(apiMock.assignOwnership).toHaveBeenCalledWith(
      {
        owner_id: "owner-platform",
        inventory_ids: ["agent/agent-29"],
        reason: "Platform Trust owns this agent.",
      },
      expect.any(String),
      { tenant_id: "tenant-1", subject: "operator-ownership" },
    );
  });
});
