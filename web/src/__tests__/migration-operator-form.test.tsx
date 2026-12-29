import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppQueryProvider } from "@/lib/query";
import { Migration } from "@/pages/Migration";

const authorityID = "40400000-0000-4000-8000-000000000042";
const identityID = "40400000-0000-4000-8000-000000000043";
const agentID = "40400000-0000-4000-8000-000000000044";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    assessMigration: vi.fn(),
    startMigrationRun: vi.fn(),
    migrationRuns: vi.fn(),
    pauseMigrationRun: vi.fn(),
    resumeMigrationRun: vi.fn(),
    rollbackMigrationRun: vi.fn(),
    caAuthorities: vi.fn(),
    externalCAs: vi.fn(),
    identities: vi.fn(),
    agents: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function renderRoute() {
  return render(
    <AppQueryProvider>
      <Migration />
    </AppQueryProvider>,
  );
}

describe("migration operator plan", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.migrationRuns.mockResolvedValue({ items: [] });
    apiMock.caAuthorities.mockResolvedValue({ items: [{ id: authorityID, common_name: "QA new CA", status: "active" }] });
    apiMock.externalCAs.mockResolvedValue([]);
    apiMock.identities.mockResolvedValue([{ id: identityID, name: "payments TLS", kind: "x509_certificate", status: "deployed" }]);
    apiMock.agents.mockResolvedValue([{ id: agentID, name: "payments host", status: "active", presence: { state: "online" } }]);
  });

  it("builds and reviews an exact plan from served rosters, then invalidates readiness on edit", async () => {
    const user = userEvent.setup();
    apiMock.assessMigration.mockResolvedValue({
      plan_id: "payments-cutover",
      members: 1,
      migratable: 1,
      guidance: "Any unknown blocks the start of a migration.",
      unknowns: [],
      waves: [{ id: "canary", ordinal: 1, members: [identityID] }],
    });
    renderRoute();

    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    expect(await screen.findByLabelText("New CA authority")).toBeInTheDocument();
    expect(screen.queryByLabelText("Migration plan JSON")).not.toBeInTheDocument();
    await user.clear(screen.getByLabelText("Plan ID"));
    await user.type(screen.getByLabelText("Plan ID"), "payments-cutover");
    await user.selectOptions(screen.getByLabelText("New CA authority"), authorityID);
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    await user.selectOptions(screen.getByLabelText("Identity"), identityID);
    await user.selectOptions(screen.getByLabelText("Host agent"), agentID);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    expect(screen.getByText("QA new CA")).toBeInTheDocument();
    expect(screen.getByText(/payments TLS/)).toBeInTheDocument();
    expect(screen.getByText(/payments host/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    expect(apiMock.assessMigration).toHaveBeenCalledWith({
      plan_id: "payments-cutover",
      require_full_trust: true,
      waves: [{ id: "canary", ordinal: 1, members: [identityID] }],
      new_authority_id: authorityID,
      member_bindings: [{ identity_id: identityID, agent_id: agentID, trust_anchor_path: "/etc/trstctl/next-root.pem" }],
    });
    expect(await screen.findByRole("button", { name: "Start migration" })).toBeInTheDocument();
    const planSection = screen.getByText("Plan details and source mappings");
    await user.click(planSection);
    await user.click(planSection);
    await user.click(screen.getByRole("button", { name: "Previous" }));
    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(screen.getByLabelText("Plan ID")).toHaveValue("payments-cutover");
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    await user.clear(screen.getByLabelText("Trust-anchor path"));
    await user.type(screen.getByLabelText("Trust-anchor path"), "/etc/trstctl/changed-root.pem");
    expect(screen.queryByRole("button", { name: "Start migration" })).not.toBeInTheDocument();
  });

  it.each([true, false])(
    "maps a cloud certificate store to the control plane and starts it with no agent or trust path (agent enrolled: %s)",
    async (agentEnrolled) => {
      if (!agentEnrolled) apiMock.agents.mockResolvedValue([]);
      const user = userEvent.setup();
      apiMock.assessMigration.mockResolvedValue({
        plan_id: "cloud-cutover",
        members: 1,
        migratable: 1,
        guidance: "Any unknown blocks the start of a migration.",
        unknowns: [],
        waves: [{ id: "canary", ordinal: 1, members: [identityID] }],
      });
      apiMock.startMigrationRun.mockResolvedValue({ id: "run-cloud", plan_id: "cloud-cutover", status: "running", waves: [] });
      renderRoute();
      await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
      await user.type(screen.getByLabelText("Plan ID"), "cloud-cutover");
      await user.selectOptions(await screen.findByLabelText("New CA authority"), authorityID);
      await user.click(screen.getByRole("button", { name: "Map waves" }));
      await user.selectOptions(screen.getByLabelText("Identity"), identityID);
      await user.selectOptions(screen.getByLabelText("Host agent"), "control-plane");
      await user.click(screen.getByRole("button", { name: "Review exact plan" }));
      expect(screen.getByText(/Control plane \(cloud certificate store, no agent\)/)).toBeInTheDocument();
      expect(screen.queryByText("/etc/trstctl/next-root.pem")).not.toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
      await user.click(await screen.findByRole("button", { name: "Start migration" }));
      expect(apiMock.startMigrationRun).toHaveBeenCalledWith({
        plan_id: "cloud-cutover",
        new_authority_id: authorityID,
        waves: [{ id: "canary", ordinal: 1, members: [{ identity_id: identityID }] }],
      });
    },
  );

  // P3-L3: a planned CA switch can revoke each predecessor once its successor
  // is verified live; the choice is reviewed, sent, and shown on the run.
  it("starts a planned CA switch that revokes each predecessor", async () => {
    const user = userEvent.setup();
    apiMock.assessMigration.mockResolvedValue({
      plan_id: "ca-switch",
      members: 1,
      migratable: 1,
      guidance: "Any unknown blocks the start of a migration.",
      unknowns: [],
      waves: [{ id: "canary", ordinal: 1, members: [identityID] }],
      revoke_predecessors: true,
      predecessors: [{ member: identityID, serial: "4e1eed08", ca_id: "ca-platform", ca_name: "trstctl platform CA", revocable: true }],
    });
    apiMock.startMigrationRun.mockResolvedValue({ id: "run-switch", plan_id: "ca-switch", status: "running", revoke_predecessors: true, waves: [] });
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    await user.type(screen.getByLabelText("Plan ID"), "ca-switch");
    await user.selectOptions(await screen.findByLabelText("New CA authority"), authorityID);
    const revoke = screen.getByRole("checkbox", { name: /Revoke each predecessor once its successor is verified live/ });
    expect(revoke).not.toBeChecked();
    await user.click(revoke);
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    await user.selectOptions(screen.getByLabelText("Identity"), identityID);
    await user.selectOptions(screen.getByLabelText("Host agent"), agentID);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    expect(screen.getByText("Revoked once each successor is verified live")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    await user.click(await screen.findByRole("button", { name: "Start migration" }));
    expect(apiMock.startMigrationRun).toHaveBeenCalledWith({
      plan_id: "ca-switch",
      new_authority_id: authorityID,
      revoke_predecessors: true,
      waves: [{ id: "canary", ordinal: 1, members: [{ identity_id: identityID, agent_id: agentID, trust_anchor_path: "/etc/trstctl/next-root.pem" }] }],
    });
  });

  it("offers the configured vendor without first creating an unrelated local CA", async () => {
    const user = userEvent.setup();
    apiMock.caAuthorities.mockResolvedValue({ items: [] });
    apiMock.externalCAs.mockResolvedValue([{ id: "vendor-only", name: "Only issuer", status: "available", type: "digicert" }]);
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    const choice = await screen.findByRole("option", { name: /Only issuer/ });
    expect(choice).toHaveValue("external:vendor-only");
    expect(screen.getByLabelText("New CA authority")).toHaveValue("");
    expect(apiMock.startMigrationRun).not.toHaveBeenCalled();
  });

  // P3-L2 part 2: a vendor CA from the external registry can be the new
  // issuer; its root is required, reviewed, and sent apart from the authority.
  it.each([true, false])("starts a switch to a vendor CA with the vendor's root (local CA present: %s)", async (localCA) => {
    if (!localCA) apiMock.caAuthorities.mockResolvedValue({ items: [] });
    const user = userEvent.setup();
    const root = "-----BEGIN CERTIFICATE-----\nMIIBvendorroot\n-----END CERTIFICATE-----";
    apiMock.externalCAs.mockResolvedValue([
      { id: "dc-1", name: "DigiCert", type: "digicert", status: "available" },
      { id: "down-1", name: "Offline vendor", type: "sectigo", status: "unavailable" },
    ]);
    apiMock.assessMigration.mockResolvedValue({
      plan_id: "to-vendor",
      members: 1,
      migratable: 1,
      guidance: "Any unknown blocks the start of a migration.",
      unknowns: [],
      waves: [{ id: "canary", ordinal: 1, members: [identityID] }],
    });
    apiMock.startMigrationRun.mockResolvedValue({ id: "run-vendor", plan_id: "to-vendor", status: "running", waves: [] });
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    await user.type(screen.getByLabelText("Plan ID"), "to-vendor");
    const issuer = await screen.findByLabelText("New CA authority");
    expect(within(issuer).queryByRole("option", { name: /Offline vendor/ })).not.toBeInTheDocument();
    await user.selectOptions(issuer, "external:dc-1");
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    expect(await screen.findByText("Paste the vendor CA's root certificate.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Vendor root certificate/), { target: { value: root } });
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    await user.selectOptions(await screen.findByLabelText("Identity"), identityID);
    await user.selectOptions(screen.getByLabelText("Host agent"), agentID);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    expect(screen.getByText(/DigiCert \(vendor CA\)/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    await user.click(await screen.findByRole("button", { name: "Start migration" }));
    expect(apiMock.startMigrationRun).toHaveBeenCalledWith({
      plan_id: "to-vendor",
      new_external_ca_id: "dc-1",
      new_trust_anchor_pem: root,
      waves: [{ id: "canary", ordinal: 1, members: [{ identity_id: identityID, agent_id: agentID, trust_anchor_path: "/etc/trstctl/next-root.pem" }] }],
    });
  });

  // P3-L2: a switch away from a vendor CA names the vendor that revokes the
  // predecessor at review time.
  it("names the vendor that revokes a predecessor the external registry issued", async () => {
    const user = userEvent.setup();
    apiMock.assessMigration.mockResolvedValue({
      plan_id: "vendor-switch",
      members: 1,
      migratable: 1,
      guidance: "Any unknown blocks the start of a migration.",
      unknowns: [],
      waves: [{ id: "canary", ordinal: 1, members: [identityID] }],
      revoke_predecessors: true,
      predecessors: [{ member: identityID, serial: "84ee9b53", external_ca_id: "dc-1", ca_name: "DigiCert (stand-in)", revocable: true }],
    });
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    await user.type(screen.getByLabelText("Plan ID"), "vendor-switch");
    await user.selectOptions(await screen.findByLabelText("New CA authority"), authorityID);
    await user.click(screen.getByRole("checkbox", { name: /Revoke each predecessor once its successor is verified live/ }));
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    await user.selectOptions(screen.getByLabelText("Identity"), identityID);
    await user.selectOptions(screen.getByLabelText("Host agent"), agentID);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    expect(await screen.findByText(/serial 84ee9b53, revoked through DigiCert \(stand-in\)/)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Start migration" })).toBeInTheDocument();
  });

  // P3-L4: a switch is assessed as one; the review lists each certificate it
  // would revoke and the CA that revokes it, and one no trstctl CA can revoke
  // keeps the start closed. An assessment that is not a switch's does not
  // count for one.
  it("lists the certificates a switch revokes before it can start", async () => {
    const user = userEvent.setup();
    const switchAssessment = {
      plan_id: "ca-switch",
      members: 1,
      migratable: 1,
      guidance: "Any unknown blocks the start of a migration.",
      unknowns: [],
      waves: [{ id: "canary", ordinal: 1, members: [identityID] }],
      revoke_predecessors: true,
      predecessors: [{ member: identityID, serial: "4e1eed08", ca_id: "ca-platform", ca_name: "trstctl platform CA", revocable: true }],
    };
    apiMock.assessMigration
      .mockResolvedValueOnce({ ...switchAssessment, revoke_predecessors: false, predecessors: undefined })
      .mockResolvedValueOnce({
        ...switchAssessment,
        migratable: 0,
        unknowns: [
          {
            member: identityID,
            kind: "predecessor_not_revocable",
            detail: "its current certificate does not resolve to exactly one trstctl CA that can revoke it",
          },
        ],
        waves: [{ id: "canary", ordinal: 1, members: [identityID], blocked: [identityID] }],
        predecessors: [
          {
            member: identityID,
            serial: "0c2d",
            revocable: false,
            problem: "its current certificate does not resolve to exactly one trstctl CA that can revoke it",
          },
        ],
      })
      .mockResolvedValueOnce(switchAssessment);
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    await user.type(screen.getByLabelText("Plan ID"), "ca-switch");
    await user.selectOptions(await screen.findByLabelText("New CA authority"), authorityID);
    await user.click(screen.getByRole("checkbox", { name: /Revoke each predecessor once its successor is verified live/ }));
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    await user.selectOptions(screen.getByLabelText("Identity"), identityID);
    await user.selectOptions(screen.getByLabelText("Host agent"), agentID);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));

    // An assessment that is not a switch's does not open the start.
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    expect(apiMock.assessMigration).toHaveBeenLastCalledWith(expect.objectContaining({ plan_id: "ca-switch", revoke_predecessors: true }));
    expect(await screen.findByText(/no longer matches|does not match/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start migration" })).not.toBeInTheDocument();

    // A certificate no trstctl CA can revoke keeps it closed, and says so.
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    expect(await screen.findByText("Certificates this switch revokes")).toBeInTheDocument();
    expect(screen.getByText(/cannot be revoked by a trstctl CA, so the switch cannot start/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start migration" })).not.toBeInTheDocument();

    // Revocable: the review names the serial and the CA, and the start opens.
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    expect(await screen.findByText(/serial 4e1eed08, revoked through trstctl platform CA/)).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Start migration" })).toBeInTheDocument();
  });

  it("says on a run whether it revokes predecessors", async () => {
    const user = userEvent.setup();
    apiMock.migrationRuns.mockResolvedValue({
      items: [{ id: "run-switch", plan_id: "ca-switch", status: "running", revoke_predecessors: true, waves: [] }],
    });
    renderRoute();
    await user.click(await screen.findByText("Run history, wave evidence, and rollback controls"));
    expect(await screen.findByText("Revoked once each successor is verified live")).toBeInTheDocument();
  });

  // X3-L3: a run that requires observed traffic says so, shows why it paused,
  // and shows the traffic gate for each member.
  it("shows the observed-traffic gate for each member of a gated run", async () => {
    const user = userEvent.setup();
    const member = (identity_id: string, extra: Record<string, unknown>) => ({ identity_id, binding: {}, trust_verdict: "verified", ...extra });
    apiMock.migrationRuns.mockResolvedValue({
      items: [
        {
          id: "run-gated",
          plan_id: "gated-cutover",
          status: "paused",
          require_observed_traffic: true,
          observed_traffic_window_seconds: 900,
          pause_reason: "no new connections observed at member id-late within 15m0s",
          waves: [
            {
              id: "canary",
              ordinal: 1,
              phase: "verifying_live",
              started: true,
              members: [
                member("id-seen", { successor_verdict: "verified", live_verified_at: "2026-11-11T01:00:00Z", traffic_verdict: "verified" }),
                member("id-waiting", { successor_verdict: "verified", live_verified_at: "2026-11-11T01:05:00Z" }),
                member("id-late", { successor_verdict: "verified", live_verified_at: "2026-11-11T00:40:00Z", traffic_verdict: "failed" }),
                member("id-pending", {}),
              ],
            },
          ],
        },
      ],
    });
    renderRoute();
    await user.click(await screen.findByText("Run history, wave evidence, and rollback controls"));
    expect(await screen.findByText(/Traffic gate: each wave waits until an observer sees new connections .* up to 15 min/)).toBeInTheDocument();
    expect(screen.getByText("Paused: no new connections observed at member id-late within 15m0s")).toBeInTheDocument();
    const evidence = (id: string) => screen.getByText(id).closest("li") as HTMLElement;
    expect(within(evidence("id-seen")).getByText("New connections observed")).toBeInTheDocument();
    expect(within(evidence("id-waiting")).getByText(/Waiting for new connections since/)).toBeInTheDocument();
    expect(within(evidence("id-late")).getByText("No new connections observed in the window")).toBeInTheDocument();
    expect(within(evidence("id-pending")).getByText("Not verified live yet")).toBeInTheDocument();
  });

  it("keeps JSON as an explicit advanced path and rejects incomplete input before the API", async () => {
    const user = userEvent.setup();
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    await user.click(screen.getByRole("button", { name: "Advanced JSON" }));
    const editor = await screen.findByLabelText("Migration plan JSON");
    fireEvent.change(editor, { target: { value: "{}" } });
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    expect(await screen.findByText(/incomplete or is not valid JSON/)).toBeInTheDocument();
    expect(apiMock.assessMigration).not.toHaveBeenCalled();
  });

  it("reviews the normalized request that assessment will receive", async () => {
    const user = userEvent.setup();
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    await user.type(screen.getByLabelText("Plan ID"), "  payments-cutover  ");
    await user.selectOptions(screen.getByLabelText("New CA authority"), authorityID);
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    await user.selectOptions(screen.getByLabelText("Identity"), identityID);
    await user.selectOptions(screen.getByLabelText("Host agent"), agentID);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    const planValue = screen.getByText("payments-cutover", { selector: "dd" });
    expect(planValue.textContent).toBe("payments-cutover");
  });

  it("rejects duplicate identities and sends reordered waves in reviewed order", async () => {
    const user = userEvent.setup();
    const secondIdentityID = "40400000-0000-4000-8000-000000000045";
    apiMock.identities.mockResolvedValue([
      { id: identityID, name: "payments TLS", kind: "x509_certificate", status: "deployed" },
      { id: secondIdentityID, name: "ledger TLS", kind: "x509_certificate", status: "deployed" },
    ]);
    apiMock.assessMigration.mockResolvedValue({
      plan_id: "ca-rollover-2026",
      members: 2,
      migratable: 2,
      guidance: "Any unknown blocks the start of a migration.",
      unknowns: [],
      waves: [
        { id: "wave-2", ordinal: 1, members: [secondIdentityID] },
        { id: "canary", ordinal: 2, members: [identityID] },
      ],
      new_authority_id: authorityID,
      member_bindings: [
        { identity_id: secondIdentityID, agent_id: agentID, trust_anchor_path: "/etc/trstctl/next-root.pem" },
        { identity_id: identityID, agent_id: agentID, trust_anchor_path: "/etc/trstctl/next-root.pem" },
      ],
    });
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    await user.type(screen.getByLabelText("Plan ID"), "ca-rollover-2026");
    await user.selectOptions(await screen.findByLabelText("New CA authority"), authorityID);
    await user.click(screen.getByRole("button", { name: "Map waves" }));
    await user.selectOptions(screen.getByLabelText("Identity"), identityID);
    await user.selectOptions(screen.getByLabelText("Host agent"), agentID);
    await user.click(screen.getByRole("button", { name: "Add wave" }));
    await user.selectOptions(screen.getAllByLabelText("Identity")[1], identityID);
    await user.selectOptions(screen.getAllByLabelText("Host agent")[1], agentID);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    expect(await screen.findByText("An identity may appear in only one wave.")).toBeInTheDocument();
    expect(apiMock.assessMigration).not.toHaveBeenCalled();

    await user.selectOptions(screen.getAllByLabelText("Identity")[1], secondIdentityID);
    await user.click(screen.getByRole("button", { name: "Move wave 2 up" }));
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    expect(apiMock.assessMigration).toHaveBeenCalledWith({
      plan_id: "ca-rollover-2026",
      require_full_trust: true,
      waves: [
        { id: "wave-2", ordinal: 1, members: [secondIdentityID] },
        { id: "canary", ordinal: 2, members: [identityID] },
      ],
      new_authority_id: authorityID,
      member_bindings: [
        { identity_id: secondIdentityID, agent_id: agentID, trust_anchor_path: "/etc/trstctl/next-root.pem" },
        { identity_id: identityID, agent_id: agentID, trust_anchor_path: "/etc/trstctl/next-root.pem" },
      ],
    });
  });

  it("does not accept a late assessment for a plan edited while the request was pending", async () => {
    const user = userEvent.setup();
    let finishAssessment: (result: unknown) => void = () => {};
    apiMock.assessMigration.mockReturnValue(
      new Promise((resolve) => {
        finishAssessment = resolve;
      }),
    );
    renderRoute();
    await user.click(await screen.findByRole("button", { name: "Start migration plan" }));
    await user.click(screen.getByRole("button", { name: "Advanced JSON" }));
    const editor = await screen.findByLabelText("Migration plan JSON");
    const plan = {
      plan_id: "late-assessment",
      new_authority_id: authorityID,
      waves: [{ id: "canary", ordinal: 1, members: [{ identity_id: identityID, agent_id: agentID, trust_anchor_path: "/etc/trstctl/next-root.pem" }] }],
    };
    fireEvent.change(editor, { target: { value: JSON.stringify(plan) } });
    await user.click(screen.getByRole("button", { name: "Check cutover readiness" }));
    expect(apiMock.assessMigration).toHaveBeenCalledOnce();
    fireEvent.change(editor, { target: { value: JSON.stringify({ ...plan, new_authority_id: "different-authority" }) } });
    await act(async () =>
      finishAssessment({
        plan_id: "late-assessment",
        members: 1,
        migratable: 1,
        guidance: "Ready",
        unknowns: [],
        waves: [{ id: "canary", ordinal: 1, members: [identityID] }],
      }),
    );
    expect(screen.queryByRole("button", { name: "Start migration" })).not.toBeInTheDocument();
  });
});
