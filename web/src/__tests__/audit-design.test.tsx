import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { Audit } from "@/pages/Audit";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    auditEvents: vi.fn(),
    auditWindow: vi.fn(),
    auditFeeds: vi.fn(),
    exportAudit: vi.fn(),
    previewAuditFeed: vi.fn(),
    putAuditFeed: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function renderAudit(path = "/audit") {
  return render(
    <AppQueryProvider>
      <MemoryRouter initialEntries={[path]}>
        <main>
          <Audit />
        </main>
      </MemoryRouter>
    </AppQueryProvider>,
  );
}

describe("Route 035 change-history hierarchy", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    const events = [
      {
        id: "evt-7",
        sequence: 7,
        tenant_id: "tenant-1",
        type: "identity.issued",
        time: "2026-08-21T19:20:00Z",
        hash: "sha256:change-seven",
        actor: { email: "ra@example.test" },
        data: { identity_id: "09090909-0909-4909-8909-090909090909", result: "succeeded" },
      },
    ];
    apiMock.auditEvents.mockResolvedValue(events);
    apiMock.auditWindow.mockResolvedValue({ events });
    apiMock.auditFeeds.mockResolvedValue({ items: [] });
    apiMock.exportAudit.mockResolvedValue({ format: "jws", bundle: "signed", chain_head: "sha256:change-seven" });
  });

  const certFingerprint = "ab".repeat(32);
  const recordID = "09090909-0909-4909-8909-090909090909";
  it.each([
    ["attestation.bound", { identity_id: "pam:" + recordID }, "Open privileged session", "/admin/privileged-access?session=" + recordID],
    ["pam.session.expired", { session_id: recordID }, "Open privileged session", "/admin/privileged-access?session=" + recordID],
    ["approval.requested", { id: recordID, resource_kind: "secret", resource_id: "db" }, "Open approval request", "/approvals?request=" + recordID],
    ["agent.upgraded", { agent_id: recordID }, "Open affected agent", "/agents?agent=" + recordID],
    ["secret.rotated", { name: "reader" }, "Open secrets", "/secrets"],
  ] as const)("links %s to its own page", async (type, data, name, target) => {
    const user = userEvent.setup();
    apiMock.auditWindow.mockResolvedValue({
      events: [{ id: "evt-7", sequence: 7, tenant_id: "tenant-1", type, time: "2026-08-21T19:20:00Z", hash: "sha256:selection", data }],
    });
    renderAudit("/audit?tool=certificates");
    await user.click(await screen.findByRole("button", { name: "View event 7" }));
    expect(screen.getByRole("link", { name })).toHaveAttribute("href", target);
    expect(screen.queryByRole("link", { name: "Open affected identity" })).toBeNull();
  });

  it.each([
    ["certificate.recorded", { fingerprint: certFingerprint.toUpperCase() }, "/certificates?fingerprint=" + certFingerprint],
    ["certificate.revoked", { fingerprint: certFingerprint }, "/certificates?fingerprint=" + certFingerprint],
    ["approval.requested", { resource_kind: "identity", resource_id: recordID }, "/identities?identity=" + recordID],
    ["approval.decision.recorded", { expected_resource_kind: "identity", expected_resource_id: recordID }, "/identities?identity=" + recordID],
    ["attestation.bound", { identity_id: "pam:" + recordID }, ""],
    ["approval.requested", { resource_kind: "secret", resource_id: "leaf", fingerprint: certFingerprint }, ""],
    ["certificate.revoked", { fingerprint: certFingerprint + "&extra=1" }, ""],
  ] as const)("links typed evidence and explains filtered hashes for %s %j", async (type, data, target) => {
    const user = userEvent.setup();
    apiMock.auditWindow.mockResolvedValue({
      events: [{ id: "evt-7", sequence: 7, tenant_id: "tenant-1", type, time: "2026-08-21T19:20:00Z", hash: "sha256:selection", data }],
    });
    renderAudit("/audit?tool=certificates");
    await user.click(await screen.findByRole("button", { name: "View event 7" }));
    expect(screen.getByText(/hash links the events in this selection/i)).toBeVisible();
    const link = screen.queryByRole("link", { name: /^Open affected (certificate|identity)$/ });
    if (target) expect(link).toHaveAttribute("href", target);
    else expect(link).toBeNull();
  });

  it("asks for everything about one name and says what the selection covers", async () => {
    const user = userEvent.setup();
    const about = { asked: "site01.web.test", matched: "name", rule: "r", identifier_count: 4, identifiers_digest: "d", cut: ["certificates"] };
    apiMock.auditWindow.mockResolvedValue({ events: [], about });
    renderAudit("/audit?about=site01.web.test");
    await user.click(await screen.findByRole("button", { name: /^Filters/ }));
    const field = await screen.findByTestId("audit-about");
    expect(field).toHaveValue("site01.web.test");
    expect(apiMock.auditWindow).toHaveBeenCalledWith(expect.objectContaining({ about: "site01.web.test" }), expect.anything());
    const statement = await screen.findByTestId("audit-about-statement");
    expect(statement).toHaveTextContent("any of its 4 identifiers");
    expect(statement).toHaveTextContent("the oldest are left out");

    apiMock.auditWindow.mockResolvedValue({ events: [], about: { ...about, asked: "unknown.test", matched: "none", identifier_count: 0, cut: [] } });
    await user.clear(field);
    await user.type(field, "unknown.test");
    await user.click(screen.getByRole("button", { name: "Apply filters" }));
    await waitFor(() => expect(apiMock.auditWindow).toHaveBeenLastCalledWith(expect.objectContaining({ about: "unknown.test" }), expect.anything()));
    expect(await screen.findByTestId("audit-about-statement")).toHaveTextContent("Nothing by that name or identifier is known");
  });

  it("shows rotation steps on one clock and retains the original event offset and precision in details", async () => {
    const events = ["2026-12-18T12:43:52.540617Z", "2026-12-18T18:13:53.447675+05:30", "2026-12-18T12:43:53.459182Z"].map((time, i) => ({
      id: "evt-" + i,
      tenant_id: "tenant-1",
      sequence: 136 + i,
      time,
      type: i === 1 ? "secret.rotated" : "secret.static_rotation.advanced",
      data: i === 1 ? { name: "reader" } : { phase: i === 0 ? "staged" : "cutover" },
    }));
    const saved = JSON.stringify(events);
    apiMock.auditWindow.mockResolvedValue({ events });
    const user = userEvent.setup();
    render(
      <AppQueryProvider>
        <MemoryRouter initialEntries={["/audit?q=reader"]}>
          <main>
            <Audit />
          </main>
        </MemoryRouter>
      </AppQueryProvider>,
    );
    const table = await screen.findByRole("table", { name: "Tenant audit events" });
    const clocks = Array.from(table.querySelectorAll("time"));
    expect(clocks.map((el) => el.dateTime)).toEqual(events.map((e) => e.time));
    for (const [index, value] of ["12:43:52", "12:43:53", "12:43:53"].entries()) {
      expect(clocks[index]).toHaveTextContent(value);
      expect(clocks[index]).toHaveTextContent("UTC");
    }
    await user.click(within(table).getByRole("button", { name: "View event 137" }));
    const panel = within(screen.getByRole("region", { name: "Event detail" }));
    expect(panel.getByText(events[1].time, { exact: true })).toBeVisible();
    expect(JSON.stringify(events)).toEqual(saved);
  });

  it.each([
    ["accepted", "Responsibility accepted"],
    ["handed_off", "Handed to backup"],
    ["escalated", "Automatic escalation"],
    ["exhausted", "No backup remaining"],
    ["changed", "Assignment or certificate changed"],
  ])("describes the %s expiry decision without implying deployment succeeded", async (state, label) => {
    const person = state === "accepted" || state === "handed_off";
    const one = {
      id: "notice-1",
      sequence: 7,
      tenant_id: "tenant-1",
      type: "notification.expiry.response",
      time: "2026-12-18T16:24:01Z",
      data: { state, certificate_id: "cert-a" },
      actor: person ? { subject: "casey" } : {},
    };
    apiMock.auditWindow.mockResolvedValue({ events: [one] });
    renderAudit();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Search activity" }));
    const table = await screen.findByRole("table", { name: "Tenant audit events" });
    expect(within(table).getByText(label)).toBeInTheDocument();
    expect(within(table).getByText(person ? "casey" : "Automatic")).toBeInTheDocument();
    expect(screen.getAllByText(label)).toHaveLength(2);
    expect(screen.queryByText("Recorded; no success result in this event")).not.toBeInTheDocument();
    expect(within(table).getByText("notification.expiry.response")).toBeInTheDocument();
  });
  it("shows each recorded secret rotation phase without treating completion as application confirmation", async () => {
    const labels = [
      ["queued", "Rotation requested"],
      ["prepared", "Provider change prepared"],
      ["staged", "Replacement staged"],
      ["cutover", "Replacement published"],
      ["verified", "Credential verification step finished"],
      ["completed", "Rotation completed. Check application confirmations separately."],
      ["failed", "Rotation failed"],
      ["rolled_back", "Rotation rolled back"],
      ["rollback_failed", "Rollback failed"],
      ["retire_pending", "Retirement still pending"],
    ];
    const events = labels.map(([phase], index) => ({
      id: "rotation-" + index,
      sequence: index === 5 ? 42 : index + 1,
      time: "2026-12-18T19:12:24Z",
      tenant_id: "tenant-1",
      type: phase === "queued" ? "secret.static_rotation.queued" : "secret.static_rotation.advanced",
      data: phase === "queued" ? { id: "request" } : { id: "request", phase },
    }));
    const original = JSON.stringify(events);
    apiMock.auditWindow.mockResolvedValue({ events });
    renderAudit();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Search activity" }));
    const table = await screen.findByRole("table", { name: "Tenant audit events" });
    for (const [, label] of labels) expect(within(table).getByText(label)).toBeVisible();
    expect(screen.getAllByText(labels[5][1])).toHaveLength(2);
    await user.click(within(table).getByRole("button", { name: "View event 42" }));
    expect(within(screen.getByRole("region", { name: "Event detail" })).getByText(labels[5][1])).toBeVisible();
    expect(JSON.stringify(events)).toEqual(original);
  });

  it("reads an invitation of any role as an invitation and keeps the event type name", async () => {
    const events = ["issued", "accepted"].map((step, i) => ({
      id: "evt-" + i,
      sequence: i + 1,
      time: "2026-12-18T19:12:24Z",
      tenant_id: "tenant-1",
      type: "auth.local.administrator_invitation." + step,
      data: {},
    }));
    apiMock.auditWindow.mockResolvedValue({ events });
    renderAudit();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Search activity" }));
    const table = await screen.findByRole("table", { name: "Tenant audit events" });
    expect(within(table).getByText("Invitation issued")).toBeVisible();
    expect(within(table).getByText("Invitation accepted")).toBeVisible();
    expect(within(table).getByText("auth.local.administrator_invitation.issued")).toBeVisible();
  });
  it("only labels readable rotation records and leaves unrecognized phases undecided", async () => {
    const events = Array.from({ length: 6 }, (_, i) => ({
      id: "evt-" + i,
      sequence: i + 1,
      time: "2026-12-18T19:12:24Z",
      tenant_id: "tenant-1",
      type: i === 0 ? "test.unrelated" : "secret.static_rotation.advanced",
      data:
        i === 0
          ? { phase: "completed" }
          : i === 5
            ? { phase: "something_new", result: "success" }
            : { format: "trstctl.protected-audit-source/v1", phase: "completed" },
    }));
    const readable_events = [
      { id: "evt-1", sequence: 2, data: { phase: "rolled_back" } },
      { id: "evt-2", sequence: 4, data: { phase: "completed" } },
      { id: "evt-3", sequence: 4, data: { phase: "completed" }, sensitive_erased: true },
      { id: "evt-4", sequence: 5, data: { phase: "completed" } },
      { id: "evt-4", sequence: 5, data: { phase: "failed" } },
    ];
    apiMock.auditWindow.mockResolvedValue({ events, readable_events });
    renderAudit();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Search activity" }));
    const table = await screen.findByRole("table", { name: "Tenant audit events" });
    expect(within(table).getByText("Rotation rolled back")).toBeVisible();
    expect(screen.queryByText(/Rotation completed|Rotation failed/)).not.toBeInTheDocument();
    expect(screen.getByText("Recorded; no success result in this event")).toBeVisible();
  });

  it("distinguishes a published version, a file write and a separate verification report", async () => {
    const events = [
      { type: "secret.rotated", data: { result_version: 6 } },
      ...["injected", "verified"].map((state) => ({
        type: "secret.delivery.reported",
        data: { consumer: "worker", items: [{ name: "reader", version: 6 }], state },
      })),
    ].map((e, i) => ({ ...e, id: "event-" + i, sequence: i + 1, time: "2026-12-18T19:12:24Z", tenant_id: "tenant-1" }));
    apiMock.auditWindow.mockResolvedValue({ events });
    renderAudit();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Search activity" }));
    const table = within(await screen.findByRole("table", { name: "Tenant audit events" }));
    expect(table.getByText("Version published")).toBeVisible();
    expect(table.getByText("Application reported a write")).toBeVisible();
    expect(screen.getAllByText("Application reported verification")).toHaveLength(2);
  });
  it("preserves unknown and non-expiry outcomes", async () => {
    apiMock.auditWindow.mockResolvedValue({
      events: ["notification.expiry.response", "test.example"].map((type, i) => ({
        sequence: i + 1,
        id: "x" + i,
        type,
        time: "2026-12-18T16:34:22Z",
        tenant_id: "tenant-1",
        data: { state: i ? "accepted" : "unexpected" },
      })),
    });
    renderAudit();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Search activity" }));
    const table = await screen.findByRole("table", { name: "Tenant audit events" });
    expect(within(table).queryByText("Responsibility accepted")).not.toBeInTheDocument();
    expect(within(table).queryByText("Automatic")).not.toBeInTheDocument();
    expect(screen.getByText("Recorded; no success result in this event")).toBeInTheDocument();
  });

  it("distinguishes a manual retry from confirmed delivery and preserves its exact audit scope", async () => {
    const event = {
      id: "retry-a",
      type: "notification.retry.requested",
      tenant_id: "tenant-1",
      sequence: 7,
      time: "2026-12-18T02:20:00Z",
      actor: { subject: "on-call" },
      data: { notification_id: "107", previous_attempts: 10, failure_class: "notification_destination_blocked" },
    };
    apiMock.auditWindow.mockResolvedValue({ events: [event] });
    render(
      <AppQueryProvider>
        <MemoryRouter initialEntries={["/audit?type=notification.retry.requested&q=%22notification_id%22%3A%22107%22"]}>
          <main>
            <Audit />
          </main>
        </MemoryRouter>
      </AppQueryProvider>,
    );
    expect(await screen.findByText("Retry requested · 10 prior attempts · Destination blocked")).toBeVisible();
    expect(apiMock.auditWindow.mock.calls[0][0]).toMatchObject({ type: event.type, q: '"notification_id":"107"' });
    expect(screen.getAllByText("on-call").length).toBeGreaterThan(0);
    expect(screen.getAllByText("107").length).toBeGreaterThan(0);
    expect(screen.queryByText("Succeeded")).not.toBeInTheDocument();
  });

  it("answers who changed what before exposing immutable-event machinery", async () => {
    const user = userEvent.setup();
    renderAudit();

    expect(await screen.findByRole("heading", { level: 1, name: "Change history" })).toBeInTheDocument();
    expect(screen.getByText("Who changed what, when, and whether it succeeded.", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("Immutable event envelope, signatures, export, retention.", { exact: true })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { level: 2, name: "1 change is ready to search" })).toBeInTheDocument();
    expect(
      screen.getByText(
        "Showing the newest matching records (1) within the selected filters, not the complete history. Search or export an exact window before making an audit decision.",
        { exact: true },
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Last change shown", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("Identity issued", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("ra@example.test", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("Succeeded", { exact: true })).toBeInTheDocument();
    expect(document.querySelector("main")?.textContent).not.toMatch(/recent changes|latest change/i);

    const actions = screen.getByTestId("page-depth-operate");
    expect(within(actions).getAllByRole("button")).toHaveLength(1);
    expect(within(actions).getByRole("button", { name: "Search activity" })).toBeEnabled();
    expect(document.querySelectorAll("main input, main select, main textarea")).toHaveLength(0);
    expect(screen.queryByRole("table", { name: "Tenant audit events" })).not.toBeInTheDocument();
    expect(apiMock.auditFeeds).not.toHaveBeenCalled();

    for (const title of ["Search and inspect activity", "Signatures and evidence export", "Collector delivery"]) {
      expect(screen.getByText(title, { exact: true }).closest("details")).not.toHaveAttribute("open");
    }

    await user.click(within(actions).getByRole("button", { name: "Search activity" }));
    expect(await screen.findByRole("table", { name: "Tenant audit events" })).toBeInTheDocument();
    expect(screen.getByRole("searchbox", { name: "Search activity" })).toHaveFocus();
    expect(screen.getByRole("button", { name: "View event 7" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "View event 7" }));
    expect(screen.queryByText(/hash links the events in this selection/i)).toBeNull();
    expect(screen.getByRole("link", { name: "Open affected identity" })).toHaveAttribute("href", "/identities?identity=09090909-0909-4909-8909-090909090909");

    await user.click(screen.getByText("Signatures and evidence export", { exact: true }));
    expect(await screen.findByRole("heading", { name: "Hash coverage" })).toBeInTheDocument();
    expect(screen.getByText(/Hash presence is not independent verification/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Export evidence" })).toBeInTheDocument();

    await user.click(screen.getByText("Collector delivery", { exact: true }));
    await waitFor(() => expect(apiMock.auditFeeds).toHaveBeenCalledTimes(1));
    expect(await screen.findByRole("heading", { name: "Scheduled collector feeds" })).toBeInTheDocument();
    expect(screen.getByRole("form", { name: "Configure a collector feed" })).toBeInTheDocument();
  });

  it("says when the recent window is empty without inventing product activity", async () => {
    apiMock.auditEvents.mockResolvedValue([]);
    apiMock.auditWindow.mockResolvedValue({ events: [] });
    renderAudit();

    expect(await screen.findByRole("heading", { level: 2, name: "No changes found in this window" })).toBeInTheDocument();
    expect(
      screen.getByText("No live events match this window. Widen the filters, and check with the archive custodian before concluding that no change happened.", {
        exact: true,
      }),
    ).toBeInTheDocument();
    expect(screen.queryByText("Identity issued")).not.toBeInTheDocument();
  });

  it("identifies an archived predecessor when a filtered live window is empty", async () => {
    apiMock.auditEvents.mockResolvedValue([]);
    apiMock.auditWindow.mockResolvedValue({ events: [], archived_prefix: { record_count: 543, chain_head: "verified-head" } });
    renderAudit();
    expect(await screen.findByRole("heading", { level: 2, name: "Older changes are in signed archives" })).toBeInTheDocument();
    expect(screen.getByText(/543 older audit records.*archive custodian.*trstctl-cli audit verify/i)).toBeInTheDocument();
  });

  it("shows each retained revocation outcome without claiming queued or failed items succeeded", async () => {
    const events = [
      {
        id: "revocation-batch-1",
        sequence: 8,
        tenant_id: "tenant-1",
        type: "certificate.revocation.batch.applied",
        time: "2026-10-07T00:48:59Z",
        hash: "sha256:revocation-batch-1",
        actor: { subject: "custodian-1" },
        data: {
          items: [
            { id: "cert-1", matched: true, status: "revoked" },
            { id: "cert-2", matched: true, status: "queued" },
            { id: "cert-3", matched: true, status: "skipped" },
            { id: "cert-4", matched: false, status: "failed" },
          ],
        },
      },
    ];
    apiMock.auditWindow.mockResolvedValue({ events });
    renderAudit();

    expect(await screen.findByText("1 revoked · 1 queued · 1 skipped · 1 failed")).toBeInTheDocument();
    expect(screen.queryByText("Succeeded", { exact: true })).not.toBeInTheDocument();
    expect(screen.queryByText("Recorded; no success result in this event", { exact: true })).not.toBeInTheDocument();
  });

  it("does not infer a revocation result from an unknown batch item status", async () => {
    const events = [
      {
        id: "revocation-batch-unknown",
        sequence: 9,
        tenant_id: "tenant-1",
        type: "certificate.revocation.batch.applied",
        time: "2026-10-07T00:49:00Z",
        hash: "sha256:revocation-batch-unknown",
        actor: { subject: "custodian-1" },
        data: { items: [{ id: "cert-1", status: "future-status" }] },
      },
    ];
    apiMock.auditWindow.mockResolvedValue({ events });
    renderAudit();

    expect(await screen.findByText("Recorded; no success result in this event")).toBeInTheDocument();
    expect(screen.queryByText(/revoked · .* failed/)).not.toBeInTheDocument();
  });

  it("shows authorized protected details separately from the unchanged signed source", async () => {
    const user = userEvent.setup();
    const source = { format: "trstctl.protected-audit-source/v1", schema_version: 1, protection: { ciphertext: "ciphertext-proof", key_id: "opaque-key" } };
    const event = {
      id: "protected-7",
      sequence: 7,
      tenant_id: "tenant-1",
      type: "authz.decision",
      time: "2026-10-30T00:00:00Z",
      hash: "sha256:protected-source",
      data: source,
    };
    apiMock.auditWindow.mockResolvedValue({
      events: [event],
      readable_events: [
        { id: event.id, sequence: 7, actor: { subject: "readable-operator@example.invalid" }, data: { decision: "deny", reason: "readable-private-detail" } },
      ],
    });
    renderAudit();
    expect(await screen.findByRole("heading", { level: 2, name: "1 change is ready to search" })).toBeInTheDocument();
    expect(await screen.findByText("readable-operator@example.invalid", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("Denied", { exact: true })).toBeInTheDocument();
    await user.click(within(screen.getByTestId("page-depth-operate")).getByRole("button", { name: "Search activity" }));
    await user.click(await screen.findByRole("button", { name: "View event 7" }));
    expect(await screen.findByRole("heading", { name: "Readable details" })).toBeInTheDocument();
    expect(screen.getByText(/readable-private-detail/)).toBeInTheDocument();
    expect(screen.getByText("The hash covers the encrypted source. Readable details are supplied separately.", { exact: true })).toBeInTheDocument();
    expect(event.data).toEqual(source);
    expect(event.hash).toBe("sha256:protected-source");
  });

  it("identifies erased protected details without inferring an operation outcome", async () => {
    const user = userEvent.setup();
    const event = {
      id: "erased-8",
      sequence: 8,
      tenant_id: "tenant-1",
      type: "owner.created",
      time: "2026-10-30T00:00:00Z",
      hash: "sha256:erased-source",
      data: { format: "trstctl.protected-audit-source/v1", schema_version: 1, protection: { ciphertext: "retained-proof" } },
    };
    apiMock.auditWindow.mockResolvedValue({ events: [event], readable_events: [{ id: event.id, sequence: 8, sensitive_erased: true }] });
    renderAudit();
    expect(await screen.findByRole("heading", { level: 2, name: "1 change is ready to search" })).toBeInTheDocument();
    expect((await screen.findAllByText("Details erased", { exact: true })).length).toBeGreaterThan(0);
    expect(screen.queryByText("Succeeded", { exact: true })).not.toBeInTheDocument();
    await user.click(within(screen.getByTestId("page-depth-operate")).getByRole("button", { name: "Search activity" }));
    await user.click(await screen.findByRole("button", { name: "View event 8" }));
    expect(await screen.findByText("Sensitive details were erased. The encrypted source and its proof remain.", { exact: true })).toBeInTheDocument();
    expect(event.data.protection.ciphertext).toBe("retained-proof");
  });

  it.each([
    [{ id: "different-source", sequence: 9 }],
    [{ id: "bound-source", sequence: 10 }],
    [
      { id: "bound-source", sequence: 9 },
      { id: "bound-source", sequence: 9 },
    ],
  ])("refuses mismatched or ambiguous readable companions (%j)", async (...identities) => {
    const event = {
      id: "bound-source",
      sequence: 9,
      tenant_id: "tenant-1",
      type: "authz.decision",
      time: "2026-10-30T00:00:00Z",
      hash: "sha256:bound-source",
      data: { format: "trstctl.protected-audit-source/v1", protection: { ciphertext: "proof" } },
    };
    apiMock.auditWindow.mockResolvedValue({
      events: [event],
      readable_events: identities.map((identity) => ({ ...identity, actor: { subject: "unrelated-private@example.invalid" }, data: { decision: "allow" } })),
    });
    renderAudit();
    expect(await screen.findByRole("heading", { level: 2, name: "1 change is ready to search" })).toBeInTheDocument();
    expect((await screen.findAllByText("Protected details unavailable", { exact: true })).length).toBeGreaterThan(0);
    expect(screen.queryByText("unrelated-private@example.invalid")).not.toBeInTheDocument();
    expect(screen.queryByText("Allowed", { exact: true })).not.toBeInTheDocument();
  });
  it.each([
    ["key_preparing", "Identity details were omitted because the event key is not ready."],
    ["tenant_offboarded", "Identity details were omitted after tenant offboarding."],
  ])("explains closed authorization identity omission (%s)", async (reason, explanation) => {
    const user = userEvent.setup();
    const event = {
      id: "minimal-17",
      sequence: 17,
      tenant_id: "tenant-1",
      type: "authz.decision",
      time: "2026-10-30T00:00:00Z",
      hash: "minimal-source-hash",
      data: { permission: "owners:write", decision: "deny", details_omitted: reason },
    };
    apiMock.auditWindow.mockResolvedValue({ events: [event] });
    renderAudit();
    expect(await screen.findByRole("heading", { level: 2, name: "1 change is ready to search" })).toBeInTheDocument();
    expect(await screen.findByText("Details omitted", { exact: true })).toBeInTheDocument();
    expect(screen.getByText("Denied", { exact: true })).toBeInTheDocument();
    await user.click(within(screen.getByTestId("page-depth-operate")).getByRole("button", { name: "Search activity" }));
    await user.click(await screen.findByRole("button", { name: "View event 17" }));
    expect(await screen.findByText(explanation, { exact: true })).toBeInTheDocument();
    expect(screen.queryByText("The hash covers the encrypted source. Readable details are supplied separately.", { exact: true })).not.toBeInTheDocument();
    expect(event.hash).toBe("minimal-source-hash");
  });
});
