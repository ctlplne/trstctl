import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { LifecycleCockpit, type LifecycleCockpitProps } from "@/components/certs/LifecycleCockpit";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AppQueryProvider, invalidateAppQueryKeys } from "@/lib/query";
import type { IdentityApplicationView, Me } from "@/lib/api";
import { ApplicationBackends } from "@/pages/identities/ApplicationBackends";

const { read, user } = vi.hoisted(() => ({
  read: vi.fn<(id: string) => Promise<IdentityApplicationView>>(),
  user: { tenant_id: "tenant-1", subject: "operator", permissions: [] } as Me,
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user }) }));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, identityApplication: read } };
});

const current = "a".repeat(64);
const old = "b".repeat(64);
const start = "2026-08-24T11:00:00Z";
const now = "2026-08-24T12:00:00Z";
const identity = { id: "jobs", tenant_id: "tenant-1", name: "jobs.example.test", kind: "x509_certificate", owner_id: "ops", status: "deployed" } as const;
type Review = NonNullable<IdentityApplicationView["backend_verification"]>;

function review(verified = 2, rollback = false): Review {
  const fingerprint = rollback ? old : current;
  return {
    review_id: "servers",
    direction: rollback ? "rollback" : "replace",
    expected: 3,
    verified,
    state: verified < 3 ? "open" : rollback ? "rolled_back" : "verified",
    fingerprint,
    previous: old,
    started_at: start,
    as_of: now,
    backends: ["a", "b", "c"].map((id, i) => ({
      target_id: id,
      name: "jobs-" + id,
      address: id + ".example.test:443",
      revision: "rev-1",
      checked_at: "2026-08-24T11:58:00Z",
      agent: "relay",
      evidence_digest: "d".repeat(64),
      state: i < verified ? "verified" : rollback ? "different" : "previous",
      observed_fingerprint: i < verified ? fingerprint : rollback ? current : old,
    })),
  };
}

function application(check?: Review): IdentityApplicationView {
  return {
    identity: { ...identity },
    inventory_state: "served",
    certificate: { id: "leaf", fingerprint: current, status: "active", serial: "42" },
    backend_verification: check,
    actions: [],
    alerts: [],
    approvals: [],
    review_plan: [],
    issuer: { source: "platform" },
    defaults: {},
    renewal: { blockers: [], due: false, next_action: "wait" },
  };
}

function setup(): LifecycleCockpitProps {
  return {
    certificates: [
      {
        id: "leaf",
        tenant_id: "tenant-1",
        identity_ids: ["jobs"],
        owner_id: "ops",
        subject: "CN=jobs.example.test",
        fingerprint: current,
        status: "active",
        not_after: "2026-09-13T12:00:00Z",
      },
    ],
    identities: [identity],
    owners: [
      {
        id: "ops",
        tenant_id: "tenant-1",
        kind: "team",
        name: "Operations",
        escalation_chain: ["oncall"],
        ownership_current: true,
        ownership_complete: true,
        ownership_attested: true,
      },
    ],
    rotationRuns: [
      {
        id: "rotation",
        tenant_id: "tenant-1",
        identity_id: "jobs",
        status: "succeeded",
        trigger: "scheduled",
        created_at: start,
        updated_at: start,
        predecessor_fingerprint: old,
        successor_fingerprint: current,
      },
    ],
    deliveries: [],
    notifications: [],
    channels: [],
    routingPolicies: [],
    health: {
      generated_at: now,
      expiring: [],
      expiry_buckets: [],
      source_breakdown: [],
      key_algorithms: [],
      recorded_by_day: [],
      expiring_by_day: [],
      expiring_by_15_days: [],
      without_owner: 0,
      renewal: { automatic: 0, manual: 0, manual_expiring_47d: 0, needs_action: 0 },
      expiring_path: "/certificates",
      inventory_path: "/certificates",
      summary: {
        active: 1,
        expiring_7d: 0,
        expiring_30d: 1,
        expiring_90d: 1,
        expired: 0,
        revoked: 0,
        superseded: 0,
        total: 1,
        external_source_count: 0,
        discovered_count: 0,
        imported_count: 0,
        unknown_expiry_count: 0,
        expected_ephemeral: 0,
        health: "warning",
      },
    },
  };
}

function show(props = setup(), detail?: IdentityApplicationView) {
  render(
    <MemoryRouter initialEntries={detail ? ["/identities?identity=jobs#backend-verification"] : ["/certificates"]}>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <AppQueryProvider>
          <LifecycleCockpit {...props} />
          {detail && <ApplicationBackends view={detail} refresh={() => undefined} />}
        </AppQueryProvider>
      </IntlProvider>
    </MemoryRouter>,
  );
  return within(screen.getByRole("table", { name: "Certificate action queue" }));
}

describe("Certificate rotation and the reviewed backend set", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(now));
    user.permissions = ["identities:read", "certs:read", "connectors:read"];
    read.mockReset();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("keeps the same change open in the queue and the detailed review while jobs-c serves the old leaf", async () => {
    const view = application(review());
    read.mockResolvedValue(view);
    const table = show(setup(), view);
    const region = await screen.findByRole("region", { name: "Backend verification" });
    expect(region).toHaveFocus();
    const panel = within(region);
    for (const scope of [panel, table]) {
      expect(await scope.findByText("2 of 3 verified")).toBeInTheDocument();
      expect(scope.getByText("Change open")).toBeInTheDocument();
      expect(scope.getByText("jobs-c")).toBeInTheDocument();
      expect(scope.getByText("Still presenting the previous certificate")).toBeInTheDocument();
      expect(scope.queryByText("Automation verified")).not.toBeInTheDocument();
    }
    expect(table.getByText(/Checked .*11:58 AM \S+ by relay/)).toBeInTheDocument();
    expect(table.getByRole("link", { name: "Backend verification" })).toHaveAttribute("href", "/identities?identity=jobs#backend-verification");
    expect(read).toHaveBeenCalledExactlyOnceWith("jobs");
  });

  it.each([
    [3, false, "Automation verified"],
    [2, true, "Rollback open"],
    [3, true, "Rollback verified"],
  ] as const)("shows %i servers during rollback=%s as %s", async (count, rollback, message) => {
    read.mockResolvedValue(application(review(count, rollback)));
    const table = show();
    expect(await table.findByText(message)).toBeInTheDocument();
    expect(table.getByText(count + " of 3 verified")).toBeInTheDocument();
    if (rollback) expect(table.queryByText("Automation verified")).not.toBeInTheDocument();
  });

  it("retires a previous success immediately after the next reading fails", async () => {
    read.mockResolvedValueOnce(application(review(3))).mockRejectedValueOnce(new Error("Unavailable"));
    const table = show();
    expect(await table.findByText("3 of 3 verified")).toBeInTheDocument();
    act(() => invalidateAppQueryKeys([["certificate-queue-review"]]));
    expect(await table.findByText("Automation not checked")).toBeInTheDocument();
    expect(table.queryByText("Automation verified")).not.toBeInTheDocument();
  });

  it("expires a last good relay reading even before another response arrives", async () => {
    const check = review(3);
    check.started_at = "2026-08-24T09:00:00Z";
    check.backends[2].checked_at = "2026-08-24T10:00:01Z";
    const view = application(check);
    read.mockResolvedValue(view);
    const table = show(setup(), view);
    const detail = within(screen.getByRole("region", { name: "Backend verification" }));
    expect(await table.findByText("3 of 3 verified")).toBeInTheDocument();
    vi.setSystemTime(Date.parse(now) + 1000);
    expect(await table.findByText("Reading out of date", {}, { timeout: 2500 })).toBeInTheDocument();
    expect(await detail.findByText("2 of 3 verified")).toBeInTheDocument();
    expect(detail.getByText("Reading out of date")).toBeInTheDocument();
    expect(table.getByText("2 of 3 verified")).toBeInTheDocument();
    expect(table.queryByText("Automation verified")).not.toBeInTheDocument();
  });

  it.each([
    "missing",
    "mismatched identity",
    "other tenant",
    "other certificate",
    "wrong fingerprint",
    "unreviewed",
    "duplicate",
    "empty",
    "wrong rollback",
  ] as const)("does not certify a rotation with %s evidence", async (problem) => {
    const check = review(3, problem === "wrong rollback");
    const view = application(check);
    if (problem === "missing") delete view.backend_verification;
    if (problem === "mismatched identity") view.identity.id = "different";
    if (problem === "other tenant") view.identity.tenant_id = "tenant-2";
    if (problem === "other certificate") view.certificate!.id = "different";
    if (problem === "wrong fingerprint") view.certificate!.fingerprint = old;
    if (problem === "unreviewed") check.review_id = "";
    if (problem === "duplicate") check.backends[2].target_id = "a";
    if (problem === "empty") check.backends = [];
    if (problem === "wrong rollback") check.fingerprint = current;
    read.mockResolvedValue(view);
    const table = show();
    expect(await table.findByText("Evidence incomplete")).toBeInTheDocument();
    expect(table.queryByText(/Automation verified|Rollback verified|jobs-c/)).not.toBeInTheDocument();
  });

  it("keeps the deployment recovery action when the latest delivery failed", () => {
    const props = setup();
    props.deliveries = [
      {
        id: "failed",
        tenant_id: "tenant-1",
        identity_id: "jobs",
        fingerprint: current,
        connector: "nginx",
        target: "jobs-c",
        destination: "jobs",
        status: "verify_failed",
        attempts: 1,
        created_at: start,
        updated_at: now,
      },
    ];
    read.mockResolvedValue(application(review(3)));
    const table = show(props);
    expect(table.getByRole("link", { name: "Review deployment path" })).toHaveAttribute("href", "/connectors?status=failed");
    expect(read).not.toHaveBeenCalled();
    expect(table.queryByText("Automation verified")).not.toBeInTheDocument();
  });

  it.each(["receipt", "revision", "observation", "timestamp"])("reopens a complete result with an inconsistent %s", async (problem) => {
    const check = review(3);
    const third = check.backends[2];
    if (problem === "receipt") delete third.evidence_digest;
    if (problem === "revision") third.revision_changed = true;
    if (problem === "observation") third.observed_fingerprint = old;
    if (problem === "timestamp") third.checked_at = "2026-08-24T10:59:59Z";
    read.mockResolvedValue(application(check));
    const table = show();
    expect(await table.findByText("2 of 3 verified")).toBeInTheDocument();
    expect(table.getByText("Change open")).toBeInTheDocument();
    expect(table.getByText("jobs-c")).toBeInTheDocument();
    expect(table.queryByText("Automation verified")).not.toBeInTheDocument();
  });

  it.each(["permission", "ambiguous", "unrelated rotation", "other tenant"] as const)("skips a review without the right binding or access (%s)", (problem) => {
    const props = setup();
    if (problem === "permission") user.permissions = ["certs:read", "identities:read"];
    if (problem === "ambiguous") props.certificates[0].identity_ids = ["jobs", "jobs-2"];
    if (problem === "unrelated rotation") props.rotationRuns![0].identity_id = "another";
    if (problem === "other tenant") props.rotationRuns![0].tenant_id = "tenant-2";
    const table = show(props);
    expect(read).not.toHaveBeenCalled();
    expect(table.queryByText("Automation verified")).not.toBeInTheDocument();
  });
});
