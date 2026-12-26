import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RbacProvider } from "@/components/rbac";
import { ExpiryResponsePanel } from "@/pages/notifications/ExpiryResponsePanel";
import { AppQueryProvider } from "@/lib/query";
import type { Notification } from "@/lib/api";

const { getCertificate, identityApplication, resolveExpiryNotice, notification } = vi.hoisted(() => ({
  notification: vi.fn(),
  getCertificate: vi.fn(),
  identityApplication: vi.fn(),
  resolveExpiryNotice: vi.fn(),
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: { tenant_id: "t", subject: "QA", permissions: ["*"] } }) }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, getCertificate, identityApplication, resolveExpiryNotice, notification } };
});

const now = Date.now();
const stamp = (delta: number) => new Date(now + delta).toISOString();
const old = "a".repeat(64),
  fresh = "b".repeat(64);
const notice: Notification = {
  id: "197",
  tenant_id: "t",
  certificate_id: "old",
  kind: "certificate.expiry",
  subject: "same.test",
  destination: "notification.expiry_owner",
  attempts: 1,
  status: "sent",
  created_at: stamp(-150000),
  delivered_at: stamp(-140000),
  not_after: stamp(500000),
  response: { state: "accepted", actor: "QA", responder: "QA", decided_at: stamp(-120000), due_at: stamp(-30000) },
};
const expiredSoon = {
  id: "old",
  fingerprint: old,
  tenant_id: "t",
  identity_ids: ["app"],
  subject: "same.test",
  status: "superseded",
  not_after: notice.not_after,
};
const successor = {
  id: "next",
  fingerprint: fresh,
  tenant_id: "t",
  status: "active",
  not_after: stamp(86400000),
  not_before: stamp(-93000),
  identity_ids: ["app"],
};
function reading() {
  const backends = ["first", "second", "third"].map((target_id) => ({
    target_id,
    name: target_id,
    revision: "v1",
    state: "verified",
    checked_at: stamp(-5000),
    observed_fingerprint: fresh,
    evidence_digest: "d".repeat(64),
    agent: "relay",
    address: target_id + ".test:443",
  }));
  return {
    identity: { tenant_id: "t", id: "app", kind: "x509_certificate", status: "active" },
    certificate: { ...successor },
    inventory_state: "served",
    backend_verification: {
      state: "verified",
      direction: "replace",
      as_of: stamp(-4000),
      started_at: stamp(-90000),
      previous: old,
      fingerprint: fresh,
      expected: 3,
      verified: 3,
      review_id: "revision",
      backends,
    },
  };
}
const access = ["certs:read", "identities:read", "connectors:read", "notifications:read"];
function setup(permissions = access, notification = notice) {
  const user = userEvent.setup();
  render(
    <AppQueryProvider>
      <RbacProvider permissions={permissions}>
        <MemoryRouter>
          <ExpiryResponsePanel notification={notification} onFollow={vi.fn()} />
        </MemoryRouter>
      </RbacProvider>
    </AppQueryProvider>,
  );
  return async () => user.click(screen.getByRole("button", { name: "Check replacement" }));
}
describe("Evidence after accepting an expiry alert", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    getCertificate.mockImplementation(async (id: string) => (id === "old" ? expiredSoon : successor));
    identityApplication.mockResolvedValue(reading());
  });
  function restoring() {
    const view = reading();
    const review = view.backend_verification;
    review.direction = "rollback";
    review.state = "rolled_back";
    review.fingerprint = old;
    for (const member of review.backends) member.observed_fingerprint = old;
    return view;
  }
  it("distinguishes one restored server, a full rollback and renewed drift without closing the expiry", async () => {
    const mixed = restoring();
    const review = mixed.backend_verification;
    review.verified = 1;
    review.state = "open";
    for (const member of review.backends.slice(1)) {
      member.state = "different";
      member.observed_fingerprint = fresh;
    }
    identityApplication.mockResolvedValue(mixed);
    const check = setup();
    await check();
    expect(await screen.findByText(/Original certificate observed on 1 of 3/)).toBeInTheDocument();
    for (const name of ["second", "third"]) {
      const item = screen.getByText(name, { exact: true }).closest("li");
      expect(item).toHaveTextContent(name + ".test:443");
      expect(item).toHaveTextContent("Different certificate");
    }
    expect(screen.queryByText(/first.test:443|rolled back|all 3/)).not.toBeInTheDocument();
    identityApplication.mockResolvedValue(restoring());
    await check();
    expect(await screen.findByText(/Original certificate observed on all 3/)).toHaveTextContent("expiry risk remains");
    expect(screen.queryByText(/third.test:443|Replacement observed on all/)).not.toBeInTheDocument();
    const changed = restoring();
    changed.backend_verification.backends[2]!.observed_fingerprint = fresh;
    identityApplication.mockResolvedValue(changed);
    await check();
    expect(await screen.findByText(/Original certificate observed on 2 of 3/)).toBeInTheDocument();
    expect(screen.getByText("third").closest("li")).toHaveTextContent("Unconfirmed");
    expect(screen.queryByText(/on all 3/)).not.toBeInTheDocument();
  });
  it.each(["other original", "other target", "missing", "unconfirmed", "future", "failed inventory"])(
    "does not assert complete rollback for %s",
    async (issue) => {
      const view = restoring();
      const review = view.backend_verification;
      if (issue === "other original") review.previous = fresh;
      if (issue === "other target") review.fingerprint = fresh;
      if (issue === "missing") review.backends.pop();
      if (issue === "unconfirmed") review.state = "open";
      if (issue === "future") review.as_of = stamp(30000);
      if (issue === "failed inventory") view.inventory_state = "verify_failed";
      identityApplication.mockResolvedValue(view);
      await setup()();
      await screen.findByRole("link", { name: "Review server evidence" });
      expect(screen.getByText(/Recovery unverified/)).toBeInTheDocument();
      expect(screen.queryByText(/Original certificate observed|service was rolled back|Replacement observed on all/)).not.toBeInTheDocument();
    },
  );
  it("shows why the old alert still needs attention even if a reading is marked verified", async () => {
    const view = restoring();
    view.backend_verification.started_at = stamp(-160000);
    view.backend_verification.backends[0]!.checked_at = stamp(-150000);
    view.backend_verification.backends[1]!.evidence_digest = "bad";
    identityApplication.mockResolvedValue(view);
    await setup()();
    await screen.findByText(/Original certificate observed on 1 of 3/);
    expect(screen.getByText("first").closest("li")).toHaveTextContent("Check again after accepting the alert.");
    expect(screen.getByText("second").closest("li")).toHaveTextContent("Unconfirmed");
    expect(screen.queryByText(/on all 3/)).not.toBeInTheDocument();
  });
  it("identifies the server and reason that prevent replacement", async () => {
    const view = reading();
    const failed = view.backend_verification.backends[2]!;
    failed.state = "previous";
    failed.observed_fingerprint = old;
    identityApplication.mockResolvedValue(view);
    await setup()();
    await screen.findByText(/2 of 3 reviewed servers/);
    const item = screen.getByText("third").closest("li");
    expect(item).toHaveTextContent("third.test:443");
    expect(item).toHaveTextContent("Still presenting the previous certificate");
  });
  it("checks the exact record only on request and rejects a newly stale backend on refresh", async () => {
    const check = setup();
    expect(getCertificate).not.toHaveBeenCalled();
    await check();
    expect(await screen.findByText(/Replacement observed on all 3 reviewed servers/)).toBeInTheDocument();
    expect(getCertificate.mock.calls.map((x) => x[0])).toEqual(["old", "next"]);
    expect(identityApplication).toHaveBeenCalledWith("app");
    expect(screen.getByRole("link", { name: "Review server evidence" })).toHaveAttribute("href", "/identities?identity=app#backend-verification");
    const changed = reading();
    changed.backend_verification.backends[2]!.observed_fingerprint = old;
    identityApplication.mockResolvedValue(changed);
    await check();
    expect(await screen.findByText(/2 of 3 reviewed servers/)).toBeInTheDocument();
    expect(screen.getByText(/third.test:443/)).toBeInTheDocument();
    expect(screen.queryByText(/Replacement observed on all/)).not.toBeInTheDocument();
    getCertificate.mockRejectedValueOnce(new Error("internal record should stay private"));
    await check();
    expect(await screen.findByText(/Could not check the replacement/)).toBeInTheDocument();
    expect(screen.queryByText(/internal record|third.test:443/)).not.toBeInTheDocument();
  });
  it.each(access.slice(0, 3))("makes no lookup without %s", (permission) => {
    setup(access.filter((x) => x !== permission));
    expect(screen.getByRole("button", { name: "Check replacement" })).toBeDisabled();
    expect(screen.getByText(new RegExp(permission))).toBeInTheDocument();
    expect(getCertificate).not.toHaveBeenCalled();
    expect(identityApplication).not.toHaveBeenCalled();
  });
  it("refuses a notice for a different signed-in tenant", () => {
    setup(access, { ...notice, tenant_id: "other" });
    expect(screen.queryByRole("button", { name: "Check replacement" })).not.toBeInTheDocument();
    expect(getCertificate).not.toHaveBeenCalled();
  });
  it("keeps the check visible but disabled and names the missing permissions", () => {
    setup(["certs:read", "notifications:read", "notifications:write"]);
    expect(screen.getByRole("button", { name: "Check replacement" })).toBeDisabled();
    expect(screen.getByText(/identities:read, connectors:read/)).toBeInTheDocument();
    expect(getCertificate).not.toHaveBeenCalled();
  });
  it.each(["verify_failed", "revoked", "retired", "issuance_failed", "issuance_unconfirmed"])(
    "keeps conflicting inventory %s visible even with a matching older review",
    async (inventory_state) => {
      identityApplication.mockResolvedValue({ ...reading(), inventory_state });
      await setup()();
      if (inventory_state === "issuance_unconfirmed") expect(await screen.findByText(/issuance request has no confirmed result/)).toBeInTheDocument();
      expect(await screen.findByText(/Recovery unverified/)).toBeInTheDocument();
      expect(screen.queryByText(/Replacement observed on all/)).not.toBeInTheDocument();
    },
  );
  it("treats a group with distinct host keys separately from a single fingerprint", async () => {
    identityApplication.mockResolvedValue({ ...reading(), host_pool: { id: "pool", truncated: true, verified: 0, members: [] } });
    await setup()();
    expect(await screen.findByText(/separate certificates/)).toBeInTheDocument();
    expect(screen.queryByText(/Replacement observed on all/)).not.toBeInTheDocument();
  });
  it("says for each server of a group what it found and names the one without a new certificate", async () => {
    const member = (name: string, state: "verified" | "failed" | "pending", fingerprint: string) => ({
      identity_id: "id-" + name,
      target_id: "target-" + name,
      target_name: name,
      state,
      fingerprint,
      observed_fingerprint: fingerprint,
      certificate_id: "cert-" + name,
      checked_at: "2099-01-01T00:00:00Z",
    });
    const fresh = "b".repeat(64);
    identityApplication.mockResolvedValue({
      ...reading(),
      host_pool: {
        id: "pool",
        verified: 2,
        can_renew: false,
        members: [member("host-1", "verified", fresh), member("host-2", "verified", fresh), member("host-3", "failed", fresh)],
      },
    });
    await setup()();
    expect(await screen.findByText(/host-3: the last delivery failed/)).toBeInTheDocument();
    expect(screen.getByText(/host-1: a new certificate was delivered/)).toBeInTheDocument();
    expect(screen.getByText(/Not yet verified: host-3\./)).toBeInTheDocument();
  });
  it("counts a server that renewed before the warning was accepted, and never calls its certificate old", async () => {
    const member = (name: string, checked: number, fingerprint = "b".repeat(64)) => ({
      identity_id: "id-" + name,
      target_id: "target-" + name,
      target_name: name,
      state: "verified" as const,
      fingerprint,
      observed_fingerprint: fingerprint,
      certificate_id: "cert-" + name,
      checked_at: new Date(checked).toISOString(),
    });
    const beforeAcceptance = now - 180_000; // the notice was accepted two minutes ago
    const pool = (members: ReturnType<typeof member>[]) =>
      identityApplication.mockResolvedValue({ ...reading(), host_pool: { id: "pool", verified: members.length, can_renew: false, members } });
    pool([member("host-1", beforeAcceptance), member("host-2", now)]);
    await setup()();
    expect(await screen.findByText(/All 2 servers have a verified new certificate/)).toBeInTheDocument();
    cleanup();

    pool([member("host-1", beforeAcceptance - 3 * 60 * 60 * 1000), member("host-2", now), member("host-3", now, old)]);
    await setup()();
    expect(await screen.findByText(/host-1: the new certificate was last seen there on .*Its agent checks every hour/)).toBeInTheDocument();
    expect(screen.getByText(/host-3: still has the old certificate/)).toBeInTheDocument();
    expect(screen.queryByText(/host-1: still has the old certificate/)).not.toBeInTheDocument();
    expect(screen.getByText(/Not yet verified: host-1, host-3\./)).toBeInTheDocument();
  });
  it("removes current observations when their validity ends without another request", async () => {
    const check = setup();
    await check();
    await screen.findByText(/Replacement observed on all/);
    const clock = vi.spyOn(Date, "now").mockReturnValue(now + 7200001);
    try {
      act(() => {
        window.dispatchEvent(new Event("focus"));
      });
      expect(await screen.findByText(/Recovery unverified/)).toBeInTheDocument();
      expect(identityApplication).toHaveBeenCalledTimes(1);
    } finally {
      clock.mockRestore();
    }
  });
  it("offers inventory for an unbound certificate without matching by name", async () => {
    getCertificate.mockResolvedValue({ ...expiredSoon, identity_ids: [] });
    await setup()();
    expect(await screen.findByText(/No managed identity/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Inspect original certificate" })).toHaveAttribute("href", "/certificates?fingerprint=" + old);
    expect(identityApplication).not.toHaveBeenCalled();
  });
  it("does not pick one service from several", async () => {
    getCertificate.mockResolvedValue({ ...expiredSoon, identity_ids: ["one", "two"] });
    await setup()();
    expect(await screen.findByText(/multiple identities/)).toBeInTheDocument();
    expect(identityApplication).not.toHaveBeenCalled();
  });
  it.each(["tenant", "identity", "old id", "identity tenant", "successor id"])("rejects a mismatched %s without exposing data", async (which) => {
    const view = reading();
    if (which === "tenant") getCertificate.mockResolvedValueOnce({ ...expiredSoon, tenant_id: "other" });
    if (which === "old id") getCertificate.mockResolvedValueOnce({ ...expiredSoon, id: "other" });
    if (which === "identity") view.identity.id = "other";
    if (which === "identity tenant") view.identity.tenant_id = "other";
    if (which === "successor id") getCertificate.mockResolvedValueOnce(expiredSoon).mockResolvedValueOnce({ ...successor, id: "other" });
    identityApplication.mockResolvedValue(view);
    await setup()();
    expect(await screen.findByText(/Could not check the replacement/)).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });
  it.each(["rollback", "unrelated", "same", "expired", "pending", "stale", "before acceptance", "partial", "not extended", "unconfirmed"])(
    "leaves the case open for %s evidence",
    async (which) => {
      const view = reading(),
        review = view.backend_verification;
      if (which === "rollback") {
        review.direction = "rollback";
        review.state = "rolled_back";
      }
      if (which === "unrelated") review.previous = "e".repeat(64);
      if (which === "same") view.certificate.id = "old";
      if (which === "expired") getCertificate.mockResolvedValueOnce(expiredSoon).mockResolvedValueOnce({ ...successor, status: "expired" });
      if (which === "pending") getCertificate.mockResolvedValueOnce(expiredSoon).mockResolvedValueOnce({ ...successor, revocation_pending: true });
      if (which === "not extended") getCertificate.mockResolvedValueOnce(expiredSoon).mockResolvedValueOnce({ ...successor, not_after: stamp(100000) });
      if (which === "stale") review.backends[0]!.checked_at = stamp(-7200000);
      if (which === "before acceptance") {
        review.started_at = stamp(-135000);
        review.backends[0]!.checked_at = stamp(-130000);
      }
      if (which === "partial") review.backends.pop();
      if (which === "unconfirmed") review.state = "open";
      identityApplication.mockResolvedValue(view);
      await setup()();
      expect(await screen.findByRole("link", { name: "Review server evidence" })).toBeInTheDocument();
      expect(screen.queryByText(/Replacement observed on all/)).not.toBeInTheDocument();
      expect(screen.getByText(/Recovery unverified/)).toBeInTheDocument();
    },
  );
  const assigned = { ...notice, response: { ...notice.response!, assigned_to_you: true, accepted_at: stamp(-120000) } };
  const recovery = { state: "resolved" as const, version: "saved", evidence_sha256: "c".repeat(64), servers: 3, resolved_at: stamp(-1000) };
  const writable = [...access, "notifications:write"];
  function readyShared() {
    const current = { ...successor, identity_ids: ["app", "receipts"] };
    getCertificate.mockImplementation(async (id: string) => (id === "old" ? { ...expiredSoon, identity_ids: current.identity_ids } : current));
    identityApplication.mockImplementation(async (id: string) => ({
      ...reading(),
      identity: { ...reading().identity, id, name: id + ".test" },
      certificate: current,
    }));
    const shared = {
      applications: current.identity_ids.map((identity_id) => ({
        identity_id,
        name: identity_id + ".test",
        successor_id: "next",
        review_id: identity_id + "-review",
        current_fingerprint: fresh,
        servers: 3,
        renewals: 1,
      })),
      evidence_sha256: "b".repeat(64),
      servers: 6,
      valid_until: stamp(100000),
    };
    return { ...assigned, response: { ...assigned.response, shared_recovery: shared } };
  }
  async function openShared() {
    await setup(writable, assigned)();
    await userEvent.click(await screen.findByRole("button", { name: "Review linked identities (2)" }));
    await screen.findByText("receipts.test");
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
    await userEvent.click(await screen.findByRole("button", { name: "Check all applications together" }));
    expect(notification).toHaveBeenCalledWith(assigned.id, { include_renewal_path: true });
  }
  it("binds joint closure to the exact complete review and verifies the joint receipt", async () => {
    const updated = readyShared();
    notification.mockResolvedValue(updated);
    resolveExpiryNotice.mockResolvedValue({
      ...assigned,
      response: { ...assigned.response, recovery: { ...recovery, servers: 6, evidence_sha256: updated.response.shared_recovery.evidence_sha256 } },
    });
    await openShared();
    expect(await screen.findByText(/All 6 servers across 2 applications/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Resolve expiry warning" }));
    expect(resolveExpiryNotice).toHaveBeenCalledWith("197", {
      identity_id: "app",
      successor_id: "next",
      review_id: "app-review",
      expected_fingerprint: fresh,
      shared_evidence_sha256: "b".repeat(64),
    });
    expect(await screen.findByText(/Resolution recorded/)).toBeInTheDocument();
  });
  it.each(["subset", "duplicate", "tenant", "expiry", "count", "assignment", "fingerprint", "version", "withheld"])(
    "withholds joint resolution on %s",
    async (reason) => {
      const updated = readyShared();
      const review = updated.response.shared_recovery;
      if (reason === "subset") {
        review.applications.pop();
        review.servers = 3;
      }
      if (reason === "duplicate") review.applications[1].identity_id = "app";
      if (reason === "tenant") updated.tenant_id = "other";
      if (reason === "expiry") review.valid_until = stamp(-100);
      if (reason === "count") review.servers = 3;
      if (reason === "assignment") updated.response.assigned_to_you = false;
      if (reason === "fingerprint") review.applications[1].current_fingerprint = old;
      if (reason === "version") updated.response.recovery = recovery;
      notification.mockResolvedValue(reason === "withheld" ? assigned : updated);
      await openShared();
      expect(await screen.findByText(/Joint recovery remains unverified/)).toBeInTheDocument();
      const resolve = screen.queryByRole("button", { name: "Resolve expiry warning" });
      if (reason === "no write permission") expect(resolve).toBeDisabled();
      else expect(resolve).not.toBeInTheDocument();
      expect(resolveExpiryNotice).not.toHaveBeenCalled();
    },
  );
  it.each(["changed", "wrong receipt"])("removes the prior joint verdict after %s and requires a fresh check", async (reason) => {
    const updated = readyShared();
    notification.mockResolvedValue(updated);
    if (reason === "changed") resolveExpiryNotice.mockRejectedValue(new Error("stale proof"));
    else resolveExpiryNotice.mockResolvedValue({ ...assigned, response: { ...assigned.response, recovery: { ...recovery, servers: 6 } } });
    await openShared();
    await userEvent.click(await screen.findByRole("button", { name: "Resolve expiry warning" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Check all applications together again/);
    expect(screen.queryByText(/All 6 servers across 2 applications/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Check all applications together" }));
    expect(await screen.findByRole("button", { name: "Resolve expiry warning" })).toBeInTheDocument();
    expect(notification).toHaveBeenCalledTimes(2);
  });
  function sharedServices() {
    const shared = { ...expiredSoon, identity_ids: ["app", "receipts"] };
    getCertificate.mockImplementation(async (id: string) => (id === "old" ? shared : successor));
    identityApplication.mockImplementation(async (id: string) => ({
      ...reading(),
      identity: { ...reading().identity, id, name: id + ".test" },
      owner: { name: id === "app" ? "Orders on call" : "Receipts on call" },
      certificate: id === "app" ? successor : shared,
    }));
  }
  it("lets the responder inspect each linked application without resolving a shared warning from one", async () => {
    sharedServices();
    const check = setup(writable, assigned);
    await check();
    const button = await screen.findByRole("button", { name: "Review linked identities (2)" });
    expect(identityApplication).not.toHaveBeenCalled();
    await userEvent.click(button);
    expect(await screen.findByText(/Replacement observed on all 3/)).toBeInTheDocument();
    expect(await screen.findByText(/application still lists the certificate/)).toBeInTheDocument();
    for (const name of ["app", "receipts"]) {
      expect(screen.getByRole("link", { name: name + ".test" })).toHaveAttribute("href", "/identities?identity=" + name + "#backend-verification");
    }
    expect(screen.getByText(/Orders on call/)).toBeInTheDocument();
    expect(screen.getByText(/Receipts on call/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
    expect(notification).not.toHaveBeenCalled();
    expect(resolveExpiryNotice).not.toHaveBeenCalled();
    getCertificate.mockResolvedValue({ ...expiredSoon, identity_ids: [] });
    await check();
    expect(await screen.findByText(/No managed identity/)).toBeInTheDocument();
    expect(screen.queryByText(/Orders on call/)).not.toBeInTheDocument();
  });
  it.each(["tenant", "id", "denied", "successor"])("isolates a %s mismatch from the other application's evidence", async (reason) => {
    sharedServices();
    const view = reading();
    if (reason === "tenant") view.identity.tenant_id = "other";
    if (reason === "id") view.identity.id = "receipts";
    if (reason === "denied") identityApplication.mockRejectedValueOnce(new Error("private error"));
    else identityApplication.mockResolvedValueOnce({ ...view, owner: { name: "private owner" } });
    if (reason === "successor")
      getCertificate.mockImplementation(async (id: string) =>
        id === "old" ? { ...expiredSoon, identity_ids: ["app", "receipts"] } : { ...successor, tenant_id: "other" },
      );
    await setup(writable, assigned)();
    await userEvent.click(await screen.findByRole("button", { name: "Review linked identities (2)" }));
    expect(await screen.findByText(/Could not check the replacement/)).toBeInTheDocument();
    expect(await screen.findByText(/Receipts on call/)).toBeInTheDocument();
    expect(screen.queryByText(/private owner|private error|Replacement observed on all/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
  });
  it("requests only the current page of shared service evidence and never selects by hostname", async () => {
    const ids = ["app", "b", "c", "d", "e"];
    getCertificate.mockResolvedValue({ ...expiredSoon, identity_ids: ids });
    identityApplication.mockImplementation(async (id: string) => ({ identity: { ...reading().identity, id, name: "same.test" } }));
    await setup()();
    await userEvent.click(await screen.findByRole("button", { name: "Review linked identities (5)" }));
    expect(await screen.findByText("Identities 1–4 of 5")).toBeInTheDocument();
    expect(identityApplication.mock.calls.map(([id]) => id)).toEqual(ids.slice(0, 4));
    await userEvent.click(screen.getByRole("button", { name: "Next identities" }));
    expect(await screen.findByText("Identities 5–5 of 5")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "same.test" })).toHaveAttribute("href", "/identities?identity=e#backend-verification");
    expect(identityApplication).toHaveBeenCalledTimes(5);
    await userEvent.click(screen.getByRole("button", { name: "Previous identities" }));
    expect(await screen.findByText("Identities 1–4 of 5")).toBeInTheDocument();
  });
  it("cancels unfinished application reads on a page change", async () => {
    const ids = ["app", "b", "c", "d", "e"];
    getCertificate.mockResolvedValue({ ...expiredSoon, identity_ids: ids });
    const pending: AbortSignal[] = [];
    identityApplication.mockImplementation(async (id: string, signal?: AbortSignal) => {
      if (id === "e") return { identity: { ...reading().identity, id, name: "last.test" } };
      if (!signal) throw new Error("missing signal");
      pending.push(signal);
      return new Promise((_, reject) => signal.addEventListener("abort", () => reject(new Error("cancelled")), { once: true }));
    });
    await setup()();
    await userEvent.click(await screen.findByRole("button", { name: "Review linked identities (5)" }));
    expect(pending).toHaveLength(4);
    await userEvent.click(screen.getByRole("button", { name: "Next identities" }));
    expect(await screen.findByRole("link", { name: "last.test" })).toBeInTheDocument();
    expect(pending.every((s) => s.aborted)).toBe(true);
  });
  function laterRenewal() {
    const view = reading();
    const previous = "e".repeat(64);
    view.backend_verification.previous = previous;
    identityApplication.mockResolvedValue(view);
    const path = {
      identity_id: "app",
      successor_id: successor.id,
      review_id: "revision",
      original_fingerprint: old,
      previous_fingerprint: previous,
      current_fingerprint: fresh,
      renewals: 3,
    };
    return { view, path };
  }
  it("checks later renewals against the assigned warning before offering a new decision", async () => {
    const { path } = laterRenewal();
    const reopened = { ...assigned, response: { ...assigned.response, recovery: { ...recovery, state: "reopened" as const, version: "latest" } } };
    notification.mockResolvedValue({ ...reopened, response: { ...reopened.response, renewal_path: path } });
    resolveExpiryNotice.mockResolvedValue({ ...assigned, response: { ...assigned.response, recovery } });
    await setup(writable, reopened)();
    await screen.findByRole("link", { name: "Review server evidence" });
    expect(screen.getByText(/3 recorded renewals/)).toBeInTheDocument();
    expect(notification).toHaveBeenCalledWith("197", { include_renewal_path: true });
    await userEvent.click(screen.getByRole("button", { name: "Resolve expiry warning" }));
    expect(resolveExpiryNotice).toHaveBeenCalledWith("197", {
      identity_id: "app",
      successor_id: "next",
      expected_fingerprint: fresh,
      review_id: "revision",
      previous_version: "latest",
    });
    expect(await screen.findByText(/Resolution recorded/)).toBeInTheDocument();
  });
  it.each([
    "identity_id",
    "successor_id",
    "review_id",
    "original_fingerprint",
    "previous_fingerprint",
    "current_fingerprint",
    "renewals",
    "actor",
    "decision",
    "tenant",
    "notice",
    "leaf",
    "absent",
  ])("rejects an unrelated or stale renewal path (%s)", async (field) => {
    const { path } = laterRenewal();
    notification.mockResolvedValue({
      ...assigned,
      id: field === "notice" ? "198" : assigned.id,
      certificate_id: field === "leaf" ? "other" : assigned.certificate_id,
      tenant_id: field === "tenant" ? "other" : "t",
      response: {
        ...assigned.response,
        assigned_to_you: field !== "actor",
        recovery: field === "decision" ? recovery : undefined,
        renewal_path: field === "absent" ? undefined : { ...path, [field]: field === "renewals" ? 1 : "different" },
      },
    });
    await setup(writable, assigned)();
    expect(await screen.findByText(/Recovery unverified/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
  });
  it("counts the servers restored to the preceding renewal separately from the original certificate", async () => {
    const { view, path } = laterRenewal();
    const review = view.backend_verification;
    review.direction = "rollback";
    review.fingerprint = path.previous_fingerprint;
    review.verified = 1;
    review.state = "open";
    review.backends[0]!.observed_fingerprint = path.previous_fingerprint;
    for (const b of review.backends.slice(1)) b.state = "different";
    notification.mockResolvedValue({ ...assigned, response: { ...assigned.response, renewal_path: path } });
    const check = setup(writable, assigned);
    await check();
    await screen.findByRole("link", { name: "Review server evidence" });
    expect(screen.getByText(/Previous renewal observed on 1 of 3/)).toBeInTheDocument();
    expect(screen.getByText("third").closest("li")).toHaveTextContent("third.test:443");
    expect(screen.queryByText(/Original certificate observed|Resolve expiry warning/)).not.toBeInTheDocument();
    review.verified = 3;
    review.state = "rolled_back";
    for (const b of review.backends) {
      b.state = "verified";
      b.observed_fingerprint = path.previous_fingerprint;
    }
    await check();
    expect(await screen.findByText(/Previous renewal observed on all 3/)).toHaveTextContent("expiry risk remains");
    expect(screen.queryByText(/Original certificate observed|Resolve expiry warning/)).not.toBeInTheDocument();
  });
  it("keeps a stale listener visible after multiple renewals", async () => {
    const { view, path } = laterRenewal();
    view.backend_verification.state = "open";
    view.backend_verification.verified = 2;
    view.backend_verification.backends[2]!.state = "previous";
    view.backend_verification.backends[2]!.observed_fingerprint = path.previous_fingerprint;
    notification.mockResolvedValue({ ...assigned, response: { ...assigned.response, renewal_path: path } });
    await setup(writable, assigned)();
    await screen.findByRole("link", { name: "Review server evidence" });
    expect(screen.getByText(/third.test:443/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
  });
  it("allows the assigned responder to bind a decision to the reviewed replacement", async () => {
    resolveExpiryNotice.mockResolvedValue({ ...assigned, response: { ...assigned.response, recovery } });
    await setup(writable, assigned)();
    const button = await screen.findByRole("button", { name: "Resolve expiry warning" });
    await userEvent.click(button);
    expect(resolveExpiryNotice).toHaveBeenCalledWith("197", { identity_id: "app", successor_id: "next", expected_fingerprint: fresh, review_id: "revision" });
    expect(await screen.findByText(/Resolution recorded/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
  });
  it("pins a new resolution to the reopened decision and discards a stale review", async () => {
    resolveExpiryNotice.mockRejectedValue(new Error("Newer server readings disagree"));
    await setup(writable, {
      ...assigned,
      response: { ...assigned.response, recovery: { ...recovery, state: "reopened", version: "reopened", reopened_at: stamp(-500) } },
    })();
    expect(screen.getByText(/Reopened on/)).toBeInTheDocument();
    await userEvent.click(await screen.findByRole("button", { name: "Resolve expiry warning" }));
    expect(resolveExpiryNotice).toHaveBeenCalledWith("197", expect.objectContaining({ previous_version: "reopened" }));
    expect(await screen.findByText(/Newer server readings disagree/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
  });
  it("distinguishes a historical resolution from the original acceptance", async () => {
    await setup(writable, { ...assigned, response: { ...assigned.response, recovery } })();
    expect(await screen.findByText(/Resolved on/)).toBeInTheDocument();
    expect(screen.getByText(recovery.evidence_sha256)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resolve expiry warning" })).not.toBeInTheDocument();
    expect(screen.queryByText(/Verify the live certificate before/)).not.toBeInTheDocument();
  });
  it.each(["different responder", "no write permission", "partial", "rollback", "unbound successor", "old receipt", "missing review"])(
    "keeps resolution unavailable for %s",
    async (reason) => {
      const view = reason === "rollback" ? restoring() : reading();
      const check = view.backend_verification;
      if (reason === "partial") {
        check.backends[1]!.state = "missing";
        check.state = "open";
        check.verified = 2;
      }
      if (reason === "old receipt") check.backends[1]!.checked_at = stamp(-130000);
      if (reason === "missing review") check.review_id = "";
      if (reason === "unbound successor")
        getCertificate.mockImplementation(async (id: string) => (id === "old" ? expiredSoon : { ...successor, identity_ids: ["app", "other"] }));
      identityApplication.mockResolvedValue(view);
      await setup(reason === "no write permission" ? access : writable, reason === "different responder" ? notice : assigned)();
      await screen.findByRole("link", { name: /original certificate/i });
      const resolve = screen.queryByRole("button", { name: "Resolve expiry warning" });
      if (reason === "no write permission") expect(resolve).toBeDisabled();
      else expect(resolve).not.toBeInTheDocument();
      expect(resolveExpiryNotice).not.toHaveBeenCalled();
    },
  );
});
