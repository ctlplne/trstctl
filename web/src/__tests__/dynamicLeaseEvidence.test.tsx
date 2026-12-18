import { useEffect, useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { AppQueryProvider, useQueryClient } from "@/lib/query";
import type { DynamicLease } from "@/lib/api";
import { DynamicLeaseEvidence } from "@/pages/secrets/DynamicLeaseEvidence";
import { useDynamicLeaseMetadata } from "@/pages/secrets/useDynamicLeaseMetadata";

const { read } = vi.hoisted(() => ({ read: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, getDynamicLease: read } };
});

function Receipt({ receipt }: { receipt: DynamicLease }) {
  const result = useDynamicLeaseMetadata(receipt);
  const client = useQueryClient();
  const [credential, setCredential] = useState({ leaseID: receipt.id, value: "REVEAL-FIXTURE" } as { leaseID: string; value: string } | null);
  useEffect(() => {
    if (!result.active) setCredential(null);
  }, [result.active]);
  return (
    <>
      <DynamicLeaseEvidence
        lease={result.lease!}
        active={result.active}
        error={result.error}
        refresh={result.refresh}
        credential={credential}
        dismiss={() => setCredential(null)}
      />
      <button disabled={!result.active}>Renew fixture</button>
      <output data-testid="headroom">{result.headroom}</output>
      <button
        onClick={() => {
          expect(JSON.stringify(client.getQueriesData({ queryKey: ["dynamic-secret-lease"] }))).not.toMatch(/FORBIDDEN|credential/);
        }}
      >
        Inspect safe cache
      </button>
    </>
  );
}

function renderReceipt(receipt: DynamicLease) {
  return render(
    <AppQueryProvider>
      <Receipt receipt={receipt} />
    </AppQueryProvider>,
  );
}

describe("dynamic lease provider evidence", () => {
  let lease: DynamicLease;
  beforeEach(() => {
    read.mockReset();
    lease = {
      id: "exact-lease",
      provider: "qa-postgres",
      role: "reader",
      state: "active",
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 60000).toISOString(),
      hard_expires_at: new Date(Date.now() + 120000).toISOString(),
      revocation_status: "none",
    };
    read.mockResolvedValue(lease);
  });
  afterEach(cleanup);

  it("reveals an SSH certificate lease's key and certificate apart (A239-L11)", () => {
    const sshCredential = JSON.stringify({
      private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nFIXTURE-KEY\n-----END OPENSSH PRIVATE KEY-----\n",
      certificate: "ssh-ed25519-cert-v01@openssh.com AAAAFIXTURECERT trstctl-exact-lease\n",
      key_id: "trstctl-exact-lease",
      principals: ["deploy"],
    });
    render(
      <AppQueryProvider>
        <DynamicLeaseEvidence
          lease={lease}
          active={true}
          error={null}
          refresh={() => undefined}
          credential={{ leaseID: lease.id, value: sshCredential }}
          dismiss={() => undefined}
        />
      </AppQueryProvider>,
    );
    expect(screen.getByText("Reveal-once SSH private key for exact-lease")).toBeInTheDocument();
    expect(screen.getByText(/FIXTURE-KEY/)).toBeInTheDocument();
    expect(screen.getByText("SSH certificate")).toBeInTheDocument();
    expect(screen.getByText(/AAAAFIXTURECERT/)).toBeInTheDocument();
    expect(screen.getByText(/It signs in as deploy until it expires or the lease is revoked/)).toBeInTheDocument();
    expect(screen.queryByText(/"private_key"/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Reveal-once credential for/)).not.toBeInTheDocument();
  });

  it("refreshes provider completion on tab return and removes the reveal", async () => {
    renderReceipt(lease);
    expect(await screen.findByText("REVEAL-FIXTURE")).toBeInTheDocument();
    await waitFor(() => expect(read).toHaveBeenCalledWith(lease.id, expect.any(AbortSignal)));
    read.mockResolvedValue({
      ...lease,
      state: "revoked",
      revocation_status: "completed",
      revocation_completed_at: new Date().toISOString(),
      credential: "FORBIDDEN-METADATA-CREDENTIAL",
    });
    act(() => document.dispatchEvent(new Event("visibilitychange")));
    expect(await screen.findByText("Provider confirmed credential removal")).toBeInTheDocument();
    expect(screen.queryByText("REVEAL-FIXTURE")).not.toBeInTheDocument();
    expect(screen.queryByText("FORBIDDEN-METADATA-CREDENTIAL")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Renew fixture" })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "Inspect safe cache" }));
  });

  it("separates a revoked lease from the live sessions a database still has to end", async () => {
    const pending = { ...lease, state: "revoked", revocation_status: "pending" as const };
    read.mockResolvedValue(pending);
    renderReceipt(pending);
    expect(await screen.findByText("Revocation queued; provider removal pending")).toBeVisible();
    expect(screen.getByText("Lease state in trstctl").nextElementSibling).toHaveTextContent("revoked");
    expect(screen.getByText(/open sessions may still work/i)).toBeVisible();
    expect(screen.queryByText(/after the lease deadline/)).toBeNull();
    expect(screen.queryByText("REVEAL-FIXTURE")).toBeNull();
  });

  it("shows second-level times and measures confirmation against the deadline", async () => {
    const late = {
      ...lease,
      state: "revoked",
      revocation_status: "completed" as const,
      issued_at: "2026-12-18T19:48:01.000Z",
      expires_at: "2026-12-18T19:48:26.000Z",
      revocation_completed_at: "2026-12-18T19:48:41.562Z",
    };
    read.mockResolvedValue(late);
    renderReceipt(late);
    expect(await screen.findByText("Provider confirmed credential removal")).toBeVisible();
    expect(screen.getByText("Revocation deadline").nextElementSibling).toHaveTextContent(/:26\b/);
    expect(screen.getByText("Provider removal confirmed at").nextElementSibling).toHaveTextContent(/:41\b/);
    expect(screen.getByText(/15\.562 seconds after the lease deadline/)).toBeVisible();
    expect(screen.queryByText(/open sessions may still work/i)).toBeNull();
  });

  it("does not describe an early confirmation as late or repeat the warning after recovery", async () => {
    const closed = { ...lease, state: "revoked", revocation_status: "completed" as const, revocation_completed_at: lease.issued_at };
    read.mockResolvedValue(closed);
    renderReceipt(closed);
    expect(await screen.findByText("Provider confirmed credential removal")).toBeVisible();
    expect(screen.queryByText(/after the lease deadline/)).toBeNull();
    expect(screen.queryByText(/access may continue/i)).toBeNull();
    expect(screen.getByText(/test a new login/i)).toBeVisible();
  });

  it("does not infer a provider response time from obsolete or unavailable metadata", async () => {
    const stale = {
      ...lease,
      state: "revoked",
      revocation_status: "completed" as const,
      expires_at: "2026-12-18T19:48:26.000Z",
      revocation_completed_at: "2026-12-18T19:48:41.562Z",
    };
    read.mockRejectedValue(new Error("metadata unavailable"));
    renderReceipt(stale);
    await waitFor(() => expect(screen.getByText("metadata unavailable")).toBeVisible());
    expect(screen.queryByText(/after the lease deadline/)).toBeNull();
    expect(screen.queryByText(/test a new login/i)).toBeNull();
  });

  it.each(["", "0001-01-01T00:00:00Z", "invalid"])("does not credit an unusable removal timestamp %s", async (stamp) => {
    const closed = { ...lease, state: "revoked", revocation_status: "completed" as const, revoked_at: "2026-12-18T19:48:37Z", revocation_completed_at: stamp };
    read.mockResolvedValue(closed);
    renderReceipt(closed);
    expect(screen.queryByText("Provider confirmed credential removal")).toBeNull();
    expect(await screen.findByText("Lease ended; provider removal unconfirmed")).toBeVisible();
    expect(screen.getByText("Lease closed at").nextElementSibling).toHaveTextContent(/:37\b/);
    expect(screen.queryByText(/after the lease deadline/)).toBeNull();
  });

  it("shows no renewal allowance after revocation is queued", async () => {
    read.mockResolvedValue({ ...lease, state: "revoked", revocation_status: "pending" });
    renderReceipt(lease);
    expect(await screen.findByText("Revocation queued; provider removal pending")).toBeInTheDocument();
    expect(screen.getByTestId("headroom")).toHaveTextContent("0");
    expect(screen.queryByText("Provider confirmed credential removal")).not.toBeInTheDocument();
    expect(screen.queryByText("REVEAL-FIXTURE")).not.toBeInTheDocument();
  });

  it("does not call early AWS STS lease closure provider removal", async () => {
    const nativeExpiry = new Date(Date.now() + 15 * 60000).toISOString();
    const awsLease = {
      ...lease,
      provider: "qa-aws-sts",
      state: "revoked",
      revocation_status: "pending" as const,
      native_expires_at: nativeExpiry,
    };
    read.mockResolvedValue(awsLease);
    renderReceipt(awsLease);
    expect(await screen.findByText("Lease closed; AWS session may remain valid")).toBeInTheDocument();
    expect(screen.getByText("AWS session expires at")).toBeInTheDocument();
    expect(screen.queryByText("Provider confirmed credential removal")).not.toBeInTheDocument();
    read.mockResolvedValue({ ...awsLease, revocation_status: "completed", revocation_completed_at: nativeExpiry });
    act(() => document.dispatchEvent(new Event("visibilitychange")));
    expect(await screen.findByText("AWS session reached native expiry")).toBeInTheDocument();
    expect(screen.getByText("AWS session expiry confirmed at")).toBeInTheDocument();
  });

  it("says an AWS lease that could chain roles ends an hour past its session (N3-L3)", async () => {
    const until = new Date(Date.now() + 75 * 60000).toISOString();
    const chaining = {
      ...lease,
      provider: "qa-aws-sts",
      state: "revoked",
      revocation_status: "pending" as const,
      native_expires_at: until,
      role_chaining: true,
    };
    read.mockResolvedValue(chaining);
    renderReceipt(chaining);
    expect(await screen.findByText("Lease closed; AWS session may remain valid")).toBeInTheDocument();
    expect(screen.getByText("AWS sessions from this lease end by")).toBeInTheDocument();
    expect(screen.queryByText("AWS session expires at")).not.toBeInTheDocument();
    expect(screen.getByText(/any session chained from them, may work in AWS until the time below/)).toBeInTheDocument();
  });

  it("names how a GitHub App or OAuth token ended, not an AWS session (OD-5)", async () => {
    const expiry = new Date(Date.now() + 15 * 60000).toISOString();
    const tokenLease = {
      ...lease,
      provider: "qa-github",
      state: "revoked",
      revocation_status: "pending" as const,
      native_expires_at: expiry,
      native_expiry_kind: "github_app_token" as const,
    };
    read.mockResolvedValue(tokenLease);
    renderReceipt(tokenLease);
    expect(await screen.findByText("Lease closed; the token may stay valid until its expiry")).toBeInTheDocument();
    expect(screen.getByText("Token expires at")).toBeInTheDocument();
    expect(screen.queryByText(/AWS session/)).not.toBeInTheDocument();
    read.mockResolvedValue({ ...tokenLease, revocation_status: "completed", revocation_completed_at: expiry, revocation_method: "token_revoked" as const });
    act(() => document.dispatchEvent(new Event("visibilitychange")));
    expect(await screen.findByText("Provider revoked the token")).toBeInTheDocument();
    expect(screen.getByText("Token revocation confirmed at")).toBeInTheDocument();
    cleanup();

    const oauthLease = { ...tokenLease, provider: "qa-oauth", native_expiry_kind: "oauth_token" as const };
    const lapsed = { ...oauthLease, revocation_status: "completed" as const, revocation_completed_at: expiry, revocation_method: "native_expiry" as const };
    read.mockResolvedValue(lapsed);
    renderReceipt(lapsed);
    expect(await screen.findByText("Token reached its native expiry")).toBeInTheDocument();
    expect(screen.getByText("Token expiry confirmed at")).toBeInTheDocument();
    cleanup();

    const denied = {
      ...tokenLease,
      provider: "qa-aws-sts",
      native_expiry_kind: "aws_session" as const,
      revocation_status: "completed" as const,
      revocation_completed_at: expiry,
      revocation_method: "deny_policy" as const,
    };
    read.mockResolvedValue(denied);
    renderReceipt(denied);
    expect(await screen.findByText("AWS session denied before its expiry")).toBeInTheDocument();
    expect(screen.getByText("AWS session denial confirmed at")).toBeInTheDocument();
  });

  it("names who requested the lease (G1-L1)", async () => {
    const requested = { ...lease, requested_by: "oidc|dana-ops" };
    read.mockResolvedValue(requested);
    renderReceipt(requested);
    expect(await screen.findByText("Requested by")).toBeInTheDocument();
    expect(screen.getByText("oidc|dana-ops")).toBeInTheDocument();
  });

  it("uses the persisted original renewal limit for an active lease", async () => {
    renderReceipt(lease);
    await waitFor(() => expect(read).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId("headroom")).toHaveTextContent("60");
  });

  it("clears the reveal at the deadline without waiting for the next provider read", async () => {
    lease = { ...lease, expires_at: new Date(Date.now() + 300).toISOString() };
    read.mockResolvedValue(lease);
    renderReceipt(lease);
    expect(await screen.findByText("REVEAL-FIXTURE")).toBeInTheDocument();
    expect(await screen.findByText("Lease ended; provider removal unconfirmed")).toBeInTheDocument();
    expect(screen.queryByText("REVEAL-FIXTURE")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Renew fixture" })).toBeDisabled();
    expect(read).toHaveBeenCalledTimes(1);
  });

  it.each(["different lease", "read failure"])("clears stale proof on %s", async (failure) => {
    renderReceipt(lease);
    expect(await screen.findByText("REVEAL-FIXTURE")).toBeInTheDocument();
    await waitFor(() => expect(read).toHaveBeenCalledTimes(1));
    if (failure === "different lease") read.mockResolvedValue({ ...lease, id: "another-lease", credential: "FORBIDDEN" });
    else read.mockRejectedValue(new Error("metadata unavailable"));
    fireEvent.click(screen.getByRole("button", { name: "Refresh lease status" }));
    await waitFor(() => expect(screen.queryByText("REVEAL-FIXTURE")).not.toBeInTheDocument());
    expect(screen.getByRole("button", { name: "Renew fixture" })).toBeDisabled();
    expect(screen.queryByText("another-lease")).not.toBeInTheDocument();
    expect(screen.queryByText("Provider confirmed credential removal")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Inspect safe cache" }));
  });
});
