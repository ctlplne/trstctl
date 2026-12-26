import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RbacProvider } from "@/components/rbac";
import { AppQueryProvider, invalidateAppQueryKeys } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import type { IdentityApplicationView } from "@/lib/api";
import { endpointBindingDefaultsFromSearch } from "@/lib/endpointBindingDefaults";
import { ApplicationBackends } from "@/pages/identities/ApplicationBackends";
import { IdentityApplicationPanel } from "@/pages/identities/IdentityApplicationPanel";
import { api } from "@/lib/api";
import { ApiError } from "@/lib/apiTransport";

const { requestRead, auth } = vi.hoisted(() => ({
  requestRead: vi.fn(),
  auth: { user: { tenant_id: "t1", subject: "operator", permissions: ["certs:read"] } },
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
const { read, approvalsPage, alertsPage } = vi.hoisted(() => ({ read: vi.fn(), approvalsPage: vi.fn(), alertsPage: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      identityApplication: read,
      issuanceRequest: requestRead,
      identityApplicationApprovals: approvalsPage,
      identityApplicationAlerts: alertsPage,
    },
  };
});

type StepPreview = IdentityApplicationView["review_plan"][number]["preview"];
const stepPreview = (preview: Partial<StepPreview> & Pick<StepPreview, "state">): StepPreview => ({
  ready: true,
  refusals: [],
  warnings: [],
  policy: [],
  readback: [],
  ...preview,
});
const renewal = stepPreview({ state: "previewed", from: "deployed", to: "renewing", event_type: "identity.renewing" });

const fixture = (): IdentityApplicationView => ({
  identity: {
    id: "app-1",
    tenant_id: "t1",
    owner_id: "owner-1",
    kind: "x509_certificate",
    name: "orders.example.test",
    status: "deployed",
  } as IdentityApplicationView["identity"],
  inventory_state: "served",
  owner: { id: "owner-1", name: "orders-app", kind: "workload" },
  issuer: { source: "external", id: "corp-digicert", name: "Corporate DigiCert", certificate_issuer: "CN=DigiCert Test Issuing CA" },
  profile: { name: "orders-tls", version: 4, spec_digest: "digest", requires_approval: true, enrollment_methods: ["acme", "api"] },
  certificate: { id: "cert-2", fingerprint: "fp-2", serial: "0a0b", status: "active", not_after: "2030-02-01T00:00:00Z" },
  destination: {
    target_id: "target-1",
    name: "arn:aws:acm:us-east-1:123456789012:certificate/orders",
    connector: "aws-acm",
    revision: "rev-1",
    enabled: true,
    last_delivery_status: "delivered",
    last_delivery_fingerprint: "fp-2",
    last_delivery_at: "2030-01-01T10:00:00Z",
  },
  served: { fingerprint: "fp-2", vantage: "relay", at: "2030-01-01T11:00:00Z", matches_current: true },
  approvals: [],
  renewal: { due: false, next_action: "renew before expiry", blockers: [], source: "profile" },
  alerts: [],
  actions: [
    { action: "recover", available: false, method: "POST", path: "/x", reason: "nothing to recover: renewal has not failed and no rollback holds it" },
    { action: "revoke", available: true, method: "POST", path: "/x" },
    { action: "retire", available: false, method: "POST", path: "/x", reason: "a certificate is retired after it is revoked" },
  ],
  defaults: { owner_id: "owner-1", profile_name: "orders-tls", issuer_source: "external", issuer_id: "corp-digicert", connector: "aws-acm" },
  review_plan: [
    { action: "approve", subject: "orders-tls", preview: renewal },
    { action: "issue", subject: "external:corp-digicert", preview: renewal },
    {
      action: "deploy",
      subject: "arn:aws:acm:us-east-1:123456789012:certificate/orders (aws-acm)",
      preview: stepPreview({ state: "later", from: "renewing", to: "deployed", event_type: "identity.renewed" }),
    },
    { action: "verify", subject: "relay", preview: stepPreview({ state: "later" }) },
  ],
});

function show() {
  return render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <AppQueryProvider>
          <IdentityApplicationPanel identityId="app-1" />
        </AppQueryProvider>
      </IntlProvider>
    </MemoryRouter>,
  );
}

describe("host-key pool in the application view", () => {
  function pool(): NonNullable<IdentityApplicationView["host_pool"]> {
    return {
      id: "app-1",
      verified: 3,
      can_renew: true,
      members: [1, 2, 3].map((i) => ({
        identity_id: "app-" + i,
        target_id: "target-" + i,
        target_name: "host-" + i,
        address: "127.0.0.1:804" + i,
        revision: "r" + i,
        state: "verified" as const,
        certificate_id: "c" + i,
        fingerprint: "fp" + i,
        receipt_id: "receipt-" + i,
      })),
    };
  }
  function plan(i: string) {
    const n = i.slice(-1);
    return {
      identity_id: i,
      identity_name: "orders.example.test",
      owner_id: "owner-1",
      from: "deployed",
      to: "renewing",
      ready: true,
      expected_version: 4,
      request_fingerprint: "plan" + n,
      selected_renewal: {
        certificate_id: "c" + n,
        fingerprint: "fp" + n,
        target_id: "target-" + n,
        target_revision: "r" + n,
        issuer_source: "external",
        issuer_id: "corp-digicert",
        owner_id: "owner-1",
        approval_required: n === "2",
        profile: { profile_name: "orders-tls", profile_version: 4 },
      },
    } as Awaited<ReturnType<typeof api.previewSelectedRenewal>>;
  }
  const display = (p = pool()) => {
    read.mockResolvedValue({ ...fixture(), host_pool: p });
    show();
  };
  const review = () => screen.findByRole("button", { name: "Review all servers" });
  beforeEach(() => {
    cleanup();
    read.mockReset();
    auth.user.permissions = ["certs:read", "connectors:read", "identities:write"];
    vi.spyOn(api, "previewSelectedRenewal").mockImplementation(async (id) => plan(id));
    vi.spyOn(api, "applySelectedRenewal").mockImplementation(async (p) => ({ ...fixture().identity, id: p.identity_id, status: "renewing" }));
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });
  it("requires a fresh review, sends each host its own renewal once and waits for new listener evidence", async () => {
    const user = userEvent.setup();
    display();
    await user.click(await review());
    const button = await screen.findByRole("button", { name: "Renew all servers" });
    expect(api.previewSelectedRenewal).toHaveBeenCalledTimes(3);
    expect(api.applySelectedRenewal).not.toHaveBeenCalled();
    expect(screen.getByText(/approval required/i)).toBeInTheDocument();
    expect(screen.getAllByText("No separate approver needed")).toHaveLength(2);
    await user.click(button);
    await waitFor(() => expect(api.applySelectedRenewal).toHaveBeenCalledTimes(3));
    expect(vi.mocked(api.applySelectedRenewal).mock.calls.map((c) => c[0].selected_renewal?.certificate_id)).toEqual(["c1", "c2", "c3"]);
    expect(screen.queryByRole("button", { name: "Renew all servers" })).not.toBeInTheDocument();
    expect(await screen.findByText("0 of 3 replacements verified")).toBeInTheDocument();
  });
  it("continues only the one unconfirmed request with its original preview after a partial reply", async () => {
    const user = userEvent.setup();
    vi.mocked(api.applySelectedRenewal)
      .mockResolvedValueOnce({ ...fixture().identity, id: "app-1", status: "renewing" })
      .mockRejectedValueOnce(new Error("lost response"));
    display();
    await user.click(await review());
    await user.click(await screen.findByRole("button", { name: "Renew all servers" }));
    expect(await screen.findByText(/Request unconfirmed/)).toBeInTheDocument();
    const prior = vi.mocked(api.applySelectedRenewal).mock.calls[1][0];
    await user.click(await screen.findByRole("button", { name: "Continue outstanding requests" }));
    await waitFor(() => expect(api.applySelectedRenewal).toHaveBeenCalledTimes(4));
    const attempts = vi.mocked(api.applySelectedRenewal).mock.calls;
    expect(attempts[3][0]).toEqual(prior);
    expect(attempts.map((c) => c[0].identity_id)).toEqual(["app-1", "app-2", "app-3", "app-2"]);
  });
  it("does not submit a subset if any target changed during review", async () => {
    const user = userEvent.setup();
    const different = plan("app-2");
    if (different.selected_renewal) different.selected_renewal.target_revision = "reconfigured";
    vi.mocked(api.previewSelectedRenewal).mockResolvedValueOnce(plan("app-1")).mockResolvedValueOnce(different);
    display();
    await user.click(await review());
    expect(await screen.findByText(/Refresh the server group/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Renew all servers" })).not.toBeInTheDocument();
    expect(api.applySelectedRenewal).not.toHaveBeenCalled();
  });
  it("rechecks the complete roster before any submission", async () => {
    const user = userEvent.setup();
    display();
    await user.click(await review());
    const button = await screen.findByRole("button", { name: "Renew all servers" });
    const changed = pool();
    changed.members.pop();
    read.mockResolvedValue({ ...fixture(), host_pool: changed });
    await user.click(button);
    expect(await screen.findByText(/Refresh the server group/i)).toBeInTheDocument();
    expect(api.applySelectedRenewal).not.toHaveBeenCalled();
  });
  it("keeps the failure visible on the first server and only opens the failed receipt", async () => {
    const user = userEvent.setup();
    const p = pool();
    p.members[2].state = "failed";
    p.members[2].observed_fingerprint = "previous-leaf";
    p.verified = 2;
    p.can_renew = false;
    const detail = vi.spyOn(api, "connectorDelivery").mockRejectedValue(new Error("refused"));
    display(p);
    expect(await screen.findByText("2 of 3 servers verified")).toBeInTheDocument();
    expect(screen.getByText("previous-leaf")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Review all servers" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Review delivery for host-3" }));
    await waitFor(() => expect(detail).toHaveBeenCalledWith("receipt-3"));
    expect(detail).toHaveBeenCalledTimes(1);
    expect(api.applySelectedRenewal).not.toHaveBeenCalled();
  });
  it("blocks a truncated group instead of claiming partial coverage", async () => {
    const p = pool();
    p.truncated = true;
    p.verified = 0;
    p.members = [];
    p.can_renew = false;
    display(p);
    expect(await screen.findByText(/too many servers/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Review all servers" })).not.toBeInTheDocument();
  });
});

describe("certificate application view (A244)", () => {
  beforeEach(() => {
    cleanup();
    read.mockReset();
    requestRead.mockReset();
    auth.user.permissions = ["certs:read"];
    approvalsPage.mockReset();
    alertsPage.mockReset();
  });

  it.each([
    ["issuing", "Issuing", "Signing is pending."],
    ["issuance_failed", "Issuance failed", "The worker stopped before recording a certificate."],
    ["issuance_unconfirmed", "Issuance unconfirmed", "The certificate could not be confirmed."],
  ] as const)("explains %s without showing a completed issuance", async (status, label, detail) => {
    const view = fixture();
    view.identity.status = status;
    view.inventory_state = status;
    view.certificate = undefined;
    view.served = undefined;
    if (status === "issuance_failed") view.identity.issuance_failure_code = "issuance_attempts_exhausted";
    read.mockResolvedValue(view);
    show();
    expect(await screen.findByText(label)).toBeVisible();
    expect(screen.getByText(detail, { exact: false })).toBeVisible();
    if (status === "issuance_failed") expect(screen.getByText("issuance_attempts_exhausted")).toBeVisible();
    expect(screen.queryByText("Issued")).toBeNull();
  });

  it.each(["issuing", "issuance_failed", "issuance_unconfirmed"] as const)("separates request acceptance from a certificate in %s", async (status) => {
    const view = fixture();
    view.identity.status = status;
    view.inventory_state = status;
    view.certificate = undefined;
    view.served = undefined;
    view.review_plan = [{ action: "issue", subject: "external:orders", preview: stepPreview({ state: "accepted", from: "requested", to: "issued" }) }];
    read.mockResolvedValue(view);
    show();
    expect(await screen.findByText(/Request accepted for orders.example.test/)).toBeVisible();
    expect(screen.queryByText(/the identity is issued/i)).not.toBeInTheDocument();
    expect(screen.getByText(/Confirm revocation of any signed certificate with its issuer/)).toBeVisible();
    expect(screen.getByText(/Check the original signing result before attempting recovery/)).toBeVisible();
    expect(screen.queryByText(/nothing to recover/i)).not.toBeInTheDocument();
  });

  it("keeps the normal action state after the certificate has been verified", async () => {
    read.mockResolvedValue(fixture());
    show();
    expect(await screen.findByText(/nothing to recover: renewal has not failed/)).toBeVisible();
    expect(screen.getByText("Available now")).toBeVisible();
    expect(screen.queryByText(/Confirm revocation of any signed certificate/)).not.toBeInTheDocument();
  });

  it("shows the refused certificate's warning before asking again, and asks once", async () => {
    auth.user.permissions = ["certs:read", "certs:issue"];
    const view = fixture();
    view.identity.status = "issuance_failed";
    view.inventory_state = "issuance_failed";
    view.certificate = undefined;
    view.served = undefined;
    view.identity.issuance_failure_code = "external_ca_profile_refused";
    const warning = "The CA sent a certificate valid for 24 hours; the rule allows 30 minutes.";
    view.review_plan = [{ action: "issue", subject: "external:corp", preview: stepPreview({ state: "previewed", warnings: [warning] }) }];
    read.mockResolvedValue(view);
    const retry = vi.spyOn(api, "retryFirstIssuance").mockResolvedValue({} as never);
    show();
    expect(await screen.findByText(warning, { exact: false })).toBeVisible();
    const again = screen.getByRole("button", { name: "Try again" });
    await userEvent.click(again);
    expect(await screen.findByText("Asked again. The result shows here.")).toBeVisible();
    expect(retry).toHaveBeenCalledTimes(1);
    expect(retry.mock.calls[0][0]).toBe("app-1");
    expect(again).toBeDisabled();
    retry.mockRestore();
  });

  describe("linked decision", () => {
    const id = "885c7e69-597d-4b94-99b6-6b121ecb85c2";
    const approved = {
      id,
      tenant_id: "t1",
      identity_id: "app-1",
      requester: "applicant@example.test",
      decided_by: "reviewer@example.test",
      decided_at: "2030-01-01T10:00:00Z",
      status: "approved",
      justification: "sensitive intake details",
    };
    beforeEach(() => {
      const view = fixture();
      view.identity.attributes = { issuance_request_id: id, decided_by: "untrusted@example.test" };
      view.identity.status = "issuance_failed";
      view.inventory_state = "issuance_failed";
      view.identity.issuance_failure_code = "external_ca_vault_access_denied";
      view.certificate = undefined;
      view.served = undefined;
      read.mockResolvedValue(view);
    });

    it("shows the approving person next to a failed signature, independently of operation reviews", async () => {
      requestRead.mockResolvedValue(approved);
      show();
      expect(await screen.findByText(/Approved by reviewer@example.test/)).toBeVisible();
      expect(requestRead).toHaveBeenCalledWith(id);
      expect(screen.getByText(id)).toBeVisible();
      expect(screen.getByText(/applicant@example.test/)).toBeVisible();
      expect(screen.getByText(/Vault denied access/)).toBeVisible();
      expect(screen.getByText("No operation approvals are visible here.")).toBeVisible();
      expect(screen.queryByText(/untrusted@example.test|sensitive intake details|No approvals were asked for/)).not.toBeInTheDocument();
    });

    it("keeps a sole operator decision distinct on an issued request", async () => {
      const view = fixture();
      view.identity.attributes = { issuance_request_id: id };
      read.mockResolvedValue(view);
      requestRead.mockResolvedValue({ ...approved, status: "issued", sole_operator: true, decided_by: approved.requester });
      show();
      expect(await screen.findByText(/Single-operator approval by applicant@example.test/)).toBeVisible();
    });

    it.each([{ id: "other" }, { tenant_id: "t2" }, { identity_id: "app-2" }, { decided_at: undefined }, { status: "cancelled" }])(
      "does not borrow a different or incomplete decision %j",
      async (patch) => {
        requestRead.mockResolvedValue({ ...approved, ...patch });
        show();
        expect(await screen.findByText("The original approval could not be verified.")).toBeVisible();
        expect(screen.queryByText(/reviewer@example.test|untrusted@example.test/)).not.toBeInTheDocument();
      },
    );

    it("keeps the failure visible without requesting restricted evidence", async () => {
      auth.user.permissions = ["identities:read", "approvals:review"];
      show();
      expect(await screen.findByText(/Certificate read access is required/)).toBeVisible();
      expect(screen.getByText(/Vault denied access/)).toBeVisible();
      expect(requestRead).not.toHaveBeenCalled();
    });

    it("keeps the identity visible if access policy refuses the separate request read", async () => {
      requestRead.mockRejectedValue(new Error("private policy reason"));
      show();
      expect(await screen.findByText("The original approval could not be verified.")).toBeVisible();
      expect(screen.getByText(/Vault denied access/)).toBeVisible();
      expect(screen.queryByText(/private policy reason|reviewer@example.test/)).not.toBeInTheDocument();
    });

    it("does not turn a path fragment into an API request", async () => {
      const view = fixture();
      view.identity.attributes = { issuance_request_id: ".." };
      read.mockResolvedValue(view);
      show();
      expect(await screen.findByText("The original approval could not be verified.")).toBeVisible();
      expect(requestRead).not.toHaveBeenCalled();
    });
  });

  it("shows an actionable Vault check without claiming the signing attempt is safe to repeat", async () => {
    const view = fixture();
    view.identity.status = "issuance_failed";
    view.inventory_state = "issuance_failed";
    view.identity.issuance_failure_code = "external_ca_vault_result_unconfirmed";
    view.certificate = undefined;
    view.served = undefined;
    read.mockResolvedValue(view);
    show();
    expect(await screen.findByText(/Vault may already have signed/)).toBeVisible();
    expect(screen.getByText("external_ca_vault_result_unconfirmed")).toBeVisible();
  });

  it("explains the failed endpoint check in both inventory and destination", async () => {
    const view = fixture();
    view.inventory_state = "verify_failed";
    view.destination!.last_delivery_status = "verify_failed";
    view.served = undefined;
    read.mockResolvedValue(view);
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    expect(await section.findByText(/Check the certificate the endpoint serves/)).toBeVisible();
    expect(section.getAllByText("Verification failed")).toHaveLength(2);
    expect(section.queryByText("Seen in use")).not.toBeInTheDocument();
    expect(section.queryByText("Delivered")).not.toBeInTheDocument();
  });

  it("keeps an unverified backend visible even when the inventory says served", async () => {
    const view = fixture();
    const old = "b".repeat(64);
    const current = "a".repeat(64);
    view.backend_verification = {
      review_id: "review-13",
      direction: "replace",
      state: "open",
      expected: 3,
      verified: 2,
      fingerprint: current,
      previous: old,
      started_at: "2030-01-01T00:00:00Z",
      as_of: "2030-01-01T00:30:00Z",
      backends: ["a", "b", "c"].map((id) => ({
        target_id: id,
        revision: "rev-1",
        address: id + ".test:443",
        name: "cart-" + id,
        state: id === "c" ? "previous" : "verified",
        checked_at: "2030-01-01T00:29:00Z",
        agent: "relay",
        evidence_digest: "d".repeat(64),
        observed_fingerprint: id === "c" ? old : current,
        next_action: id === "c" ? "Check the listener reload." : undefined,
      })),
    };
    read.mockResolvedValue(view);
    show();
    const evidence = within(await screen.findByRole("region", { name: "Backend verification" }));
    expect(evidence.getByText("2 of 3 verified")).toBeInTheDocument();
    expect(evidence.getByText("Change open")).toBeInTheDocument();
    const last = within(evidence.getByText("cart-c").closest("li")!);
    expect(last.getByText(old)).toBeInTheDocument();
    expect(last.getByText("Still presenting the previous certificate")).toBeInTheDocument();
    expect(last.getByText("Check the listener reload.")).toBeInTheDocument();
    expect(evidence.queryByRole("button", { name: "Review backends" })).not.toBeInTheDocument();
    expect(evidence.queryByRole("button", { name: "Check servers now" })).not.toBeInTheDocument();
  });

  it("rechecks the exact reviewed servers and waits for fresh evidence, including failed observations", async () => {
    const user = userEvent.setup();
    const view = fixture();
    view.can_review_backends = true;
    const wanted = "b".repeat(64);
    view.backend_verification = {
      review_id: "members-v1",
      direction: "rollback",
      state: "open",
      expected: 3,
      verified: 2,
      fingerprint: wanted,
      started_at: "2030-01-01T00:00:00Z",
      as_of: "2030-01-01T00:32:00Z",
      backends: ["a", "b", "c"].map((id) => ({
        target_id: id,
        name: id,
        address: id + ".test:443",
        revision: "1",
        state: id === "c" ? "missing" : "verified",
        agent: "office",
        observed_fingerprint: wanted,
        evidence_digest: "d".repeat(64),
        checked_at: "2030-01-01T00:29:00Z",
      })),
    };
    const request = vi.spyOn(api, "verifyApplicationBackends").mockRejectedValueOnce(new Error("interrupted")).mockResolvedValue({
      expected: 3,
      request_id: "request-one",
      queued_at: "2030-01-01T00:31:00Z",
    });
    const refresh = vi.fn();
    const page = () => (
      <MemoryRouter>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <ApplicationBackends view={view} refresh={refresh} />
        </IntlProvider>
      </MemoryRouter>
    );
    try {
      const { rerender } = render(page());
      const button = screen.getByRole("button", { name: "Check servers now" });
      expect(request).not.toHaveBeenCalled();
      await user.click(button);
      expect(await screen.findByRole("alert")).toHaveTextContent("Could not confirm");
      await user.click(button);
      expect(request.mock.calls[0]).toEqual(["app-1", { review_id: "members-v1", expected_fingerprint: wanted }, expect.any(String)]);
      expect(request.mock.calls[1]).toEqual(request.mock.calls[0]);
      expect(refresh).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/New readings from 0 of 3/)).toBeVisible();
      expect(button).toBeDisabled();
      expect(screen.getByText("2 of 3 verified")).toBeVisible();
      const review = view.backend_verification;
      view.backend_verification = {
        ...review,
        backends: review.backends.map((b, i) => ({ ...b, checked_at: i === 2 ? b.checked_at : "2030-01-01T00:31:30Z" })),
      };
      rerender(page());
      expect(screen.getByText(/New readings from 2 of 3/)).toBeVisible();
      view.backend_verification = {
        ...review,
        backends: review.backends.map((b, i) => ({ ...b, checked_at: "2030-01-01T00:31:30Z", state: i === 2 ? "unreachable" : "verified" })),
      };
      rerender(page());
      expect(screen.getByText(/New readings from 3 of 3/)).toBeVisible();
      expect(screen.getByText("2 of 3 verified")).toBeVisible();
      expect(button).toBeEnabled();
      view.backend_verification = { ...review, review_id: "members-v2" };
      rerender(page());
      expect(screen.queryByText(/New readings from/)).toBeNull();
      await user.click(screen.getByRole("button", { name: "Check servers now" }));
      expect(request.mock.calls[2][2]).not.toBe(request.mock.calls[1][2]);
    } finally {
      request.mockRestore();
    }
  });

  it("keeps a signed CBOM tied to the selected identity and distinguishes the rollback from inventory", async () => {
    const user = userEvent.setup();
    const view = fixture();
    view.can_export_cbom = true;
    read.mockResolvedValue(view);
    const makeExport = (id: string) => {
      const leaf = { evidence: "verified_leaf", algorithm: "ECDSA", bits: 256, assessment: { quantum_vulnerable: true, out_of_policy: false } };
      const evidence = {
        identity_id: id,
        tenant_id: view.identity.tenant_id,
        version: 1,
        generated_at: "2030-01-01T01:00:00Z",
        current: { ...leaf, fingerprint: "newer", key_id: "new-pub" },
        predecessor: { ...leaf, fingerprint: "older", key_id: "old-pub" },
        backend_verification: { direction: "rollback", verified: 2, expected: 3 },
        unknown: ["approvals_unavailable"],
      };
      return {
        bom: {
          bomFormat: "CycloneDX",
          specVersion: "1.6",
          metadata: { properties: [{ name: "trstctl:application:evidence:v1", value: JSON.stringify(evidence) }] },
        },
        signed_bom: "test-envelope",
        spec_version: "1.6" as const,
        components: 4,
        bom_sha256: "digest",
        public_jwks: {},
      };
    };
    const exporter = vi.spyOn(api, "exportApplicationCBOM").mockResolvedValueOnce(makeExport(view.identity.id)).mockResolvedValueOnce(makeExport("other"));
    try {
      show();
      await user.click(await screen.findByRole("button", { name: "Generate application CBOM" }));
      expect(exporter).toHaveBeenCalledWith(view.identity.id);
      expect(await screen.findByText("The public key changed between certificates.")).toBeInTheDocument();
      expect(screen.getByText(/2 of 3 reviewed listeners had returned/)).toBeInTheDocument();
      expect(screen.getByText("Approval history is unavailable with your read permissions.")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Download signed export" })).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Refresh application CBOM" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(/Could not load a signed CBOM/);
      expect(screen.queryByRole("button", { name: "Download signed export" })).toBeNull();
      const fresh = makeExport(view.identity.id);
      exporter.mockResolvedValueOnce({ ...fresh, spec_version: "1.7", bom: { ...fresh.bom, specVersion: "1.7" } });
      await user.selectOptions(screen.getByLabelText("CycloneDX version"), "1.7");
      await user.click(screen.getByRole("button", { name: "Generate application CBOM" }));
      expect(exporter).toHaveBeenLastCalledWith(view.identity.id, "1.7");
      expect(await screen.findByRole("button", { name: "Download signed export" })).toBeInTheDocument();
      await user.selectOptions(screen.getByLabelText("CycloneDX version"), "1.6");
      expect(screen.queryByRole("button", { name: "Download signed export" })).toBeNull();
    } finally {
      exporter.mockRestore();
    }
  });

  it("requires a fresh acknowledgment when the operator changes which listeners will leave the review", async () => {
    const user = userEvent.setup();
    const view = fixture();
    view.can_review_backends = true;
    const items = [1, 2, 3].map((i) => ({
      id: "target-" + i,
      tenant_id: "t1",
      name: "cart-" + i,
      connector: "file",
      enabled: true,
      config: { verify_address: "cart-" + i + ".test:443" },
      revision_id: "r" + i,
      created_at: "2030-01-01T00:00:00Z",
    }));
    view.backend_verification = {
      review_id: "review-13",
      direction: "replace",
      state: "open",
      expected: 3,
      verified: 0,
      started_at: "2030-01-01T00:00:00Z",
      as_of: "2030-01-01T00:30:00Z",
      backends: items.map((item) => ({
        target_id: item.id,
        revision: item.revision_id,
        address: item.config.verify_address,
        name: item.name,
        state: "missing",
      })),
    };
    read.mockResolvedValue(view);
    const list = vi.spyOn(api, "connectorTargets").mockResolvedValue({ items });
    try {
      show();
      await user.click(await screen.findByRole("button", { name: "Review backends" }));
      await user.click(await screen.findByRole("checkbox", { name: /cart-2/ }));
      const button = screen.getByRole("button", { name: "Save reviewed backends" });
      const ack = screen.getByRole("checkbox", { name: /I reviewed the destinations/ });
      expect(button).toBeDisabled();
      await user.click(ack);
      expect(button).toBeEnabled();
      await user.click(screen.getByRole("checkbox", { name: /cart-3/ }));
      expect(ack).not.toBeChecked();
      expect(button).toBeDisabled();
    } finally {
      list.mockRestore();
    }
  });

  it("saves the exact reviewed membership and keeps the same operation key for a retry", async () => {
    const user = userEvent.setup();
    const view = fixture();
    view.can_review_backends = true;
    read.mockResolvedValue(view);
    const list = vi.spyOn(api, "connectorTargets").mockResolvedValue({
      items: [1, 2].map((i) => ({
        id: "target-" + i,
        tenant_id: "t1",
        name: "cart-" + i,
        connector: "file",
        enabled: true,
        config: { verify_address: "cart-" + i + ".test:443" },
        revision_id: "r" + i,
        created_at: "2030-01-01T00:00:00Z",
      })),
    });
    const save = vi.spyOn(api, "reviewApplicationBackends").mockRejectedValueOnce(new Error("response unavailable")).mockResolvedValue({
      review_id: "review-1",
      reviewed_at: "2030-01-01T00:00:00Z",
      backends: [],
    });
    try {
      show();
      await user.click(await screen.findByRole("button", { name: "Review backends" }));
      const first = await screen.findByRole("checkbox", { name: /cart-1/ });
      expect(screen.getByText(/the network relay will check these addresses/i)).toBeInTheDocument();
      expect(first).toBeChecked();
      expect(first).toBeDisabled();
      await user.click(screen.getByRole("checkbox", { name: /cart-2/ }));
      const button = screen.getByRole("button", { name: "Save reviewed backends" });
      await user.click(button);
      expect(await screen.findByRole("alert")).toHaveTextContent("Could not save the review");
      await user.click(button);
      expect(save).toHaveBeenCalledTimes(2);
      expect(save.mock.calls[1]).toEqual(save.mock.calls[0]);
      expect(save.mock.calls[0]).toEqual([
        "app-1",
        {
          backends: [
            { target_id: "target-1", revision: "r1" },
            { target_id: "target-2", revision: "r2" },
          ],
        },
        expect.any(String),
      ]);
    } finally {
      list.mockRestore();
      save.mockRestore();
    }
  });

  it("keeps the wizard leaf issuer separate from an implicit platform plan and reuses only the saved owner", async () => {
    const view = fixture();
    view.issuer = { source: "platform", id: "trstctl-issuing-ca", certificate_issuer: "CN=trstctl Issuing CA" };
    view.defaults = { owner_id: "owner-1" };
    view.review_plan = [{ action: "issue", subject: "platform:trstctl-issuing-ca", preview: stepPreview({ state: "previewed" }) }];
    read.mockResolvedValue(view);
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    expect(await section.findByText("CN=trstctl Issuing CA")).toBeVisible();
    expect(section.getByText("Issuer named in the active certificate").nextElementSibling).toHaveTextContent("CN=trstctl Issuing CA");
    expect(section.getByText("CA for future issuance").nextElementSibling).toHaveTextContent("No CA is saved on this identity.");
    expect(section.getByText("The plan uses platform:trstctl-issuing-ca. Confirm this CA before issuing.")).toBeVisible();
    expect(section.queryByText(/Issue from platform/)).toBeNull();
    expect(section.getByRole("link", { name: "Use these defaults for another certificate" })).toHaveAttribute("href", "/connectors?bind_owner=owner-1");
    expect(section.getByText(/Choose the CA on the form/)).toBeVisible();
  });

  it("reuses an explicitly selected platform CA without inventing the missing certificate issuer", async () => {
    const view = fixture();
    view.issuer = { source: "platform", id: "trstctl-issuing-ca", name: "Built-in", certificate_issuer: " " };
    view.defaults = { issuer_source: "platform", issuer_id: "trstctl-issuing-ca" };
    view.review_plan = [{ action: "issue", subject: "platform:trstctl-issuing-ca", preview: stepPreview({ state: "previewed" }) }];
    read.mockResolvedValue(view);
    show();
    expect(await screen.findByText("trstctl platform CA: Built-in")).toBeVisible();
    expect(screen.getByText("Issue from platform:trstctl-issuing-ca")).toBeVisible();
    expect(screen.getByText("No issuer is available from an active certificate.")).toBeVisible();
    const link = screen.getByRole("link", { name: "Use these defaults for another certificate" });
    expect(link).toHaveAttribute("href", "/connectors?bind_issuer=platform%3Atrstctl-issuing-ca");
    expect(screen.getByText(/Only choices still available can carry over/)).toBeVisible();
  });

  it.each(["missing", "superseded"])("never associates a leftover issuer with a %s leaf or offers an empty defaults link", async (status) => {
    const view = fixture();
    if (status === "missing") delete view.certificate;
    else if (view.certificate) view.certificate.status = status;
    view.defaults = {};
    read.mockResolvedValue(view);
    show();
    expect(await screen.findByText("No issuer is available from an active certificate.")).toBeVisible();
    expect(screen.queryByText("CN=DigiCert Test Issuing CA")).toBeNull();
    expect(screen.queryByRole("link", { name: "Use these defaults for another certificate" })).toBeNull();
  });

  it.each([
    { issuer_source: "external" },
    { issuer_id: "corp-digicert" },
    { issuer_source: "external", issuer_id: "another-ca" },
    { issuer_source: "private", issuer_id: "corp-digicert" },
    { issuer_source: "unknown", issuer_id: "corp-digicert" },
  ])("withholds incomplete or conflicting authority defaults %j while retaining the recorded issuer", async (defaults) => {
    const view = fixture();
    view.defaults = { owner_id: "owner-1", ...defaults };
    read.mockResolvedValue(view);
    show();
    expect(await screen.findByText("CA selection is incomplete or unsupported")).toBeVisible();
    expect(screen.getByText("CN=DigiCert Test Issuing CA")).toBeVisible();
    expect(screen.queryByText(/Issue from external/)).toBeNull();
    expect(screen.getByText("Confirm the CA in the next issuance preview.")).toBeVisible();
    expect(screen.queryByRole("link", { name: "Use these defaults for another certificate" })).toBeNull();
  });

  it("refuses stale defaults after the identity changed CAs", async () => {
    const view = fixture();
    view.identity.attributes = { issuing_authority_source: "private", issuing_authority_id: "replacement" };
    read.mockResolvedValue(view);
    show();
    expect(await screen.findByText("CA selection is incomplete or unsupported")).toBeVisible();
    expect(screen.queryByText(/Corporate DigiCert|corp-digicert/)).toBeNull();
    expect(screen.getByText("CN=DigiCert Test Issuing CA")).toBeVisible();
    expect(screen.queryByRole("link", { name: "Use these defaults for another certificate" })).toBeNull();
  });

  it.each(["certs:read", "issuers:read"])("separates access to the leaf issuer and future CA for %s", async (grant) => {
    const permissions = ["identities:read", "owners:read", "profiles:read", "connectors:read", grant];
    auth.user.permissions = permissions;
    read.mockResolvedValue(fixture());
    render(
      <MemoryRouter>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <AppQueryProvider>
            <RbacProvider permissions={permissions}>
              <IdentityApplicationPanel identityId="app-1" />
            </RbacProvider>
          </AppQueryProvider>
        </IntlProvider>
      </MemoryRouter>,
    );
    await screen.findByText("Seen in use");
    if (grant === "certs:read") {
      expect(screen.getByText("CN=DigiCert Test Issuing CA")).toBeVisible();
      expect(screen.getByText("Viewing the selected CA requires issuers:read.")).toBeVisible();
      expect(screen.queryByText(/Corporate DigiCert|corp-digicert/)).toBeNull();
      expect(document.querySelector('a[href*="bind_issuer"]')).toBeNull();
    } else {
      expect(screen.getByText("External CA: Corporate DigiCert")).toBeVisible();
      expect(screen.getByText("Viewing the certificate issuer requires certs:read.")).toBeVisible();
      expect(screen.queryByText("CN=DigiCert Test Issuing CA")).toBeNull();
    }
  });

  it("shows the exact CA, destination, what was seen and from where, the next action and the actions", async () => {
    read.mockResolvedValue(fixture());
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    await section.findByText("Seen in use");
    expect(read).toHaveBeenCalledWith("app-1");
    expect(section.getByText("An endpoint was seen presenting the active certificate.")).toBeInTheDocument();
    expect(section.getByText("External CA: Corporate DigiCert")).toBeInTheDocument();
    expect(section.getByText("CN=DigiCert Test Issuing CA")).toBeInTheDocument();
    expect(section.getByText(/orders-tls, version 4/)).toBeInTheDocument();
    expect(section.getByText("Issuance needs approval.")).toBeInTheDocument();
    expect(section.getByText(/through aws-acm/)).toBeInTheDocument();
    expect(section.getByText(/Seen by a network agent, as a client sees it at/)).toBeInTheDocument();
    expect(section.queryByText("That sighting is of an earlier certificate, not the active one.")).not.toBeInTheDocument();
    expect(section.getByText("Renew before it expires")).toBeInTheDocument();
    expect(section.getByText("Permitted enrollment methods: acme, api")).toBeInTheDocument();
    const steps = section.getAllByRole("listitem").map((item) => item.firstChild?.textContent);
    expect(steps.slice(0, 4)).toEqual([
      "An approver signs off under profile orders-tls",
      "Issue from external:corp-digicert",
      "Deploy to arn:aws:acm:us-east-1:123456789012:certificate/orders (aws-acm)",
      "Confirm it from the network with a network agent",
    ]);
    expect(section.getByText("a certificate is retired after it is revoked")).toBeInTheDocument();
    expect(section.getByText("Available now")).toBeInTheDocument();
    const reuse = section.getByRole("link", { name: "Use these defaults for another certificate" });
    const href = reuse.getAttribute("href") ?? "";
    expect(href.startsWith("/connectors?")).toBe(true);
    expect(endpointBindingDefaultsFromSearch(new URLSearchParams(href.split("?")[1]))).toEqual({
      owner_id: "owner-1",
      profile_name: "orders-tls",
      issuer_key: "external:corp-digicert",
    });
  });

  it("shows both complete fingerprints when the endpoint serves a different certificate after rollback", async () => {
    const view = fixture();
    const active = "a".repeat(64);
    const restored = "a".repeat(32) + "b" + "a".repeat(31);
    view.certificate = { ...view.certificate!, fingerprint: active };
    view.served = { fingerprint: restored, vantage: "local", at: "2030-01-01T12:00:00Z", matches_current: false };
    read.mockResolvedValue(view);
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    await section.findByText("Seen in use");
    expect(section.getByText(active)).toBeVisible();
    expect(section.getByText(restored)).toBeVisible();
    expect(section.getByRole("button", { name: /copy inventory SHA-256 fingerprint/i })).toBeEnabled();
    expect(section.getByRole("button", { name: /copy observed SHA-256 fingerprint/i })).toBeEnabled();
  });

  it("names the method that enrolled the active certificate and the first one, apart from the profile's permitted methods (A244-L4)", async () => {
    const view = fixture();
    view.enrollment = { first_method: "est", first_certificate_id: "cert-1", current_method: "acme" };
    read.mockResolvedValue(view);
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    await section.findByText("Enrolled by: acme");
    expect(section.getByText("First certificate enrolled by: est")).toBeInTheDocument();
    expect(section.getByText("Permitted enrollment methods: acme, api")).toBeInTheDocument();
  });

  it("says a renewal's certificate is only delivered and names what changed under an approval", async () => {
    const view = fixture();
    view.inventory_state = "delivered";
    view.served = { fingerprint: "fp-1", vantage: "local", at: "2030-01-01T09:00:00Z", matches_current: false };
    view.approvals = [
      {
        id: "ap-1",
        status: "pending",
        action: "issue",
        created_at: "2030-01-01T08:00:00Z",
        expires_at: "2030-01-02T08:00:00Z",
        changed: ["destination", "issuer"],
      },
    ];
    view.renewal = { due: false, next_action: "blocked", blockers: ["destination disabled"] };
    view.review_plan = [
      { action: "issue", subject: "external:corp-digicert", preview: renewal },
      { action: "verify", subject: "", preview: stepPreview({ state: "later" }) },
    ];
    read.mockResolvedValue(view);
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    await section.findByText("Delivered");
    expect(section.getByText("The destination accepted the active certificate. Nothing has seen an endpoint present it yet.")).toBeInTheDocument();
    expect(section.getByText("That sighting is of an earlier certificate, not the active one.")).toBeInTheDocument();
    expect(section.getByText(/Changed since it was asked: destination, issuing CA\./)).toBeInTheDocument();
    expect(section.getByText("Blocked until the failed prerequisites below are fixed")).toBeInTheDocument();
    expect(section.getByText(/destination disabled/)).toBeInTheDocument();
    expect(section.getByText("Nothing observes this destination yet, so the new certificate will read as delivered, not seen in use")).toBeInTheDocument();
  });

  it("shows what the transition preview refuses in a plan step and which step the later ones wait on (A244-L2)", async () => {
    const view = fixture();
    view.identity.status = "requested";
    const refusal = "control-plane key generation is off for this tenant; attach subject_csr_pem";
    const issuance = stepPreview({
      state: "previewed",
      from: "requested",
      to: "issued",
      event_type: "identity.issued",
      ready: false,
      refusals: [refusal],
      warnings: ["No issuing authority is pinned on this identity."],
      policy: ["Certificate profile, quota, approval, CSR, and signer checks run again at execution."],
      readback: ["Read /api/v1/identities/app-1 and confirm status is issued."],
    });
    view.review_plan = [
      { action: "issue", subject: "platform:trstctl-issuing-ca", preview: issuance },
      {
        action: "deploy",
        subject: "orders (nginx)",
        preview: stepPreview({ state: "later", from: "issued", to: "deployed", event_type: "identity.deployed", ready: false, waits_on: "issue" }),
      },
      { action: "verify", subject: "", preview: stepPreview({ state: "later", ready: false, waits_on: "issue" }) },
    ];
    read.mockResolvedValue(view);
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    await section.findByText("Previewed now (requested → issued). Nothing was written or sent.");
    expect(section.getByText(`Refused now: ${refusal}`)).toHaveClass("text-destructive");
    expect(section.getAllByText("Waits on the issue step, which would be refused now.")).toHaveLength(2);
    expect(section.getByText("Runs later (issued → deployed).")).toBeInTheDocument();
    expect(section.getByText("Read once the delivery is done.")).toBeInTheDocument();
    expect(section.getByText("Warnings: No issuing authority is pinned on this identity.")).toBeInTheDocument();
    expect(section.getByText("What execution checks and how to confirm it")).toBeInTheDocument();
    expect(section.getByText("Certificate profile, quota, approval, CSR, and signer checks run again at execution.")).toBeInTheDocument();
    expect(section.getByText("Read /api/v1/identities/app-1 and confirm status is issued.")).toBeInTheDocument();
  });

  it("drops previously loaded history and late replies when a refresh withdraws its cursors", async () => {
    const view = fixture();
    view.approvals_next_cursor = "ap-a";
    view.alerts_next_cursor = "al-a";
    const old = { id: "ap-older", status: "approved", action: "revoke", created_at: "2029-05-01T00:00:00Z", expires_at: "2029-05-03T00:00:00Z", changed: [] };
    const notice = { id: "88", kind: "renewal_failed", destination: "notification.webhook", status: "sent", created_at: "2029-05-01T00:00:00Z" };
    let finish!: (value: { items: (typeof old)[] }) => void;
    const pending = new Promise<{ items: (typeof old)[] }>((resolve) => {
      finish = resolve;
    });
    approvalsPage.mockResolvedValueOnce({ items: [old], next_cursor: "ap-b" }).mockReturnValueOnce(pending);
    alertsPage.mockResolvedValueOnce({ items: [notice], next_cursor: "al-b" });
    read.mockResolvedValue(view);
    const user = userEvent.setup();
    show();
    const region = within(await screen.findByRole("region", { name: "Application view" }));
    await user.click(await region.findByRole("button", { name: "Show older approvals" }));
    await region.findByText(/^revoke, asked/);
    await user.click(region.getByRole("button", { name: "Show older alerts" }));
    await region.findByText(/renewal_failed/);
    await user.click(region.getByRole("button", { name: "Show older approvals" }));
    expect(approvalsPage).toHaveBeenLastCalledWith("app-1", "ap-b");
    const withdrawn = fixture();
    withdrawn.owner = { id: "owner-2", kind: "workload", name: "New observer" };
    read.mockResolvedValue(withdrawn);
    act(() => invalidateAppQueryKeys([["identity-application", "app-1"]]));
    await region.findByText(/New observer/);
    await act(async () => {
      finish({ items: [{ ...old, id: "late", action: "issue" }] });
      await pending;
    });
    expect(region.queryAllByText(/^(revoke|issue), asked/)).toHaveLength(0);
    expect(region.queryByText(/renewal_failed/)).not.toBeInTheDocument();
    expect(region.queryByRole("button", { name: /Show older/ })).not.toBeInTheDocument();
    expect(region.getByText("No operation approvals are visible here.")).toBeInTheDocument();
  });

  it.each([401, 403])("hides the affected list after a history page returns %s", async (status) => {
    const view = fixture();
    view.approvals = [
      { id: "ap-new", status: "approved", action: "revoke", created_at: "2029-05-01T00:00:00Z", expires_at: "2029-05-03T00:00:00Z", changed: [] },
    ];
    view.approvals_next_cursor = "a";
    view.alerts = [{ id: "77", kind: "renewal_failed", destination: "notification.webhook", status: "sent", created_at: "2029-05-01T00:00:00Z" }];
    view.alerts_next_cursor = "b";
    read.mockResolvedValue(view);
    approvalsPage.mockRejectedValueOnce(new ApiError(status, ""));
    alertsPage.mockRejectedValueOnce(new ApiError(status, ""));
    const user = userEvent.setup();
    show();
    const region = within(await screen.findByRole("region", { name: "Application view" }));
    await region.findByText(/^revoke, asked/);
    await user.click(region.getByRole("button", { name: "Show older approvals" }));
    await region.findByText(/Access to this history was denied/);
    expect(region.queryByText(/^revoke, asked/)).not.toBeInTheDocument();
    expect(region.queryByRole("button", { name: "Show older approvals" })).not.toBeInTheDocument();
    expect(region.getByText(/renewal_failed/)).toBeVisible();
    await user.click(region.getByRole("button", { name: "Show older alerts" }));
    expect(region.queryByText(/renewal_failed/)).not.toBeInTheDocument();
    expect(region.getAllByText(/Access to this history was denied/)).toHaveLength(2);
    expect(region.queryByRole("button", { name: "Show older alerts" })).not.toBeInTheDocument();
  });

  it("lets a reviewer retry a transient history failure without hiding the current page", async () => {
    const view = fixture();
    view.approvals = [{ id: "new", status: "pending", action: "issue", created_at: "2029-05-01T00:00:00Z", expires_at: "2029-05-03T00:00:00Z", changed: [] }];
    view.approvals_next_cursor = "a";
    read.mockResolvedValue(view);
    approvalsPage.mockRejectedValueOnce(new ApiError(503, "")).mockResolvedValueOnce({ items: [{ ...view.approvals[0], id: "older", action: "rotate" }] });
    const user = userEvent.setup();
    show();
    const region = within(await screen.findByRole("region", { name: "Application view" }));
    await user.click(await region.findByRole("button", { name: "Show older approvals" }));
    await region.findByText("Could not load more. Try again.");
    expect(region.getByText(/^issue, asked/)).toBeVisible();
    await user.click(region.getByRole("button", { name: "Show older approvals" }));
    expect(await region.findByText(/^rotate, asked/)).toBeVisible();
    expect(region.queryByText("Could not load more. Try again.")).not.toBeInTheDocument();
  });

  it("hides previously authorized evidence and paging controls when a reviewer lacks the grants", async () => {
    const view = fixture();
    view.approvals = [{ id: "p1", status: "pending", action: "issue", created_at: "2029-05-01T00:00:00Z", expires_at: "2029-05-03T00:00:00Z", changed: [] }];
    view.alerts = [{ id: "1", kind: "renewal_failed", destination: "notification.webhook", status: "sent", created_at: "2029-05-01T00:00:00Z" }];
    view.approvals_next_cursor = "older";
    view.alerts_next_cursor = "older";
    read.mockResolvedValue(view);
    render(
      <MemoryRouter>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <AppQueryProvider>
            <RbacProvider permissions={["identities:read", "certs:read", "access:approve"]}>
              <IdentityApplicationPanel identityId="app-1" />
            </RbacProvider>
          </AppQueryProvider>
        </IntlProvider>
      </MemoryRouter>,
    );
    await screen.findByText("Operation approvals");
    expect(screen.queryByText(/pending issue|renewal_failed|notification.webhook|orders-tls/i)).toBeNull();
    expect(screen.queryByRole("button", { name: /Show older (approvals|alerts)/ })).toBeNull();
    expect(screen.getByText(/certs:issue/)).toBeVisible();
    expect(screen.getByText(/notifications:read/)).toBeVisible();
    expect(screen.getByText(/profiles:read/)).toBeVisible();
    expect(screen.getByText(/connectors:read/)).toBeVisible();
    expect(screen.getByText(/lifecycle:read/)).toBeVisible();
    expect(screen.queryByText(/arn:aws|orders-app/)).toBeNull();
    expect(document.querySelector('a[href*="bind_profile"]')).toBeNull();
    expect(screen.getByText(/owners:read/)).toBeVisible();
  });

  it("shows older approvals and alerts from the view's cursors (A244-L3)", async () => {
    const view = fixture();
    const approval = (id: string, action: string, at: string) => ({ id, status: "approved", action, created_at: at, expires_at: at, changed: [] });
    view.approvals = [approval("ap-new", "renew", "2030-01-03T00:00:00Z")];
    view.approvals_next_cursor = "ap-cursor-1";
    view.alerts = [];
    view.alerts_next_cursor = "al-cursor-1";
    approvalsPage.mockResolvedValueOnce({ items: [approval("ap-old", "issue", "2029-06-01T00:00:00Z"), approval("ap-new", "renew", "2030-01-03T00:00:00Z")] });
    alertsPage.mockResolvedValueOnce({ items: [], next_cursor: "al-cursor-2" }).mockResolvedValueOnce({
      items: [{ id: "77", kind: "renewal_failed", destination: "notification.webhook", status: "sent", created_at: "2029-05-01T00:00:00Z" }],
    });
    read.mockResolvedValue(view);
    const user = userEvent.setup();
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    await user.click(await section.findByRole("button", { name: "Show older approvals" }));
    expect(approvalsPage).toHaveBeenCalledWith("app-1", "ap-cursor-1");
    expect(await section.findByText(/^issue/)).toBeInTheDocument();
    expect(section.getAllByText(/^renew/)).toHaveLength(1);
    expect(section.queryByRole("button", { name: "Show older approvals" })).not.toBeInTheDocument();

    await user.click(section.getByRole("button", { name: "Show older alerts" }));
    expect(alertsPage).toHaveBeenCalledWith("app-1", "al-cursor-1");
    expect(
      await section.findByText("No alerts for this certificate in that stretch of notifications. Show older alerts reads further back."),
    ).toBeInTheDocument();
    await user.click(section.getByRole("button", { name: "Show older alerts" }));
    expect(alertsPage).toHaveBeenLastCalledWith("app-1", "al-cursor-2");
    expect(await section.findByText(/renewal_failed/)).toBeInTheDocument();
    expect(section.queryByRole("button", { name: "Show older alerts" })).not.toBeInTheDocument();
  });

  it("says whether anything checks the destination's endpoint (A244-L1)", async () => {
    const checked = fixture();
    checked.destination = { ...checked.destination!, verify_address: "orders.example.test:443" };
    read.mockResolvedValue(checked);
    show();
    let section = within(await screen.findByRole("region", { name: "Application view" }));
    expect(await section.findByText("Its endpoint orders.example.test:443 is checked every interval for the delivered certificate.")).toBeInTheDocument();
    cleanup();

    const unchecked = fixture();
    unchecked.inventory_state = "delivered";
    unchecked.served = undefined;
    read.mockResolvedValue(unchecked);
    show();
    section = within(await screen.findByRole("region", { name: "Application view" }));
    expect(
      await section.findByText("Nothing checks this destination's endpoint. Set verify_address on its deployment target to have it checked every interval."),
    ).toBeInTheDocument();
  });

  it("names the identity's own certificate details when they changed under an approval (A245-L5)", async () => {
    const view = fixture();
    view.approvals = [
      {
        id: "ap-2",
        status: "superseded",
        action: "issue",
        created_at: "2030-01-01T08:00:00Z",
        expires_at: "2030-01-02T08:00:00Z",
        changed: ["identity"],
      },
    ];
    read.mockResolvedValue(view);
    show();
    const section = within(await screen.findByRole("region", { name: "Application view" }));
    expect(await section.findByText(/Changed since it was asked: certificate details \(names, key algorithm or request\)\./)).toBeInTheDocument();
  });

  it("refuses an answer for a different identity", async () => {
    const view = fixture();
    view.identity = { ...view.identity, id: "someone-else" };
    read.mockResolvedValue(view);
    show();
    expect(await screen.findByText("Couldn't load the application view.")).toBeInTheDocument();
    expect(screen.queryByText("Seen in use")).not.toBeInTheDocument();
  });
});

describe("an identity whose setup stopped before issuing", () => {
  const attributes = {
    deployment_target_id: "target-1",
    profile_name: "orders-tls",
    issuing_authority_source: "external",
    issuing_authority_id: "corp-digicert",
  };
  const requested = (over: Partial<IdentityApplicationView> = {}): IdentityApplicationView => ({
    ...fixture(),
    identity: { ...fixture().identity, status: "requested", attributes } as IdentityApplicationView["identity"],
    inventory_state: "requested",
    certificate: undefined,
    served: undefined,
    renewal: { due: false, next_action: "issue on request", blockers: [] },
    ...over,
  });
  const stalled = "Nothing is queued and nothing waits for an approval. The setup stopped before issuing, so nothing will happen by itself.";
  beforeEach(() => {
    cleanup();
    read.mockReset();
    auth.user.permissions = ["certs:read", "certs:issue", "lifecycle:read", "connectors:read"];
  });
  afterEach(cleanup);

  it("says that nothing will happen and offers the destination form with the same name and destination", async () => {
    read.mockResolvedValue(requested());
    show();
    expect(await screen.findByText(stalled)).toBeInTheDocument();
    const link = screen.getByRole("link", { name: "Finish setting up orders.example.test" });
    const url = new URL(link.getAttribute("href")!, "https://console.test");
    expect(url.pathname).toBe("/connectors");
    expect(endpointBindingDefaultsFromSearch(url.searchParams)).toEqual({
      identity_name: "orders.example.test",
      owner_id: "owner-1",
      target_id: "target-1",
      profile_name: "orders-tls",
      issuer_key: "external:corp-digicert",
    });
  });

  it.each([
    [
      "waits for an approval",
      requested({
        approvals: [{ id: "a1", action: "issue", status: "pending", changed: [], created_at: "2030-01-01T00:00:00Z", expires_at: "2030-01-02T00:00:00Z" }],
      }),
    ],
    [
      "has work queued",
      requested({
        inventory_state: "issuing",
        identity: { ...fixture().identity, status: "issuing", attributes } as IdentityApplicationView["identity"],
        renewal: { due: false, next_action: "none scheduled", blockers: [] },
      }),
    ],
    ["has no destination", requested({ identity: { ...fixture().identity, status: "requested", attributes: {} } as IdentityApplicationView["identity"] })],
    ["is already deployed", fixture()],
  ])("says nothing of the kind for an identity that %s", async (_name, view) => {
    read.mockResolvedValue(view);
    show();
    await screen.findByText("Next automated action");
    expect(screen.queryByText(stalled)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Finish setting up/ })).not.toBeInTheDocument();
  });

  it("does not guess when the approvals cannot be read", async () => {
    read.mockResolvedValue(requested());
    render(
      <MemoryRouter>
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <AppQueryProvider>
            <RbacProvider permissions={["certs:read", "lifecycle:read"]}>
              <IdentityApplicationPanel identityId="app-1" />
            </RbacProvider>
          </AppQueryProvider>
        </IntlProvider>
      </MemoryRouter>,
    );
    await screen.findByText("Issue when requested");
    expect(screen.queryByText(stalled)).not.toBeInTheDocument();
  });
});
