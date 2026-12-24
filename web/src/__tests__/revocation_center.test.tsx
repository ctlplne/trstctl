import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RevocationCenter } from "@/pages/certificates/RevocationCenter";
import { QueuedCertificateRevocation } from "@/pages/certificates/QueuedCertificateRevocation";
import { AppQueryProvider } from "@/lib/query";
import { ApiError, type Identity, type RevocationRelayWait } from "@/lib/api";
import { useState, type ReactNode } from "react";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    bulkRevokeCertificates: vi.fn(),
    getCertificate: vi.fn(),
    getIdentity: vi.fn(),
    graphBlastRadius: vi.fn(),
    connectorTargets: vi.fn(),
    connectorDelivery: vi.fn(),
    previewKeyCompromise: vi.fn(),
    executeKeyCompromise: vi.fn(),
    readKeyCompromise: vi.fn(),
    retryKeyCompromise: vi.fn(),
    previewIdentityTransition: vi.fn(),
    transitionIdentity: vi.fn(),
    revocationRelayWaits: vi.fn(async () => ({ items: [] as RevocationRelayWait[], guidance: "" })),
  },
}));

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

const identities = [
  {
    id: "identity-payments",
    kind: "x509_certificate" as const,
    name: "payments.example.test",
    owner_id: "owner-payments",
    status: "deployed",
    attributes: { certificate_id: "certificate-payments" },
  },
];

const plan = {
  capability: "nhi_lifecycle_transition",
  ready: true,
  identity_id: "identity-payments",
  identity_name: "payments.example.test",
  identity_kind: "x509_certificate" as const,
  owner_id: "owner-payments",
  owner_name: "Payments platform",
  from: "deployed",
  to: "revoked",
  expected_version: 7,
  event_type: "identity.revoked",
  side_effect: true,
  side_effect_destination: "revocation.publish",
  request_fingerprint: "sha256:reviewed-revocation",
  required_permission: "identities:write",
  prerequisites: ["The identity is still deployed at lifecycle version 7."],
  preview_writes: [],
  preview_external_effects: [],
  execution_writes: ["Append one tenant-scoped identity.revoked event."],
  execution_external_effects: ["Publish updated CRL and OCSP status asynchronously."],
  verification_steps: ["Confirm the immutable identity.revoked audit event."],
  warnings: [],
  guidance: "This preview performed no write and contacted no external system.",
};

const brokerCertificate = {
  id: "11111111-1111-1111-1111-111111111111",
  tenant_id: "tenant-a",
  subject: "spiffe://example.test/agent/build-1",
  fingerprint: "b".repeat(64),
  serial: "0a",
  issuer: "trstctl-qa-intermediate",
  status: "active" as const,
  not_before: "2026-08-31T12:00:00Z",
  not_after: "2026-08-31T12:10:00Z",
  owner_id: "owner-build",
  source: "agent-broker",
};

function renderWithApp(ui: ReactNode) {
  return render(ui, { wrapper: AppQueryProvider });
}

function renderCenter() {
  return renderWithApp(
    <MemoryRouter>
      <RevocationCenter
        identities={identities}
        health={{
          observed: true,
          summary: { endpoints: 2, fresh: 2, expiring: 0, stale: 0, unreachable: 0, unparseable: 0 },
          guidance: "Signed relay observations are current.",
          items: [],
        }}
        distributions={[
          {
            ca_id: "ca-primary",
            tenant_id: "tenant-a",
            full_number: 12,
            full_url: "/crl/tenant-a.crl",
            next_update: "2026-08-29T00:00:00Z",
            revoked_count: 4,
            shard_count: 4,
            shards: [],
            this_update: "2026-08-28T00:00:00Z",
          },
        ]}
      />
    </MemoryRouter>,
  );
}

describe("RevocationCenter", () => {
  it("says how many certificates match when the list shows only a page", () => {
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter
          identities={[]}
          distributions={[]}
          health={null}
          certificates={[]}
          recordSearch={{
            query: "",
            onChange: () => undefined,
            loading: false,
            failed: false,
            loadingMore: false,
            loadMore: () => undefined,
            loaded: 20,
            total: 24,
            includeInactive: false,
            onIncludeInactiveChange: () => undefined,
          }}
        />
      </MemoryRouter>,
    );
    expect(screen.getByRole("status")).toHaveTextContent("Showing 20 of 24 matching certificates");
    expect(screen.getByRole("button", { name: "Load next page" })).toBeInTheDocument();
  });
  it("reopens a cold incident without submitting another revocation", async () => {
    const result = {
      identity: { ...identities[0], status: "revoked" },
      revocation: { id: 91, destination: "revocation.publish", status: "delivered", attempts: 1 },
      containment: {
        id: "receipt-cold",
        tenant_id: "tenant-a",
        identity_id: identities[0].id,
        outbox_id: 92,
        destination: "endpoint.contain",
        connector: "apache",
        target: "payments-apache",
        fingerprint: "b".repeat(64),
        status: "containment_stopped",
        attempts: 1,
        detail: "signed exact-leaf stop",
        created_at: "2026-10-06T00:00:00Z",
        updated_at: "2026-10-06T00:01:00Z",
      },
    };
    apiMock.readKeyCompromise.mockReset().mockResolvedValue(result);
    apiMock.executeKeyCompromise.mockReset();
    apiMock.transitionIdentity.mockReset();
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter identities={[]} distributions={[]} health={null} />
      </MemoryRouter>,
    );

    await user.click(screen.getByText("Resume a key-compromise response"));
    await user.type(screen.getByLabelText("Compromised identity ID"), identities[0].id);
    await user.type(screen.getByLabelText("Original incident request key"), "original-incident-91");
    await user.click(screen.getByRole("button", { name: "Read both incident results" }));
    expect(await screen.findByText("CA job delivered. Verify each serial in signed CRL or OCSP with a client that checks revocation.")).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Exact host containment job" })).toHaveTextContent("signed exact-leaf stop");
    expect(apiMock.readKeyCompromise).toHaveBeenCalledWith(identities[0].id, "original-incident-91");
    expect(apiMock.executeKeyCompromise).not.toHaveBeenCalled();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
  });

  it("fills the incident from a containment alert link and still waits for the operator to read it", async () => {
    apiMock.readKeyCompromise.mockReset();
    apiMock.executeKeyCompromise.mockReset();
    const key = "identity-compromise-" + "c".repeat(64);
    renderWithApp(
      <MemoryRouter initialEntries={[`/certificates?tab=crlct&incident_identity=${identities[0].id}&incident_key=${key}`]}>
        <RevocationCenter identities={[]} distributions={[]} health={null} />
      </MemoryRouter>,
    );
    expect(screen.getByLabelText("Compromised identity ID")).toHaveValue(identities[0].id);
    expect(screen.getByLabelText("Original incident request key")).toHaveValue(key);
    expect(screen.getByRole("button", { name: "Read both incident results" })).toBeEnabled();
    expect(apiMock.readKeyCompromise).not.toHaveBeenCalled();
    expect(apiMock.executeKeyCompromise).not.toHaveBeenCalled();
  });

  it("retries only a failed CA job while keeping a legacy request key unchanged in the body", async () => {
    const original = "incident:original%3A";
    const failed = {
      identity: { ...identities[0], status: "revoked" },
      revocation: { id: 41, destination: "revocation.publish", status: "failed", attempts: 10, last_error: "CA unreachable" },
      containment: {
        id: "completed",
        tenant_id: "tenant-a",
        identity_id: identities[0].id,
        outbox_id: 92,
        destination: "endpoint.contain",
        connector: "apache",
        target: "payments-apache",
        fingerprint: "b".repeat(64),
        status: "contained",
        attempts: 1,
        created_at: "2026-10-06T00:00:00Z",
        updated_at: "2026-10-06T00:01:00Z",
      },
    };
    let current = failed;
    apiMock.readKeyCompromise.mockReset().mockImplementation(async () => current);
    apiMock.retryKeyCompromise.mockReset().mockImplementation(async () => {
      current = { ...failed, revocation: { ...failed.revocation, status: "pending" } };
      return current;
    });
    apiMock.executeKeyCompromise.mockReset();
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter identities={[]} distributions={[]} health={null} />
      </MemoryRouter>,
    );
    await user.click(screen.getByText("Resume a key-compromise response"));
    await user.type(screen.getByLabelText("Compromised identity ID"), identities[0].id);
    await user.type(screen.getByLabelText("Original incident request key"), original);
    await user.click(screen.getByRole("button", { name: "Read both incident results" }));
    await user.click(await screen.findByRole("button", { name: "Retry CA publication" }));
    await waitFor(() =>
      expect(apiMock.retryKeyCompromise).toHaveBeenCalledWith(
        identities[0].id,
        { request_key: original, effect: "ca" },
        "identity-compromise-retry-ca-incident%3Aoriginal%253A-41-10",
      ),
    );
    expect(await screen.findByRole("status")).toHaveTextContent("Retry queued on the same command.");
    expect(apiMock.retryKeyCompromise).toHaveBeenCalledTimes(1);
    expect(apiMock.executeKeyCompromise).not.toHaveBeenCalled();
  });

  it("retries a failed host containment on the same retained command exactly once per attempt", async () => {
    const failed = {
      identity: { ...identities[0], status: "retired" },
      revocation: { id: 41, destination: "revocation.publish", status: "delivered", attempts: 1 },
      containment: {
        id: "receipt-failed",
        tenant_id: "tenant-a",
        identity_id: identities[0].id,
        outbox_id: 92,
        destination: "endpoint.contain",
        connector: "apache",
        target: "payments-apache",
        fingerprint: "b".repeat(64),
        status: "containment_failed",
        attempts: 1,
        reason: "host containment profile is unusable",
        detail: '{"reason":"host containment profile is unusable"}',
        created_at: "2026-10-06T00:00:00Z",
        updated_at: "2026-10-06T00:01:00Z",
      },
    };
    const requeued = {
      ...failed,
      containment: { ...failed.containment, outbox_id: 93, status: "containment_queued", reason: "host containment retried", detail: "Retry 1 queued" },
    };
    let current = failed;
    apiMock.readKeyCompromise.mockReset().mockImplementation(async () => current);
    apiMock.retryKeyCompromise.mockReset().mockImplementation(async () => {
      current = requeued;
      return requeued;
    });
    apiMock.executeKeyCompromise.mockReset();
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter identities={[]} distributions={[]} health={null} />
      </MemoryRouter>,
    );
    await user.click(screen.getByText("Resume a key-compromise response"));
    await user.type(screen.getByLabelText("Compromised identity ID"), identities[0].id);
    await user.type(screen.getByLabelText("Original incident request key"), "incident-93");
    await user.click(screen.getByRole("button", { name: "Read both incident results" }));
    const hostJob = await screen.findByRole("region", { name: "Exact host containment job" });
    expect(hostJob).toHaveTextContent("host containment profile is unusable");
    expect(screen.queryByRole("button", { name: "Retry CA publication" })).not.toBeInTheDocument();
    await user.click(within(hostJob).getByRole("button", { name: "Retry host containment" }));
    await waitFor(() =>
      expect(apiMock.retryKeyCompromise).toHaveBeenCalledWith(
        identities[0].id,
        { request_key: "incident-93", effect: "host" },
        "identity-compromise-retry-host-incident-93-92-1",
      ),
    );
    expect(await screen.findByRole("status")).toHaveTextContent("Retry queued on the same command.");
    await waitFor(() => expect(screen.getByRole("region", { name: "Exact host containment job" })).toHaveTextContent("Wait for the exact enrolled host agent"));
    expect(screen.queryByRole("button", { name: "Retry host containment" })).not.toBeInTheDocument();
    expect(apiMock.retryKeyCompromise).toHaveBeenCalledTimes(1);
    expect(apiMock.executeKeyCompromise).not.toHaveBeenCalled();
  });

  it("shows historical CA evidence loss separately from the retained host result", async () => {
    apiMock.readKeyCompromise.mockReset().mockResolvedValue({
      identity: { ...identities[0], status: "revoked" },
      revocation: {
        id: 0,
        destination: "revocation.publish",
        status: "evidence_unavailable",
        attempts: 0,
        last_error: "historical CA delivery evidence expired",
      },
      containment: {
        id: "receipt-historical",
        tenant_id: "tenant-a",
        identity_id: identities[0].id,
        outbox_id: 92,
        destination: "endpoint.contain",
        connector: "apache",
        target: "payments-apache",
        fingerprint: "b".repeat(64),
        status: "containment_stopped",
        attempts: 1,
        detail: "signed exact-leaf stop",
        created_at: "2026-10-06T00:00:00Z",
        updated_at: "2026-10-06T00:01:00Z",
      },
    });
    apiMock.executeKeyCompromise.mockReset();
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter identities={[]} distributions={[]} health={null} />
      </MemoryRouter>,
    );
    await user.click(screen.getByText("Resume a key-compromise response"));
    await user.type(screen.getByLabelText("Compromised identity ID"), identities[0].id);
    await user.type(screen.getByLabelText("Original incident request key"), "historical-incident-92");
    await user.click(screen.getByRole("button", { name: "Read both incident results" }));
    const caJob = await screen.findByRole("region", { name: "Issuing CA revocation job" });
    expect(caJob).toHaveTextContent("CA evidence unavailable");
    expect(caJob).toHaveTextContent("Completion is unknown");
    expect(caJob).not.toHaveTextContent("Delivery attempts");
    expect(screen.getByRole("region", { name: "Exact host containment job" })).toHaveTextContent("signed exact-leaf stop");
    expect(apiMock.executeKeyCompromise).not.toHaveBeenCalled();
  });

  it("reviews one exact host and keeps both compromise effects pending after acceptance", async () => {
    const fingerprint = "a".repeat(64);
    const target = {
      id: "target-payments",
      name: "payments-apache",
      connector: "apache",
    };
    const compromisePlan = {
      capability: "key_compromise",
      excluded_certificates: [],
      warnings: [],
      ready: true,
      effect_free: true,
      identity_id: identities[0].id,
      expected_version: 7,
      target: {
        target_id: target.id,
        target_name: target.name,
        connector: target.connector,
        target_revision: "revision-7",
        required_agent_id: "agent-payments",
        expected_fingerprint: fingerprint,
        host_readiness: { state: "cannot_stop", detail: "The host said its profile has no containment binding for this destination." },
      },
      certificates: [{ id: "certificate-payments", fingerprint, serial: "0a", authority: "qa-ca" }],
      preview_fingerprint: "reviewed-compromise-7",
      required_permissions: ["identities:write", "connectors:write"],
      execution_effects: ["Queue CA revocation", "Queue exact host containment"],
      verification_steps: ["Check signed CRL", "Check fresh TLS client"],
    };
    const receipt = {
      id: "receipt-payments",
      tenant_id: "tenant-a",
      identity_id: identities[0].id,
      outbox_id: 42,
      destination: "endpoint.contain",
      connector: target.connector,
      target: target.name,
      fingerprint,
      status: "containment_queued",
      attempts: 0,
      created_at: "2026-10-06T00:00:00Z",
      updated_at: "2026-10-06T00:00:00Z",
    };
    apiMock.connectorTargets.mockReset().mockResolvedValue({ items: [target] });
    apiMock.previewKeyCompromise.mockReset().mockResolvedValue(compromisePlan);
    const compoundResult = {
      identity: { ...identities[0], status: "revoked" },
      revocation: { id: 41, destination: "revocation.publish", status: "pending", attempts: 0 },
      containment: receipt,
    };
    apiMock.executeKeyCompromise.mockReset().mockResolvedValue(compoundResult);
    apiMock.readKeyCompromise.mockReset().mockResolvedValue(compoundResult);
    apiMock.connectorDelivery.mockReset().mockResolvedValue(receipt);
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({ node: null, affected: [] });
    apiMock.previewIdentityTransition.mockReset();
    apiMock.transitionIdentity.mockReset();
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter identities={identities} distributions={[]} health={null} targetIdentityID={identities[0].id} />
      </MemoryRouter>,
    );

    expect(screen.getByLabelText("Managed certificate")).toHaveValue(identities[0].id);
    expect(screen.getByLabelText("RFC 5280 reason")).toHaveValue("keyCompromise");
    await screen.findByRole("option", { name: "payments-apache · apache" });
    await user.selectOptions(screen.getByLabelText("Host serving the compromised certificate"), target.id);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await waitFor(() => expect(apiMock.previewKeyCompromise).toHaveBeenCalledWith(identities[0].id, target.id));
    expect(screen.getByText("No changes were made")).toBeInTheDocument();
    expect(screen.getByText("1 exact certificate records will be sent to their issuing CA for revocation.")).toBeInTheDocument();
    expect(apiMock.previewIdentityTransition).not.toHaveBeenCalled();
    expect(screen.getByRole("region", { name: "Can this host stop the listener?" })).toHaveTextContent("no containment binding");

    await user.click(screen.getByRole("button", { name: "Continue to confirmation" }));
    const confirmation = screen.getByRole("region", { name: "Confirm irreversible revocation" });
    expect(confirmation).toHaveTextContent("queues CA publication and an exact stop of “payments-apache”");
    expect(confirmation).toHaveTextContent("before claiming either result");
    await user.type(screen.getByLabelText("Type the exact credential label"), identities[0].name);
    await user.click(within(confirmation).getByRole("button", { name: "Revoke and contain host" }));
    await waitFor(() =>
      expect(apiMock.executeKeyCompromise).toHaveBeenCalledWith(
        identities[0].id,
        expect.objectContaining({
          target_id: target.id,
          target_revision: "revision-7",
          identity_id: identities[0].id,
          expected_fingerprint: fingerprint,
          expected_version: 7,
          preview_fingerprint: "reviewed-compromise-7",
        }),
        "identity-compromise-reviewed-compromise-7",
      ),
    );
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(await screen.findByText("CA revocation and host containment were queued separately.")).toBeInTheDocument();
    expect(
      screen.getByText("Verify each serial in signed CRL or OCSP and use a fresh client to prove the host stopped serving the compromised leaf."),
    ).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Issuing CA revocation job" })).toHaveTextContent("CA job pending; trust may be unchanged.");
    await waitFor(() => expect(apiMock.readKeyCompromise).toHaveBeenCalledWith(identities[0].id, "identity-compromise-reviewed-compromise-7"));
    expect(screen.getAllByText("Host stop queued — listener may still be serving").length).toBeGreaterThan(0);
  });

  it("distinguishes same-name deployed identities by their exact IDs", async () => {
    const first = { ...identities[0], id: "11111111-1111-4111-8111-111111111111" };
    const second = { ...identities[0], id: "22222222-2222-4222-8222-222222222222" };
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter identities={[first, second]} distributions={[]} health={null} />
      </MemoryRouter>,
    );
    expect(screen.getByRole("option", { name: `payments.example.test · deployed · ${first.id}` })).toHaveValue(first.id);
    expect(screen.getByRole("option", { name: `payments.example.test · deployed · ${second.id}` })).toHaveValue(second.id);
  });

  it("requires an effect-free, version-bound review before one exact revoke", async () => {
    apiMock.previewIdentityTransition.mockReset().mockResolvedValue({
      ...plan,
      served_certificate_id: "certificate-payments",
      warnings: ["Nothing replaces the certificate of payments.example.test after this."],
    });
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({
      node: { id: "cert:certificate-payments", kind: "certificate", name: "payments.example.test" },
      affected: [
        { id: "id:payments", kind: "credential", name: "Payments lifecycle identity" },
        { id: "res:checkout", kind: "resource", name: "Checkout" },
        { id: "res:edge", kind: "resource", name: "Edge load balancer" },
      ],
      by_kind: {
        credential: [{ id: "id:payments", kind: "credential", name: "Payments lifecycle identity" }],
        resource: [
          { id: "res:checkout", kind: "resource", name: "Checkout" },
          { id: "res:edge", kind: "resource", name: "Edge load balancer" },
        ],
      },
      paths: [],
    });
    apiMock.transitionIdentity.mockReset().mockResolvedValue({ ...identities[0], status: "revoked" });
    const user = userEvent.setup();
    renderCenter();

    expect(screen.getByRole("heading", { name: "Choose credential and reason" })).toBeInTheDocument();
    expect(screen.getByText("2 signed endpoints are fresh.")).toBeInTheDocument();
    expect(screen.getByText("1 CA has a published CRL.")).toBeInTheDocument();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();

    await user.selectOptions(screen.getByLabelText("Managed certificate"), "identity-payments");
    await user.selectOptions(screen.getByLabelText("RFC 5280 reason"), "cessationOfOperation");
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));

    await waitFor(() => expect(apiMock.previewIdentityTransition).toHaveBeenCalledWith("identity-payments", "revoked", "cessationOfOperation"));
    expect(await screen.findByText("Nothing replaces the certificate of payments.example.test after this.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Revoke only the certificate" })).toHaveAttribute(
      "href",
      "/certificates?tab=crlct&certificate_id=certificate-payments",
    );
    // N0296: the node comes from the server-assigned identity id, never from
    // the identity's client-writable certificate_id attribute.
    expect(apiMock.graphBlastRadius).toHaveBeenCalledWith("id:identity-payments");
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(await screen.findByText("No changes were made")).toBeInTheDocument();
    expect(screen.getByText("2 downstream systems are linked to this credential.")).toBeInTheDocument();
    expect(screen.getByText("Payments lifecycle identity")).toBeInTheDocument();
    expect(screen.getByText("Checkout")).toBeInTheDocument();
    expect(screen.getByText("Edge load balancer")).toBeInTheDocument();
    expect(screen.queryByText(/\[object Object\]/)).not.toBeInTheDocument();
    expect(screen.getByText("sha256:reviewed-revocation")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Continue to confirmation" }));
    const confirmation = screen.getByRole("region", { name: "Confirm irreversible revocation" });
    await user.type(within(confirmation).getByLabelText("Type the exact credential label"), "payments.example.test");
    await user.click(within(confirmation).getByRole("button", { name: "Revoke reviewed credential" }));

    await waitFor(() =>
      expect(apiMock.transitionIdentity).toHaveBeenCalledWith("identity-payments", "revoked", "cessationOfOperation", undefined, expect.any(String), 7),
    );
    expect(await screen.findByRole("status")).toHaveTextContent("Revocation accepted and the identity now reads revoked.");
    expect(screen.getByText("Check the revocation status of each certificate linked to this identity.")).toBeInTheDocument();
    expect(screen.queryByText("Local revocation time")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open immutable audit evidence" })).toHaveAttribute("href", "/audit?type=identity.revoked&q=identity-payments");
  });

  it("keeps the completion evidence when the parent removes the revoked identity from eligible targets", async () => {
    apiMock.previewIdentityTransition.mockReset().mockResolvedValue(plan);
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({ node: { id: "cert:certificate-payments", kind: "credential", name: "payments" }, affected: [] });
    apiMock.transitionIdentity.mockReset().mockResolvedValue({ ...identities[0], status: "revoked" });
    function LiveInventory() {
      const [current, setCurrent] = useState<Identity[]>(identities);
      return <RevocationCenter identities={current} distributions={[]} health={null} onRevoked={(updated) => setCurrent([updated])} />;
    }
    renderWithApp(
      <MemoryRouter>
        <LiveInventory />
      </MemoryRouter>,
    );
    const user = userEvent.setup();
    await user.selectOptions(screen.getByLabelText("Managed certificate"), "identity-payments");
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to confirmation" }));
    await user.type(screen.getByLabelText("Type the exact credential label"), "payments.example.test");
    await user.click(screen.getByRole("button", { name: "Revoke reviewed credential" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Revocation accepted and the identity now reads revoked.");
    expect(screen.getByRole("link", { name: "Open immutable audit evidence" })).toHaveAttribute("href", "/audit?type=identity.revoked&q=identity-payments");
    expect(screen.getByText("payments.example.test", { exact: true })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke reviewed credential" })).not.toBeInTheDocument();
  });

  it("recovers the same reviewed identity revocation after approval and remount", async () => {
    apiMock.previewIdentityTransition.mockReset().mockResolvedValue(plan);
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({ node: { id: "cert:certificate-payments", kind: "credential", name: "payments" }, affected: [] });
    apiMock.transitionIdentity
      .mockReset()
      .mockRejectedValueOnce(
        new ApiError(
          403,
          JSON.stringify({
            code: "identity_approval_required",
            approval_request_id: "1ca14715-666f-5ed8-bd88-7b262fe543f5",
            approval_status: "pending",
            detail: "awaits independent approval",
          }),
        ),
      )
      .mockResolvedValue({ ...identities[0], status: "revoked" });
    const user = userEvent.setup();
    async function reviewAndConfirm() {
      await user.selectOptions(screen.getByLabelText("Managed certificate"), "identity-payments");
      await user.selectOptions(screen.getByLabelText("RFC 5280 reason"), "cessationOfOperation");
      await user.click(screen.getByRole("button", { name: "Review exact plan" }));
      await user.click(await screen.findByRole("button", { name: "Continue to confirmation" }));
      const confirmation = screen.getByRole("region", { name: "Confirm irreversible revocation" });
      await user.type(within(confirmation).getByLabelText("Type the exact credential label"), "payments.example.test");
      await user.click(within(confirmation).getByRole("button", { name: "Revoke reviewed credential" }));
    }
    const first = renderCenter();
    await reviewAndConfirm();
    expect(await screen.findByRole("alert")).toHaveTextContent("awaits independent approval");
    expect(screen.getByRole("link", { name: "Open approval requests" })).toHaveAttribute("href", "/approvals");
    expect(apiMock.transitionIdentity.mock.calls[0]?.[4]).toEqual(expect.any(String));
    first.unmount();
    renderCenter();
    await reviewAndConfirm();
    await waitFor(() => expect(apiMock.transitionIdentity).toHaveBeenCalledTimes(2));
    expect(apiMock.transitionIdentity.mock.calls[1]).toEqual(apiMock.transitionIdentity.mock.calls[0]);
    expect(await screen.findByRole("status")).toHaveTextContent("Revocation accepted");
  });

  it("keeps execution locked when preview fails and reports unknown propagation honestly", async () => {
    apiMock.previewIdentityTransition.mockReset().mockRejectedValue(new Error("preview service unavailable"));
    apiMock.graphBlastRadius.mockReset();
    apiMock.transitionIdentity.mockReset();
    const user = userEvent.setup();

    renderWithApp(
      <MemoryRouter>
        <RevocationCenter identities={identities} health={null} distributions={[]} />
      </MemoryRouter>,
    );

    expect(screen.getByText("Propagation health is unknown because no signed observation was loaded.")).toBeInTheDocument();
    expect(screen.getByText("No published CRL was loaded. Publication is not proven.")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Managed certificate"), "identity-payments");
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("preview service unavailable");
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(screen.getByRole("heading", { name: "Choose credential and reason" })).toBeInTheDocument();
  });

  it.each([
    { name: "a deployed identity renews it", identity: { status: "deployed" }, says: "A new certificate starts by itself" },
    { name: "its identity was revoked", identity: { status: "revoked" }, says: "nothing renews this one" },
    { name: "the service has ended", reason: "cessationOfOperation", identity: { status: "deployed" }, says: "trstctl starts no new certificate" },
    { name: "the reader may not see the identity", says: "Your role does not show whether it does" },
    { name: "a newer certificate has replaced it", status: "superseded", identity: { status: "deployed" }, says: "nothing renews this one" },
  ])("says before and at confirmation what happens to the sites when $name", async ({ identity, reason, says, status }) => {
    const certificate = { ...brokerCertificate, status: (status ?? "active") as "active", identity_ids: ["identity-outside-the-loaded-page"] };
    apiMock.getIdentity.mockReset();
    if (identity) apiMock.getIdentity.mockResolvedValue({ ...identities[0], ...identity });
    else apiMock.getIdentity.mockRejectedValue(new Error("forbidden"));
    apiMock.getCertificate.mockReset().mockResolvedValue(certificate);
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({
      node: { id: `cert:${certificate.id}`, kind: "certificate", name: certificate.subject },
      affected: [{ id: "res-1", kind: "resource", name: "shop-1.example.test" }],
      by_kind: {},
      paths: [],
    });
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter certificates={[]} targetCertificateID={certificate.id} identities={identities} health={null} distributions={[]} />
      </MemoryRouter>,
    );
    await screen.findByRole("option", { name: new RegExp(certificate.subject) });
    if (reason) await user.selectOptions(screen.getByLabelText("RFC 5280 reason"), reason);
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    expect(await screen.findByText(/keep serving the revoked certificate until .*: shop-1\.example\.test/)).toHaveTextContent(says);
    await user.click(screen.getByRole("button", { name: "Continue to confirmation" }));
    const confirmation = screen.getByRole("region", { name: "Confirm irreversible revocation" });
    expect(within(confirmation).getByText(/keep serving the revoked certificate/)).toHaveTextContent(says);
  });

  it("recovers an exact broker certificate from a durable deep link without inventing a lifecycle identity", async () => {
    const revoked = {
      ...brokerCertificate,
      status: "revoked" as const,
      revoked_at: "2026-09-01T13:50:00Z",
      revocation_reason: "cessationOfOperation",
    };
    apiMock.getCertificate
      .mockReset()
      .mockResolvedValueOnce(brokerCertificate)
      .mockResolvedValueOnce(brokerCertificate)
      .mockResolvedValueOnce(brokerCertificate)
      .mockResolvedValueOnce(revoked);
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({
      node: { id: `cert:${brokerCertificate.id}`, kind: "certificate", name: brokerCertificate.subject },
      affected: [],
      by_kind: {},
      paths: [],
    });
    apiMock.bulkRevokeCertificates.mockReset().mockResolvedValue({
      items: [{ id: brokerCertificate.id, status: "revoked", notice: "payments still serves this certificate." }],
      total_matched: 1,
      total_revoked: 1,
      total_skipped: 0,
      total_failed: 0,
    });
    apiMock.previewIdentityTransition.mockReset();
    apiMock.transitionIdentity.mockReset();
    const onCertificateRevoked = vi.fn();
    const user = userEvent.setup();

    renderWithApp(
      <MemoryRouter>
        <RevocationCenter
          certificates={[]}
          targetCertificateID={brokerCertificate.id}
          identities={[]}
          health={null}
          distributions={[]}
          onCertificateRevoked={onCertificateRevoked}
        />
      </MemoryRouter>,
    );

    await screen.findByRole("option", { name: `${brokerCertificate.subject} · serial 0a · ends Aug 31, 2026` });
    expect(screen.getByLabelText("Managed certificate")).toHaveValue(`certificate:${brokerCertificate.id}`);
    expect(screen.queryByText("No managed X.509 identity is currently in a revocable lifecycle state.")).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("RFC 5280 reason"), "cessationOfOperation");
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));

    await waitFor(() => expect(apiMock.getCertificate).toHaveBeenCalledTimes(2));
    expect(apiMock.graphBlastRadius).toHaveBeenCalledWith(`cert:${brokerCertificate.id}`);
    expect(apiMock.bulkRevokeCertificates).not.toHaveBeenCalled();
    expect(apiMock.previewIdentityTransition).not.toHaveBeenCalled();
    expect(await screen.findByText("Exact certificate record")).toBeInTheDocument();
    expect(screen.getByText(/if OpenSSL reports “different CRL scope”/i)).toHaveTextContent("signed OCSP response");

    expect(screen.getByText(brokerCertificate.id)).toBeInTheDocument();
    expect(screen.getByText(brokerCertificate.fingerprint)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Continue to confirmation" }));
    const confirmation = screen.getByRole("region", { name: "Confirm irreversible revocation" });
    await user.type(within(confirmation).getByLabelText("Type the exact credential label"), brokerCertificate.subject);
    await user.click(within(confirmation).getByRole("button", { name: "Revoke reviewed credential" }));

    await waitFor(() =>
      expect(apiMock.bulkRevokeCertificates).toHaveBeenCalledWith(
        { certificate_ids: [brokerCertificate.id], reason: "cessationOfOperation" },
        expect.any(String),
      ),
    );
    expect(await screen.findByText("payments still serves this certificate.")).toBeInTheDocument();
    expect(apiMock.getCertificate).toHaveBeenCalledTimes(4);
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(onCertificateRevoked).toHaveBeenCalledWith(revoked);
    expect(await screen.findByRole("status")).toHaveTextContent("Revocation accepted and the exact certificate now reads revoked.");
    expect(screen.getByText("Local revocation time")).toBeInTheDocument();
    expect(screen.getByRole("time")).toHaveAttribute("datetime", revoked.revoked_at);
    expect(screen.getByText(revoked.serial)).toBeInTheDocument();
    expect(screen.getByText(revoked.issuer)).toBeInTheDocument();
    expect(screen.queryByText(/Nothing changes until you confirm/)).not.toBeInTheDocument();
    expect(screen.getByText(/Verify that the issuer’s signed CRL or OCSP response marks the certificate serial as revoked/)).toHaveTextContent(
      "Confirm rejection on a new connection with revocation checking enabled.",
    );
    expect(screen.getByRole("link", { name: "Open immutable audit evidence" })).toHaveAttribute(
      "href",
      `/audit?type=certificate.revocation.batch.applied&q=${brokerCertificate.id}`,
    );
  });

  it("waits for a second person to approve the revocation, then finishes it under the same key without typing again", async () => {
    const approvalID = "33333333-3333-4333-8333-333333333333";
    const revoked = { ...brokerCertificate, status: "revoked" as const, revoked_at: "2026-09-01T13:50:00Z", revocation_reason: "cessationOfOperation" };
    apiMock.getCertificate.mockReset().mockResolvedValue(brokerCertificate);
    apiMock.getCertificate.mockResolvedValueOnce(brokerCertificate).mockResolvedValueOnce(brokerCertificate).mockResolvedValueOnce(brokerCertificate);
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({
      node: { id: `cert:${brokerCertificate.id}`, kind: "certificate", name: brokerCertificate.subject },
      affected: [],
      by_kind: {},
      paths: [],
    });
    apiMock.bulkRevokeCertificates
      .mockReset()
      .mockRejectedValueOnce(
        new ApiError(
          403,
          JSON.stringify({ code: "certificate_approval_required", approval_request_id: approvalID, approval_status: "pending", detail: "waits" }),
        ),
      )
      .mockResolvedValueOnce({
        items: [{ id: brokerCertificate.id, status: "revoked" }],
        total_matched: 1,
        total_revoked: 1,
        total_skipped: 0,
        total_failed: 0,
      });
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter certificates={[]} targetCertificateID={brokerCertificate.id} identities={[]} health={null} distributions={[]} />
      </MemoryRouter>,
    );
    await screen.findByRole("option", { name: new RegExp(brokerCertificate.subject) });
    await user.selectOptions(screen.getByLabelText("RFC 5280 reason"), "cessationOfOperation");
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to confirmation" }));
    const confirmation = screen.getByRole("region", { name: "Confirm irreversible revocation" });
    await user.type(within(confirmation).getByLabelText("Type the exact credential label"), brokerCertificate.subject);
    await user.click(within(confirmation).getByRole("button", { name: "Revoke reviewed credential" }));

    const link = await screen.findByRole("link", { name: "Open the approval request" });
    expect(link).toHaveAttribute("href", `/approvals?request=${approvalID}`);
    expect(screen.getByText(/second person has to approve this revocation/)).toBeInTheDocument();
    apiMock.getCertificate.mockResolvedValue(revoked);
    apiMock.getCertificate.mockResolvedValueOnce(brokerCertificate);
    await user.click(screen.getByRole("button", { name: "Finish revocation" }));
    await waitFor(() => expect(apiMock.bulkRevokeCertificates).toHaveBeenCalledTimes(2));
    const [first, second] = apiMock.bulkRevokeCertificates.mock.calls;
    expect(second[0]).toEqual(first[0]);
    expect(second[1]).toBe(first[1]);
  });

  it("uses the exact certificate ID when a broker record has no subject and never accepts an empty destructive confirmation", async () => {
    const subjectless = { ...brokerCertificate, id: "22222222-2222-4222-8222-222222222222", subject: "" };
    const revoked = {
      ...subjectless,
      status: "revoked" as const,
      revoked_at: "2026-09-01T13:55:00Z",
      revocation_reason: "cessationOfOperation",
    };
    apiMock.getCertificate
      .mockReset()
      .mockResolvedValueOnce(subjectless)
      .mockResolvedValueOnce(subjectless)
      .mockResolvedValueOnce(subjectless)
      .mockResolvedValueOnce(revoked);
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({ node: null, affected: [], by_kind: {}, paths: [] });
    apiMock.bulkRevokeCertificates.mockReset().mockResolvedValue({
      items: [{ id: subjectless.id, status: "revoked" }],
      total_matched: 1,
      total_revoked: 1,
      total_skipped: 0,
      total_failed: 0,
    });
    const user = userEvent.setup();

    renderWithApp(
      <MemoryRouter>
        <RevocationCenter certificates={[]} targetCertificateID={subjectless.id} identities={[]} health={null} distributions={[]} />
      </MemoryRouter>,
    );

    await screen.findByRole("option", { name: `${subjectless.id} · serial 0a · ends Aug 31, 2026` });
    await user.selectOptions(screen.getByLabelText("RFC 5280 reason"), "cessationOfOperation");
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to confirmation" }));

    const confirmation = screen.getByRole("region", { name: "Confirm irreversible revocation" });
    expect(confirmation).toHaveTextContent(`Revoking “${subjectless.id}”`);
    const input = within(confirmation).getByLabelText("Type the exact credential label");
    expect(input).toHaveAttribute("placeholder", subjectless.id);
    const execute = within(confirmation).getByRole("button", { name: "Revoke reviewed credential" });
    expect(execute).toBeDisabled();
    await user.click(execute);
    expect(apiMock.bulkRevokeCertificates).not.toHaveBeenCalled();

    await user.type(input, subjectless.id);
    expect(execute).toBeEnabled();
    await user.click(execute);

    await waitFor(() =>
      expect(apiMock.bulkRevokeCertificates).toHaveBeenCalledWith(
        {
          certificate_ids: [subjectless.id],
          reason: "cessationOfOperation",
        },
        expect.any(String),
      ),
    );
    expect(await screen.findByRole("status")).toHaveTextContent("Revocation accepted and the exact certificate now reads revoked.");
  });

  it("fails closed when a linked certificate is already revoked", async () => {
    apiMock.getCertificate.mockReset().mockResolvedValue({ ...brokerCertificate, status: "revoked" });
    apiMock.bulkRevokeCertificates.mockReset();
    const user = userEvent.setup();

    renderWithApp(
      <MemoryRouter>
        <RevocationCenter certificates={[]} targetCertificateID={brokerCertificate.id} identities={[]} health={null} distributions={[]} />
      </MemoryRouter>,
    );

    expect(
      await screen.findByText("This exact certificate already reads revoked. Open its audit evidence instead of submitting it again."),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review exact plan" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    expect(apiMock.bulkRevokeCertificates).not.toHaveBeenCalled();
  });

  it("fails closed when the linked certificate is missing or outside the caller tenant", async () => {
    apiMock.getCertificate.mockReset().mockRejectedValue(new Error("certificate not found"));
    apiMock.bulkRevokeCertificates.mockReset();

    renderWithApp(
      <MemoryRouter>
        <RevocationCenter certificates={[]} targetCertificateID={brokerCertificate.id} identities={[]} health={null} distributions={[]} />
      </MemoryRouter>,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent("certificate not found");
    expect(screen.getByRole("button", { name: "Review exact plan" })).toBeDisabled();
    expect(apiMock.bulkRevokeCertificates).not.toHaveBeenCalled();
  });

  it("requires a new review when the exact certificate changes before execution", async () => {
    apiMock.getCertificate
      .mockReset()
      .mockResolvedValueOnce(brokerCertificate)
      .mockResolvedValueOnce(brokerCertificate)
      .mockResolvedValueOnce({ ...brokerCertificate, fingerprint: "c".repeat(64) });
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({ node: null, affected: [], by_kind: {}, paths: [] });
    apiMock.bulkRevokeCertificates.mockReset();
    const user = userEvent.setup();

    renderWithApp(
      <MemoryRouter>
        <RevocationCenter certificates={[]} targetCertificateID={brokerCertificate.id} identities={[]} health={null} distributions={[]} />
      </MemoryRouter>,
    );

    await screen.findByRole("option", { name: `${brokerCertificate.subject} · serial 0a · ends Aug 31, 2026` });
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to confirmation" }));
    const confirmation = screen.getByRole("region", { name: "Confirm irreversible revocation" });
    await user.type(within(confirmation).getByLabelText("Type the exact credential label"), brokerCertificate.subject);
    await user.click(within(confirmation).getByRole("button", { name: "Revoke reviewed credential" }));

    expect(await within(confirmation).findByRole("alert")).toHaveTextContent("The certificate changed after review");
    expect(apiMock.bulkRevokeCertificates).not.toHaveBeenCalled();
  });

  it("withholds the local receipt if the immediate readback returns another fingerprint for the reviewed ID", async () => {
    apiMock.getCertificate
      .mockReset()
      .mockResolvedValueOnce(brokerCertificate)
      .mockResolvedValueOnce(brokerCertificate)
      .mockResolvedValueOnce(brokerCertificate)
      .mockResolvedValue({ ...brokerCertificate, status: "revoked", serial: "00af9862", fingerprint: "c".repeat(64) });
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({ node: null, affected: [], by_kind: {}, paths: [] });
    apiMock.bulkRevokeCertificates.mockReset().mockResolvedValue({
      items: [{ id: brokerCertificate.id, status: "revoked" }],
      total_matched: 1,
      total_revoked: 1,
      total_skipped: 0,
      total_failed: 0,
    });
    const onCertificateRevoked = vi.fn();
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <RevocationCenter
          certificates={[]}
          targetCertificateID={brokerCertificate.id}
          identities={[]}
          health={null}
          distributions={[]}
          onCertificateRevoked={onCertificateRevoked}
        />
      </MemoryRouter>,
    );
    await screen.findByRole("option", { name: `${brokerCertificate.subject} · serial 0a · ends Aug 31, 2026` });
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to confirmation" }));
    await user.type(screen.getByLabelText("Type the exact credential label"), brokerCertificate.subject);
    await user.click(screen.getByRole("button", { name: "Revoke reviewed credential" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("The exact certificate did not verify as revoked after execution.");
    expect(apiMock.bulkRevokeCertificates).toHaveBeenCalledTimes(1);
    expect(apiMock.getCertificate).toHaveBeenCalledTimes(4);
    expect(onCertificateRevoked).not.toHaveBeenCalled();
    expect(screen.queryByText("Local revocation time")).not.toBeInTheDocument();
    expect(screen.queryByText("00af9862")).not.toBeInTheDocument();
  });

  it("keeps an external command pending through a failed read and confirms only the selected leaf without resubmitting", async () => {
    apiMock.getCertificate.mockReset().mockResolvedValue(brokerCertificate);
    apiMock.graphBlastRadius.mockReset().mockResolvedValue({ node: null, affected: [], by_kind: {}, paths: [] });
    apiMock.bulkRevokeCertificates.mockReset().mockResolvedValue({
      items: [{ id: brokerCertificate.id, status: "queued" }],
      total_matched: 1,
      total_queued: 1,
      total_revoked: 0,
      total_skipped: 0,
      total_failed: 0,
    });
    const onCertificateRevoked = vi.fn();
    const user = userEvent.setup();
    renderWithApp(
      <MemoryRouter>
        <AppQueryProvider>
          <RevocationCenter
            certificates={[brokerCertificate]}
            targetCertificateID={brokerCertificate.id}
            identities={[]}
            health={null}
            distributions={[]}
            onCertificateRevoked={onCertificateRevoked}
          />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    await screen.findByRole("option", { name: `${brokerCertificate.subject} · serial 0a · ends Aug 31, 2026` });
    await user.click(screen.getByRole("button", { name: "Review exact plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to confirmation" }));
    await user.type(screen.getByLabelText("Type the exact credential label"), brokerCertificate.subject);
    await user.click(screen.getByRole("button", { name: "Revoke reviewed credential" }));
    expect(await screen.findByRole("status")).toHaveTextContent("the issuing CA has not yet confirmed it");
    expect(screen.queryByText("Local revocation time")).not.toBeInTheDocument();
    expect(screen.queryByText(/Verify that the issuer’s signed CRL or OCSP response marks the certificate serial as revoked/)).not.toBeInTheDocument();
    expect(onCertificateRevoked).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Revoke reviewed credential" })).not.toBeInTheDocument();

    apiMock.getCertificate.mockRejectedValue(new Error("unavailable"));
    await user.click(screen.getByRole("button", { name: "Refresh revocation result" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Revocation remains unconfirmed");
    expect(onCertificateRevoked).not.toHaveBeenCalled();

    apiMock.getCertificate.mockResolvedValue({ ...brokerCertificate, status: "revoked", fingerprint: "c".repeat(64) });
    await user.click(screen.getByRole("button", { name: "Refresh revocation result" }));
    await waitFor(() => expect(apiMock.getCertificate).toHaveBeenCalled());
    expect(onCertificateRevoked).not.toHaveBeenCalled();
    expect(screen.getByRole("status")).toHaveTextContent("the issuing CA has not yet confirmed it");
    expect(screen.queryByRole("link", { name: "Open issuer confirmation" })).not.toBeInTheDocument();

    const revoked = { ...brokerCertificate, status: "revoked", revocation_reason: "keyCompromise" };
    apiMock.getCertificate.mockResolvedValue(revoked);
    // The visibility-aware live query detects the issuer result without another mutation.
    expect(await screen.findByText("Revocation accepted and the exact certificate now reads revoked.", {}, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.getByText("Local revocation time")).toBeInTheDocument();
    expect(screen.getByText("Time unavailable")).toBeInTheDocument();
    expect(screen.queryByRole("time")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open issuer confirmation" })).toHaveAttribute(
      "href",
      `/audit?type=certificate.revoked&q=${brokerCertificate.fingerprint}`,
    );
    expect(screen.getByRole("link", { name: "Open immutable audit evidence" })).toHaveAttribute(
      "href",
      `/audit?type=certificate.revocation.batch.applied&q=${brokerCertificate.id}`,
    );
    expect(onCertificateRevoked).toHaveBeenCalledExactlyOnceWith(revoked);
    expect(apiMock.bulkRevokeCertificates).toHaveBeenCalledTimes(1);
  });
});

// A162-L5: a revocation through an AD CS issuer waits for that issuer's relay.
// The Revocation center says which relay and why, and the queued certificate
// shows only its own wait.
describe("RevocationCenter relay waits", () => {
  const wait = {
    revocation_id: "certificate.external-revoked:aa",
    serial: "4ed190b35b509d2b9237df35d65af081",
    ca_config: "CORP-DC01\\Corp Issuing CA",
    issuer_id: "corp-adcs-web",
    issuer_name: "Corp AD CS (WebServer template)",
    relay: "dc-relay-a162l5",
    relay_agent_id: "c54460e1-1ae4-504e-907e-2674f96fc351",
    relay_presence: "never_seen" as const,
    state: "waiting_for_relay" as const,
    attempt: 1,
    queued_at: "2026-11-10T16:50:20Z",
    attempt_queued_at: "2026-11-10T16:50:20Z",
  };

  afterEach(() => {
    apiMock.revocationRelayWaits.mockReset().mockResolvedValue({ items: [], guidance: "" });
  });

  it("names the relay each waiting revocation is held by and why", async () => {
    apiMock.connectorTargets.mockReset().mockResolvedValue({ items: [] });
    apiMock.revocationRelayWaits.mockReset().mockResolvedValue({
      items: [
        wait,
        {
          ...wait,
          revocation_id: "certificate.external-revoked:bb",
          serial: "0b",
          relay: "dc-relay-east",
          relay_presence: "stale" as const,
          relay_last_seen_at: "2026-11-10T09:00:00Z",
          attempt: 2,
          last_error: "certutil could not publish a new CRL",
        },
        {
          ...wait,
          revocation_id: "certificate.external-revoked:cc",
          serial: "0c",
          relay: "dc-relay-west",
          relay_presence: "online" as const,
          state: "relay_working" as const,
        },
      ],
      guidance: "",
    });
    renderCenter();
    const panel = await screen.findByRole("region", { name: "Revocations waiting on an AD CS relay" });
    expect(
      within(panel).getByText("Waiting for relay dc-relay-a162l5, which has never connected. Enroll and start it so it can revoke the certificate."),
    ).toBeInTheDocument();
    expect(within(panel).getByText("Waiting for relay dc-relay-east, offline since 2026-11-10T09:00:00Z.")).toBeInTheDocument();
    expect(within(panel).getByText("The previous attempt failed: certutil could not publish a new CRL")).toBeInTheDocument();
    expect(within(panel).getByText("Relay dc-relay-west is revoking it at CORP-DC01\\Corp Issuing CA.")).toBeInTheDocument();
    expect(
      within(panel).getByText("Serial 4ed190b35b509d2b9237df35d65af081 · CA CORP-DC01\\Corp Issuing CA · queued 2026-11-10T16:50:20Z · attempt 1"),
    ).toBeInTheDocument();
    expect(within(panel).getByText(/completes on its own once the relay connects/)).toBeInTheDocument();
  });

  it("shows a queued certificate only its own relay wait", async () => {
    apiMock.getCertificate.mockReset().mockResolvedValue(brokerCertificate);
    apiMock.revocationRelayWaits.mockReset().mockResolvedValue({
      items: [
        { ...wait, serial: "0a" },
        { ...wait, revocation_id: "certificate.external-revoked:other", serial: "0b", relay: "dc-relay-other" },
      ],
      guidance: "",
    });
    renderWithApp(<QueuedCertificateRevocation certificate={{ ...brokerCertificate, serial: "0A" }} onConfirmed={vi.fn()} />);
    expect(
      await screen.findByText("Waiting for relay dc-relay-a162l5, which has never connected. Enroll and start it so it can revoke the certificate."),
    ).toBeInTheDocument();
    expect(screen.queryByText(/dc-relay-other/)).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Revocations waiting on an AD CS relay" })).not.toBeInTheDocument();
  });

  it("shows nothing when no revocation waits on a relay", async () => {
    apiMock.connectorTargets.mockReset().mockResolvedValue({ items: [] });
    renderCenter();
    await waitFor(() => expect(apiMock.revocationRelayWaits).toHaveBeenCalled());
    expect(screen.queryByRole("region", { name: "Revocations waiting on an AD CS relay" })).not.toBeInTheDocument();
  });
});
