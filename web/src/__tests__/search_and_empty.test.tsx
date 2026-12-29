import { describe, it, expect, vi, beforeEach, afterEach, onTestFinished } from "vitest";
import * as auth from "@/auth/AuthProvider";
import { fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ToastProvider } from "@/components/ToastProvider";
import { Certificates } from "@/pages/Certificates";
import { ApiError, UnauthorizedError } from "@/lib/api";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    certificatePage: vi.fn(),
    certificateHealth: vi.fn(),
    getCertificate: vi.fn(),
    getCertificateByFingerprint: vi.fn(),
    ingestCertificate: vi.fn(),
    rogueCertificates: vi.fn(),
    revocationHealth: vi.fn(),
    submitCertificateTransparency: vi.fn(),
    externalCAs: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

function renderCerts(path = "/certificates") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <ToastProvider>
        <Certificates />
      </ToastProvider>
    </MemoryRouter>,
  );
}

function primitive(container: HTMLElement, name: string) {
  return container.querySelector(`[data-state-primitive="${name}"]`);
}

describe("inventory search", () => {
  beforeEach(() => {
    apiMock.certificatePage.mockReset();
    apiMock.certificateHealth.mockReset();
    apiMock.getCertificate.mockReset();
    apiMock.getCertificateByFingerprint.mockReset();
    apiMock.ingestCertificate.mockReset();
    apiMock.rogueCertificates.mockReset();
    apiMock.revocationHealth.mockReset();
    apiMock.submitCertificateTransparency.mockReset();
    apiMock.externalCAs.mockReset().mockResolvedValue([]);
  });

  it("opens the exact public fingerprint from a CA order outside the loaded grid and returns to inventory", async () => {
    const fingerprint = "ab".repeat(32);
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    apiMock.getCertificateByFingerprint.mockResolvedValue({ subject: "CN=account-order.example.test", id: "exact-leaf", fingerprint, status: "active" });
    const user = userEvent.setup();
    renderCerts(`/certificates?fingerprint=${fingerprint}`);
    const dialog = await screen.findByRole("dialog", { name: /certificate details/i });
    expect(await within(dialog).findByText("CN=account-order.example.test")).toBeVisible();
    expect(apiMock.getCertificateByFingerprint).toHaveBeenCalledWith(fingerprint);
    expect(apiMock.getCertificate).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("filters the certificate inventory as you type", async () => {
    apiMock.certificatePage.mockImplementation(({ query }: { query?: string }) =>
      Promise.resolve({
        items: [
          { id: "c1", subject: "CN=payments.example.com", issuer: "CN=CA", status: "active", fingerprint: "fp1" },
          { id: "c2", subject: "CN=web.example.com", issuer: "CN=CA", status: "active", fingerprint: "fp2" },
        ].filter((row) => !query || row.subject.includes(query)),
      }),
    );
    const user = userEvent.setup();
    renderCerts();

    expect(await screen.findByText("payments.example.com")).toBeInTheDocument();
    expect(screen.getByText("web.example.com")).toBeInTheDocument();

    await user.type(screen.getByRole("searchbox", { name: /search/i }), "payments");

    await waitFor(() => expect(screen.queryByText("web.example.com")).not.toBeInTheDocument());
    expect(await screen.findByText("payments.example.com")).toBeInTheDocument();
    expect(apiMock.certificatePage).toHaveBeenLastCalledWith(expect.objectContaining({ query: "payments" }));
  });

  it("reports when a search matches nothing", async () => {
    apiMock.certificatePage.mockImplementation(({ query }: { query?: string }) =>
      Promise.resolve({
        items: query ? [] : [{ id: "c1", subject: "CN=payments.example.com", status: "active", fingerprint: "fp1" }],
      }),
    );
    const user = userEvent.setup();
    renderCerts();

    await screen.findByText("payments.example.com");
    await user.type(screen.getByRole("searchbox", { name: /search/i }), "nomatch");
    expect(await screen.findByText(/no (certificates )?match/i)).toBeInTheDocument();
  });

  it("renders estate-wide expiry health including external certificate sources", async () => {
    apiMock.certificatePage.mockResolvedValue({
      items: [
        { id: "c1", subject: "CN=imported.example.com", issuer: "CN=External CA", status: "active", fingerprint: "fp1", source: "import" },
        { id: "c2", subject: "CN=issued.example.com", issuer: "CN=trstctl CA", status: "active", fingerprint: "fp2", source: "issued" },
      ],
    });
    apiMock.certificateHealth.mockResolvedValue({
      generated_at: "2026-06-28T00:00:00Z",
      inventory_path: "/api/v1/certificates",
      expiring_path: "/api/v1/certificates?expiring_before=2026-07-28T00:00:00Z",
      summary: {
        total: 3,
        active: 3,
        revoked: 0,
        superseded: 0,
        expired: 0,
        expiring_7d: 1,
        expiring_30d: 2,
        expiring_90d: 2,
        external_source_count: 2,
        imported_count: 1,
        discovered_count: 1,
        unknown_expiry_count: 0,
        health: "warning",
      },
      expiry_buckets: [],
      source_breakdown: [
        { source: "import", count: 1, external: true, expired: 0, expiring_30d: 1 },
        { source: "discovery:network", count: 1, external: true, expired: 0, expiring_30d: 0 },
        { source: "issued", count: 1, external: false, expired: 0, expiring_30d: 1 },
      ],
      expiring: [
        {
          id: "c1",
          subject: "CN=imported.example.com",
          fingerprint: "fp1",
          deployment_location: "f5:/Common/imported",
          source: "import",
          status: "active",
          not_after: "2026-06-30T00:00:00Z",
          days_remaining: 2,
          externally_issued: true,
        },
      ],
    });
    const user = userEvent.setup();
    renderCerts();

    // Estate health lives behind the certificates workspace tab.
    await user.click(await screen.findByRole("tab", { name: "Estate health" }));
    expect(await screen.findByRole("heading", { name: /estate certificate health/i })).toBeInTheDocument();
    expect(screen.getByText("warning")).toBeInTheDocument();
    expect(screen.getByText("External sources")).toBeInTheDocument();
    expect(screen.getByText("discovery:network")).toBeInTheDocument();
    expect(screen.getByText("f5:/Common/imported")).toBeInTheDocument();
  });

  it("renders rogue and non-compliant certificate posture from the served route", async () => {
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "c1",
          subject: "CN=legacy.external.example.com",
          issuer: "CN=External CA",
          status: "active",
          fingerprint: "fp1",
          key_algorithm: "RSA-1024",
        },
      ],
    });
    apiMock.rogueCertificates.mockResolvedValue({
      capability: "CAP-REV-05",
      generated_at: "2026-06-30T00:00:00Z",
      coverage: ["certificate_inventory", "ct_unexpected_issuance", "weak_key_algorithm"],
      summary: {
        total_analyzed: 2,
        findings: 2,
        rogue: 1,
        non_compliant: 1,
        ct_unexpected: 1,
        weak_key: 1,
        distrusted_issuer: 0,
        lifetime_violations: 0,
        expired_active: 0,
        owner_missing: 1,
        issuer_missing: 0,
        critical: 1,
        high: 1,
        medium: 0,
        low: 0,
        recommendations: 2,
      },
      findings: [
        {
          id: "discovery:f1",
          discovery_id: "f1",
          kind: "rogue_certificate",
          policy_status: "rogue",
          subject: "CN=shadow.example.com",
          source: "ct_log",
          finding_types: ["ct_unexpected_issuance", "not_in_inventory", "distrusted_issuer"],
          severity: "critical",
          risk_score: 95,
          recommendation: "Investigate the unexpected CT hit.",
          evidence_refs: ["projection:discovery_findings:f1", "outbox:notification.ct"],
          distrust: { entry: "EM OV TLS CA - G3C", how: "issuer_key_id", reason: "weak intermediate key" },
        },
        {
          id: "certificate:c1",
          certificate_id: "c1",
          kind: "non_compliant_certificate",
          policy_status: "non_compliant",
          subject: "CN=legacy.external.example.com",
          source: "import",
          finding_types: ["weak_key_algorithm", "owner_missing"],
          severity: "high",
          risk_score: 85,
          recommendation: "Reissue with an approved key algorithm.",
          evidence_refs: ["projection:certificates:c1"],
          weak_key_reasons: ["RSA-1024 is below the 2048-bit minimum"],
        },
      ],
      recommended_actions: ["Investigate unexpected CT hits."],
      evidence_refs: ["projection:certificates", "projection:discovery_findings"],
    });

    const user = userEvent.setup();
    renderCerts();

    await user.click(await screen.findByRole("tab", { name: "Estate health" }));
    const posture = await screen.findByRole("region", { name: "Rogue certificate detection" });
    expect(apiMock.rogueCertificates).toHaveBeenCalled();
    expect(within(posture).getByText("2 findings")).toBeInTheDocument();
    expect(within(posture).getByText("CN=shadow.example.com")).toBeInTheDocument();
    expect(within(posture).getByText("CN=legacy.external.example.com")).toBeInTheDocument();
    expect(within(posture).getByText("Unexpected CT issuance, Not in inventory, Distrusted issuer")).toBeInTheDocument();
    expect(within(posture).getByText("Weak key, Owner missing")).toBeInTheDocument();
    expect(within(posture).getByText("Reissue with an approved key algorithm.")).toBeInTheDocument();
    // Part 4: why the key is weak, and which distrusted CA a certificate depends on.
    expect(within(posture).getByText("Why the key is weak: RSA-1024 is below the 2048-bit minimum")).toBeInTheDocument();
    expect(within(posture).getByText("Issued under EM OV TLS CA - G3C, which is on the distrust list (matched by key identifier).")).toBeInTheDocument();
  });

  it("shows signed CRL and OCSP freshness evidence in the CRL and CT workspace", async () => {
    apiMock.certificatePage.mockResolvedValue({
      items: [{ id: "c1", subject: "CN=service.example.com", issuer: "CN=Root CA", status: "active", fingerprint: "fp1" }],
    });
    apiMock.revocationHealth.mockResolvedValue({
      observed: true,
      summary: { endpoints: 2, fresh: 1, expiring: 0, stale: 1, unreachable: 0, unparseable: 0 },
      items: [
        {
          target_key: "crl-key",
          protocol: "crl",
          endpoint: "https://pki.example.test/root.crl",
          certificate_id: "c1",
          certificate_subject: "CN=service.example.com",
          certificate_fingerprint: "fp1",
          certificate_serial: "01",
          issuer_subject: "CN=Root CA",
          status: "stale",
          detail_code: "next_update_passed",
          latency_ms: 12,
          signature_verified: true,
          next_update: "2026-08-11T00:00:00Z",
          probe_id: "probe-1",
          observed_by_agent_id: "agent-1",
          observed_by_agent_name: "corp-relay",
          evidence_digest: "a".repeat(64),
          observed_at: "2026-08-12T00:00:00Z",
        },
        {
          target_key: "ocsp-key",
          protocol: "ocsp",
          endpoint: "https://ocsp.example.test",
          certificate_id: "c1",
          certificate_subject: "CN=service.example.com",
          certificate_fingerprint: "fp1",
          certificate_serial: "01",
          issuer_subject: "CN=Root CA",
          status: "fresh",
          detail_code: "fresh",
          latency_ms: 8,
          signature_verified: true,
          response_status: "good",
          next_update: "2026-08-13T00:00:00Z",
          probe_id: "probe-1",
          observed_by_agent_id: "agent-1",
          observed_by_agent_name: "corp-relay",
          evidence_digest: "b".repeat(64),
          observed_at: "2026-08-12T00:00:00Z",
        },
      ],
      guidance: "CRL and OCSP failures affect clients differently; verify fail-closed and soft-fail behavior.",
    });
    const user = userEvent.setup();
    renderCerts();

    await user.click(await screen.findByRole("tab", { name: /Revocation & CT/i }));
    const panel = await screen.findByRole("region", { name: "Revocation" });
    expect(within(panel).getByText("Stale")).toBeInTheDocument();
    expect(within(panel).getByText("ok")).toBeInTheDocument();
    expect(within(panel).getByText(/root\.crl/)).toBeInTheDocument();
    expect(within(panel).getByText(/ocsp\.example/)).toBeInTheDocument();
    expect(within(panel).getByText(/fail-closed and soft-fail/)).toBeInTheDocument();
  });
});

describe("guiding empty states", () => {
  beforeEach(() => {
    apiMock.certificatePage.mockReset();
    apiMock.certificateHealth.mockReset();
    apiMock.getCertificate.mockReset();
    apiMock.ingestCertificate.mockReset();
    apiMock.rogueCertificates.mockReset();
    apiMock.revocationHealth.mockReset();
    apiMock.submitCertificateTransparency.mockReset();
  });

  it("guides a fresh install to issue a certificate or connect an issuer when the inventory is empty", async () => {
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    const { container } = renderCerts();

    const cta = await screen.findByRole("link", { name: "Issue first certificate" });
    expect(cta).toHaveAttribute("href", expect.stringContaining("/request"));
    expect(screen.getByRole("link", { name: "Connect an issuer" })).toHaveAttribute("href", expect.stringContaining("/ca-hierarchy"));
    expect(primitive(container, "empty")).toBeInTheDocument();
  });

  it("shows permission denial when the tenant session cannot read inventory", async () => {
    apiMock.certificatePage.mockRejectedValue(new UnauthorizedError());
    const { container } = renderCerts();

    expect(await screen.findByRole("alert")).toHaveTextContent(/permission denied/i);
    expect(primitive(container, "permission-denied")).toBeInTheDocument();
  });

  it("uses shared loading and error primitives on the representative certificate page", async () => {
    apiMock.certificatePage.mockReturnValueOnce(new Promise(() => undefined));
    const loading = renderCerts();
    expect(await screen.findByRole("status")).toHaveTextContent(/loading certificates/i);
    expect(primitive(loading.container, "loading")).toBeInTheDocument();
    loading.unmount();

    apiMock.certificatePage.mockRejectedValue(new ApiError(500, "database unavailable"));
    const error = renderCerts();
    expect(await screen.findByRole("alert")).toHaveTextContent(/database unavailable/i);
    expect(primitive(error.container, "error")).toBeInTheDocument();
  });
});

describe("certificate inventory gap closure", () => {
  let session: { mockRestore: () => void };
  beforeEach(() => {
    session = vi.spyOn(auth, "useAuth").mockReturnValue({
      ...renderHook(auth.useAuth).result.current,
      user: { tenant_id: "tenant-1", subject: "inventory-editor", permissions: ["certs:read", "certs:write"] },
    });
    apiMock.certificatePage.mockReset();
    apiMock.certificateHealth.mockReset();
    apiMock.getCertificate.mockReset();
    apiMock.ingestCertificate.mockReset();
    apiMock.rogueCertificates.mockReset();
    apiMock.revocationHealth.mockReset();
    apiMock.submitCertificateTransparency.mockReset();
  });
  afterEach(() => session.mockRestore());

  it("loads server-side pages, applies expiring_before, and reaches the no-more-pages state", async () => {
    apiMock.certificatePage.mockImplementation(async (options) => {
      if (options.needsAction || options.expiringBefore) return { items: [] };
      return options.cursor
        ? { items: [{ id: "c2", subject: "CN=page-two", issuer: "CN=CA", status: "active", fingerprint: "fp2" }] }
        : { items: [{ id: "c1", subject: "CN=page-one", issuer: "CN=CA", status: "active", fingerprint: "fp1" }], next_cursor: "cursor-two" };
    });
    const user = userEvent.setup();
    renderCerts();

    expect(await screen.findByText("page-one")).toBeInTheDocument();
    expect(apiMock.certificatePage).toHaveBeenCalledWith({
      limit: 20,
      cursor: undefined,
      query: undefined,
      signal: expect.any(AbortSignal),
      expiringBefore: undefined,
      order: "expires_asc",
    });

    await user.click(screen.getByRole("button", { name: /load next page/i }));
    await waitFor(() =>
      expect(apiMock.certificatePage).toHaveBeenCalledWith({
        query: undefined,
        signal: expect.any(AbortSignal),
        limit: 20,
        cursor: "cursor-two",
        expiringBefore: undefined,
        order: "expires_asc",
      }),
    );
    expect(await screen.findByText("page-two")).toBeInTheDocument();
    expect(screen.getByText(/no more certificate pages/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Filters" }));
    await user.click(screen.getByRole("button", { name: "<7d" }));
    await waitFor(() =>
      expect(apiMock.certificatePage).toHaveBeenLastCalledWith({
        query: undefined,
        signal: expect.any(AbortSignal),
        cursor: undefined,
        limit: 20,
        expiringBefore: expect.any(String),
        expiringFrom: expect.any(String),
        order: "expires_asc",
      }),
    );
  });

  it("offers cumulative 30, 60 and 90 day expiry queues and separates already expired records", async () => {
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    const user = userEvent.setup();
    renderCerts();
    await user.click(await screen.findByRole("button", { name: "Filters" }));
    for (const days of [30, 60, 90]) {
      const label = `Next ${days} days`;
      await user.click(screen.getByRole("button", { name: label }));
      await waitFor(() => {
        const bounds = apiMock.certificatePage.mock.lastCall?.[0];
        expect(Date.parse(bounds.expiringBefore) - Date.parse(bounds.expiringFrom)).toBe(days * 86_400_000);
      });
      expect(screen.getByRole("button", { name: label })).toHaveAttribute("aria-pressed", "true");
    }
    await user.click(screen.getByRole("button", { name: "Already expired" }));
    await waitFor(() => {
      const bounds = apiMock.certificatePage.mock.lastCall?.[0];
      expect(bounds.expiringFrom).toBeUndefined();
      expect(Math.abs(Date.parse(bounds.expiringBefore) - Date.now())).toBeLessThan(60_000);
    });
  });

  it("follows the expiry metric into the filtered inventory without retaining retired rows", async () => {
    const state = renderHook(auth.useAuth).result.current;
    const session = vi.spyOn(auth, "useAuth").mockReturnValue({
      ...state,
      user: { tenant_id: "tenant-1", subject: "inventory-reader", permissions: ["certs:read"] },
    });
    onTestFinished(() => session.mockRestore());
    apiMock.certificatePage.mockImplementation(({ expiringBefore }: { expiringBefore?: string }) =>
      Promise.resolve({
        items: expiringBefore
          ? [{ id: "c1", subject: "CN=active.example.com", status: "active", fingerprint: "fp1" }]
          : [
              { id: "c1", subject: "CN=active.example.com", status: "active", fingerprint: "fp1" },
              { id: "c2", subject: "CN=retired.example.com", status: "revoked", fingerprint: "fp2" },
            ],
      }),
    );
    apiMock.certificateHealth.mockResolvedValue({
      generated_at: "2026-10-03T22:00:00Z",
      inventory_path: "/api/v1/certificates",
      expiring_path: "/api/v1/certificates?expiring_before=2026-11-02T22:00:00Z",
      summary: {
        total: 2,
        active: 1,
        revoked: 1,
        superseded: 0,
        expired: 0,
        expiring_7d: 0,
        expiring_30d: 1,
        expiring_90d: 1,
        external_source_count: 0,
        imported_count: 0,
        discovered_count: 0,
        unknown_expiry_count: 0,
        health: "warning",
      },
      expiry_buckets: [],
      source_breakdown: [],
      expiring: [],
    });
    const user = userEvent.setup();
    renderCerts();

    expect(await screen.findByText("retired.example.com")).toBeInTheDocument();
    await user.click(await screen.findByRole("link", { name: /^Expiring ≤30d 1/ }));
    await waitFor(() => expect(apiMock.certificatePage).toHaveBeenLastCalledWith(expect.objectContaining({ expiringBefore: expect.any(String) })));
    expect(screen.queryByText("retired.example.com")).not.toBeInTheDocument();
    expect(screen.getAllByText("active.example.com").length).toBeGreaterThan(0);
  });

  it("renders expiry bands and revoked metadata from served certificate fields", async () => {
    const user = userEvent.setup();
    const soon = new Date(Date.now() + 3 * 24 * 60 * 60 * 1000).toISOString();
    const revokedAt = "2026-06-19T12:00:00Z";
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "c1",
          subject: "CN=revoked.example.com",
          issuer: "CN=CA",
          not_after: soon,
          status: "revoked",
          revoked_at: revokedAt,
          revocation_reason: "keyCompromise",
          fingerprint: "fp1",
        },
      ],
    });
    apiMock.getCertificate.mockResolvedValue({
      id: "c1",
      subject: "CN=revoked.example.com",
      issuer: "CN=CA",
      not_after: soon,
      status: "revoked",
      revoked_at: revokedAt,
      revocation_reason: "keyCompromise",
      fingerprint: "fp1",
    });

    renderCerts();

    // Revocation outranks an expiry warning in the calm default table. The exact
    // time and reason stay one click away in the detail evidence.
    expect(await screen.findByText("revoked")).toBeInTheDocument();
    expect(screen.queryByText("<7d critical")).not.toBeInTheDocument();
    expect(screen.queryByText("keyCompromise")).not.toBeInTheDocument();
    expect(screen.queryByText(/^active$/i)).not.toBeInTheDocument();

    const revokedRow = screen.getByText("revoked.example.com").closest("tr");
    expect(revokedRow).not.toBeNull();
    await user.click(within(revokedRow!).getByRole("button", { name: /view|review/i }));

    const dialog = await screen.findByRole("dialog", { name: /certificate details/i });
    expect(within(dialog).getByText("Revoked at")).toBeInTheDocument();
    expect(within(dialog).getByText("Revocation reason")).toBeInTheDocument();
    expect(within(dialog).getByText("keyCompromise")).toBeInTheDocument();
    // Dates render through the central Intl policy (medium, UTC) — not ad-hoc toLocale*.
    expect(within(dialog).getByText("Jun 19, 2026")).toBeInTheDocument();
  });

  it("opens a served detail panel with SANs, fingerprint, issuer, and owner link", async () => {
    const state = renderHook(auth.useAuth).result.current;
    const session = vi.spyOn(auth, "useAuth").mockReturnValue({
      ...state,
      user: { tenant_id: "tenant-1", subject: "inventory-reader", permissions: ["certs:read", "owners:read"] },
    });
    onTestFinished(() => session.mockRestore());
    apiMock.certificatePage.mockResolvedValue({
      items: [{ id: "c1", subject: "CN=api.example.com", issuer: "CN=CA", status: "active", fingerprint: "fp-list" }],
    });
    apiMock.getCertificate.mockResolvedValue({
      id: "c1",
      tenant_id: "tenant-1",
      subject: "CN=api.example.com",
      sans: ["api.example.com", "10.0.0.10"],
      issuer: "CN=Issuing CA",
      key_algorithm: "ECDSA-P256",
      serial: "01",
      fingerprint: "sha256:detail",
      not_before: "2026-06-01T00:00:00Z",
      not_after: "2026-09-01T00:00:00Z",
      source: "agent",
      deployment_location: "cluster-a/api",
      owner_id: "owner-1",
      status: "active",
    });
    const user = userEvent.setup();
    renderCerts();

    const certificateRow = (await screen.findByText("api.example.com")).closest("tr");
    expect(certificateRow).not.toBeNull();
    await user.click(within(certificateRow!).getByRole("button", { name: /view|review/i }));

    expect(apiMock.getCertificate).toHaveBeenCalledWith("c1");
    const dialog = await screen.findByRole("dialog", { name: /certificate details/i });
    expect(dialog).toHaveTextContent("api.example.com");
    expect(dialog).toHaveTextContent("sha256:detail");
    expect(dialog).toHaveTextContent("CN=Issuing CA");
    expect(screen.getByRole("link", { name: "owner-1" })).toHaveAttribute("href", "/owners?owner=owner-1");
    // U1 replaced the "certificate chain coming soon" placeholder with a real renewal-history section.
    expect(dialog).toHaveTextContent("Renewal history");
    expect(dialog).toHaveTextContent("Credential activity timeline");
    expect(dialog).toHaveTextContent(/projected connector and rotation evidence/i);
    expect(dialog).toHaveTextContent("Connector delivery");
    // A discovered certificate without a retained identity link cannot prove
    // absence of lifecycle work; preserve that distinction from an empty read.
    expect(dialog).toHaveTextContent("No managed identity is linked to this certificate, so its lifecycle evidence cannot be correlated.");
    expect(dialog).not.toHaveTextContent("no connector delivery receipt yet");
    expect(dialog).toHaveTextContent("Rotation run");
    expect(dialog).not.toHaveTextContent("no lifecycle rotation run yet");
  });

  it("ingests a PEM through the served mutation and refreshes the server-filtered inventory", async () => {
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    const ingested = {
      id: "c-new",
      tenant_id: "tenant-1",
      subject: "CN=new.example.com",
      issuer: "CN=CA",
      fingerprint: "fp-new",
      status: "active",
    };
    apiMock.ingestCertificate.mockImplementation(async () => {
      apiMock.certificatePage.mockResolvedValue({ items: [ingested] });
      return ingested;
    });
    const user = userEvent.setup();
    renderCerts();

    await user.click(screen.getByRole("button", { name: /add certificate/i }));
    // The ingest flow is a wizard: paste → assign ownership → review & ingest.
    await user.type(screen.getByLabelText(/certificate pem/i), "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----");
    await user.click(screen.getByRole("button", { name: /next: assign ownership/i }));
    await user.type(screen.getByLabelText(/owner id/i), "owner-1");
    await user.type(screen.getByLabelText(/deployment location/i), "cluster-a/api");
    await user.click(screen.getByRole("button", { name: /next: review/i }));
    await user.click(screen.getByRole("button", { name: /ingest certificate/i }));

    await waitFor(() =>
      expect(apiMock.ingestCertificate).toHaveBeenCalledWith({
        pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
        owner_id: "owner-1",
        source: "manual-ui",
        deployment_location: "cluster-a/api",
      }),
    );
    expect(await screen.findByText("new.example.com")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(/ingested CN=new.example.com/i);
    expect(screen.getByRole("status")).toHaveTextContent(/no owner confirmed/i);
    expect(screen.getByRole("status")).not.toHaveTextContent("owner-1");
    expect(screen.queryByRole("button", { name: /ingest certificate/i })).not.toBeInTheDocument();
  });

  it.each([
    ["owner-1", false],
    ["owner-2", true],
  ] as const)("shows the saved owner %s on a receipt and starts the next import clean", async (saved, changed) => {
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    apiMock.ingestCertificate.mockResolvedValue({
      id: "c-saved",
      subject: "CN=assigned.example.com",
      owner_id: saved,
      fingerprint: "fp-saved",
    });
    const user = userEvent.setup();
    renderCerts();
    const add = () => screen.getByRole("button", { name: /add certificate/i });
    await user.click(add());
    await user.type(screen.getByLabelText(/certificate pem/i), "public-leaf");
    await user.click(screen.getByRole("button", { name: /next: assign ownership/i }));
    await user.type(screen.getByLabelText(/owner id/i), "owner-1");
    await user.type(screen.getByLabelText(/deployment location/i), "cluster-a/api");
    fireEvent.submit(screen.getByRole("form", { name: /add certificate/i }));
    expect(apiMock.ingestCertificate).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: /next: review/i }));
    await user.click(screen.getByRole("button", { name: /ingest certificate/i }));
    const receipt = await screen.findByRole("status");
    expect(receipt).toHaveTextContent("CN=assigned.example.com");
    expect(receipt).toHaveTextContent(saved);
    expect(receipt).toHaveTextContent("fp-saved");
    if (changed) {
      expect(receipt).toHaveTextContent(/different owner/i);
      expect(receipt).not.toHaveTextContent("owner-1");
    } else {
      expect(receipt).not.toHaveTextContent(/different owner/i);
    }
    expect(screen.queryByText(/no owner \(assign later\)/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /ingest certificate/i })).not.toBeInTheDocument();
    await user.click(add());
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    expect(screen.getByLabelText(/certificate pem/i)).toHaveValue("");
    await user.type(screen.getByLabelText(/certificate pem/i), "another-leaf");
    await user.click(screen.getByRole("button", { name: /next: assign ownership/i }));
    expect(screen.getByLabelText(/owner id/i)).toHaveValue("");
    expect(screen.getByLabelText(/deployment location/i)).toHaveValue("");
    expect(apiMock.ingestCertificate).toHaveBeenCalledTimes(1);
  });

  it("queues Certificate Transparency precert and certificate submission from the served console", async () => {
    apiMock.certificatePage.mockResolvedValue({
      items: [{ id: "c1", subject: "CN=ct-submit.example.com", issuer: "CN=CA", status: "active", fingerprint: "fp1" }],
    });
    apiMock.submitCertificateTransparency.mockResolvedValue({
      capability: "CAP-REV-06",
      queued: 2,
      logs: [
        {
          log_url: "https://ct.example.com",
          precertificate_queued: true,
          certificate_queued: true,
          precertificate_submission_id: "11111111-1111-1111-1111-111111111111",
          certificate_submission_id: "22222222-2222-2222-2222-222222222222",
        },
      ],
    });
    const user = userEvent.setup();
    const certPEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    const precertPEM = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----";
    renderCerts();

    // CT submission opens as a dialog from the Revocation & CT workspace tab.
    await user.click(await screen.findByRole("tab", { name: "Revocation & CT" }));
    await user.click(screen.getByRole("button", { name: "Submit to CT" }));
    expect(await screen.findByRole("heading", { name: "Certificate Transparency" })).toBeInTheDocument();
    await user.type(screen.getByLabelText("Certificate PEM"), certPEM);
    await user.type(screen.getByLabelText("Precertificate PEM"), precertPEM);
    await user.type(screen.getByLabelText("CT logs"), "https://ct.example.com");
    await user.click(screen.getByRole("button", { name: /queue ct submission/i }));

    await waitFor(() =>
      expect(apiMock.submitCertificateTransparency).toHaveBeenCalledWith({
        certificate_pem: certPEM,
        precertificate_pem: precertPEM,
        chain_pem: [],
        logs: ["https://ct.example.com"],
        allow_private_endpoint: undefined,
      }),
    );
    expect(await screen.findByText("CAP-REV-06 queued 2")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("1 log target accepted.");
  });

  it("sends a CT log's public key named after its URL and shows the note for a log without one", async () => {
    apiMock.certificatePage.mockResolvedValue({
      items: [{ id: "c1", subject: "CN=ct-keyed.example.com", issuer: "CN=CA", status: "active", fingerprint: "fp1" }],
    });
    apiMock.submitCertificateTransparency.mockResolvedValue({
      capability: "CAP-REV-06",
      queued: 2,
      logs: [
        { log_url: "https://ct.example.com/keyed", precertificate_queued: false, certificate_queued: true },
        { log_url: "https://ct.example.com/plain", precertificate_queued: false, certificate_queued: true },
      ],
      residuals: [
        {
          code: "ct-log-key-not-named",
          detail: "No public key was named for https://ct.example.com/plain; trstctl keeps those logs' SCTs unverified and does not check their inclusion.",
        },
      ],
    });
    const user = userEvent.setup();
    const certPEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    renderCerts();

    await user.click(await screen.findByRole("tab", { name: "Revocation & CT" }));
    await user.click(screen.getByRole("button", { name: "Submit to CT" }));
    await user.type(screen.getByLabelText("Certificate PEM"), certPEM);
    expect(screen.getByLabelText("CT logs")).toHaveAccessibleDescription(/Add the log's base64 public key after its URL/);
    await user.type(screen.getByLabelText("CT logs"), "https://ct.example.com/keyed MFkwEwYHKoZI{Enter}https://ct.example.com/plain");
    await user.click(screen.getByRole("button", { name: /queue ct submission/i }));

    await waitFor(() =>
      expect(apiMock.submitCertificateTransparency).toHaveBeenCalledWith({
        certificate_pem: certPEM,
        precertificate_pem: undefined,
        chain_pem: [],
        logs: ["https://ct.example.com/keyed", "https://ct.example.com/plain"],
        log_public_keys: { "https://ct.example.com/keyed": "MFkwEwYHKoZI" },
        allow_private_endpoint: undefined,
      }),
    );
    expect(await screen.findByText(/No public key was named for https:\/\/ct\.example\.com\/plain/)).toBeInTheDocument();
  });

  it("surfaces problem+json detail when ingest rejects invalid PEM", async () => {
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    apiMock.ingestCertificate.mockRejectedValue(new ApiError(422, JSON.stringify({ detail: "could not parse certificate: bad PEM" })));
    const user = userEvent.setup();
    renderCerts();

    await user.click(screen.getByRole("button", { name: /add certificate/i }));
    await user.type(screen.getByLabelText(/certificate pem/i), "not a certificate");
    await user.click(screen.getByRole("button", { name: /next: assign ownership/i }));
    await user.click(screen.getByRole("button", { name: /next: review/i }));
    await user.click(screen.getByRole("button", { name: /ingest certificate/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/could not parse certificate/i);
  });
});
