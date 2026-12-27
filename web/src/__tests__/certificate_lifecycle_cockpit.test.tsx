import { asServed } from "@/test/asServed";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import * as auth from "@/auth/AuthProvider";
import userEvent from "@testing-library/user-event";
import { act, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { axe } from "vitest-axe";
import { ToastProvider } from "@/components/ToastProvider";
import { Certificates } from "@/pages/Certificates";
import { IntlProvider } from "@/i18n/I18nProvider";
import { ApiError } from "@/lib/api";
import { repeatedRegionNames } from "./support/regions";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    certificatePage: vi.fn(),
    getCertificate: vi.fn(),
    getCertificateByFingerprint: vi.fn(),
    recoverCertificateDER: vi.fn(),
    certificateKeyAttestation: vi.fn(),
    certificateHealth: vi.fn(),
    crlDistributions: vi.fn(),
    revocationHealth: vi.fn(),
    rogueCertificates: vi.fn(),
    risk: vi.fn(),
    rotationRuns: vi.fn(),
    connectorDeliveries: vi.fn(),
    owners: vi.fn(),
    owner: vi.fn(),
    ingestCertificate: vi.fn(),
    identities: vi.fn(),
    notifications: vi.fn(),
    notificationChannels: vi.fn(),
    notificationRoutingPolicies: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: apiMock };
});

// The tickets of a certificate have their own request and their own test.
vi.mock("@/lib/heldActionsApi", async (original) => ({
  ...(await original<typeof import("@/lib/heldActionsApi")>()),
  listTickets: vi.fn().mockResolvedValue({ items: [] }),
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

function signInWithDirectory(options: { retryRenewal?: boolean; requestCertificate?: boolean } = {}) {
  const state = renderHook(auth.useAuth).result.current;
  const permissions = [
    "certs:read",
    "certs:write",
    "owners:read",
    "owners:write",
    "identities:read",
    "notifications:read",
    "connectors:read",
    "lifecycle:read",
    "graph:read",
    "incidents:read",
    "certs:issue",
  ];
  if (options.requestCertificate) permissions.push("certs:request");
  if (options.retryRenewal) permissions.push("identities:write");
  const session = vi.spyOn(auth, "useAuth").mockReturnValue({
    ...state,
    user: { tenant_id: "tenant-1", subject: "inventory-operator", permissions },
  });
  onTestFinished(() => session.mockRestore());
}

function renderPage(timeZone = "UTC") {
  return render(
    <MemoryRouter>
      <ToastProvider>
        <IntlProvider initialLocale="en-US" initialTimeZone={timeZone}>
          <Certificates />
        </IntlProvider>
      </ToastProvider>
    </MemoryRouter>,
  );
}

function prepareCertificateEvidence(overrides: { identity_ids?: string[]; fingerprint?: string } = {}) {
  const certificate = {
    id: "history-leaf",
    tenant_id: "tenant-1",
    subject: "CN=history.example.test",
    fingerprint: "history-fingerprint",
    status: "superseded",
    identity_ids: ["history-a"],
    not_after: "2026-08-30T12:00:00Z",
    ...overrides,
  };
  apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
  apiMock.getCertificate.mockResolvedValue(certificate);
  apiMock.identities.mockResolvedValue([{ id: "same-name-decoy", kind: "x509_certificate", name: "history.example.test", status: "deployed" }]);
  apiMock.connectorDeliveries.mockResolvedValue({ items: [] });
  apiMock.rotationRuns.mockResolvedValue({ items: [] });
  return {
    id: "history-delivery",
    tenant_id: "tenant-1",
    identity_id: "history-a",
    destination: "connector.deploy",
    connector: "nginx",
    target: "history-target",
    fingerprint: "history-fingerprint",
    status: "delivered",
    attempts: 4,
    outbox_id: 42,
    idempotency_key: "renew:history",
    detail: "Historical target readback",
    created_at: "2026-08-24T10:00:00Z",
    updated_at: "2026-08-24T10:00:01Z",
  };
}

async function openCertificateEvidence() {
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Review" }));
  return screen.findByRole("dialog", { name: "Certificate details" });
}

/** The reads of the inventory table; the action queue has its own. */
const inventoryReads = () => apiMock.certificatePage.mock.calls.filter(([options]) => !(options as { needsAction?: boolean } | undefined)?.needsAction);

describe("Certificate Lifecycle cockpit", () => {
  it("shows the full SHA-256 fingerprint and serial in Review without hover or clipboard access", async () => {
    const fingerprint = "0123456789abcdef".repeat(4);
    const serial = "0000aabbccddeeff0123456789abcdef";
    prepareCertificateEvidence({ fingerprint });
    apiMock.getCertificate.mockResolvedValue({
      id: "history-leaf",
      tenant_id: "tenant-1",
      subject: "CN=history.example.test",
      status: "superseded",
      serial,
      fingerprint,
    });
    const drawer = within(await openCertificateEvidence());
    expect(await drawer.findByRole("button", { name: "Copy fingerprint" })).toBeEnabled();
    expect(drawer.getByText(fingerprint)).toBeVisible();
    expect(drawer.getByText(serial)).toBeVisible();
    expect(drawer.getByRole("button", { name: "Copy serial number" })).toBeEnabled();
  });

  it("downloads the selected historical chain and refuses a different serial on a later read", async () => {
    prepareCertificateEvidence();
    const detail = {
      id: "history-leaf",
      tenant_id: "tenant-1",
      subject: "CN=history.example.test",
      serial: "17",
      fingerprint: "history-fingerprint",
      status: "superseded",
      public_chain_state: "chain",
    };
    const pem = "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nZGVm\n-----END CERTIFICATE-----\n";
    let selectedSerial = detail.serial;
    apiMock.getCertificate.mockImplementation(async (_id, options) =>
      options?.includePublicChain ? { ...detail, serial: selectedSerial, certificate_pem: pem } : detail,
    );
    const createObjectURL = vi.fn((blob: Blob) => {
      expect(blob.type).toBe("application/pem-certificate-chain");
      return "blob:public-chain";
    });
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    try {
      const drawer = await openCertificateEvidence();
      const download = await within(drawer).findByRole("button", { name: "Download public chain (.pem)" });
      expect(createObjectURL).not.toHaveBeenCalled();
      fireEvent.click(download);
      await vi.waitFor(() => expect(click).toHaveBeenCalledTimes(1));
      expect(apiMock.getCertificate).toHaveBeenCalledWith("history-leaf", { includePublicChain: true, signal: expect.any(AbortSignal) });
      expect(click.mock.contexts[0]).toMatchObject({ download: "certificate-history-leaf-chain.pem" });
      const content = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(reader.error);
        reader.readAsText(createObjectURL.mock.calls[0][0]);
      });
      expect(content).toBe(pem);
      expect(revokeObjectURL).toHaveBeenCalledWith("blob:public-chain");
      selectedSerial = "18";
      fireEvent.click(download);
      expect(await within(drawer).findByRole("alert")).toHaveTextContent("Could not download this exact certificate");
      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(click).toHaveBeenCalledTimes(1);
    } finally {
      click.mockRestore();
    }
  });

  it.each([
    ["leaf_only", "Only this public certificate was saved", true],
    ["unavailable", "No verified issuance copy is available", false],
    ["inconsistent", "The saved certificate could not be verified", false],
  ] as const)("explains %s without promising the issuer chain", async (state, message, hasLeaf) => {
    prepareCertificateEvidence();
    apiMock.getCertificate.mockResolvedValue({
      tenant_id: "tenant-1",
      id: "history-leaf",
      subject: "CN=history.example.test",
      fingerprint: "history-fingerprint",
      serial: "17",
      public_chain_state: state,
    });
    const drawer = await openCertificateEvidence();
    expect(await within(drawer).findByText(message, { exact: false })).toBeInTheDocument();
    expect(within(drawer).queryByRole("button", { name: "Download public chain (.pem)" })).not.toBeInTheDocument();
    expect(Boolean(within(drawer).queryByRole("button", { name: "Download certificate (.pem)" }))).toBe(hasLeaf);
  });

  it.each([
    { overrides: { identity_ids: [] }, notice: "No managed identity is linked to this certificate, so its lifecycle evidence cannot be correlated." },
    { overrides: { fingerprint: "" }, notice: "This certificate has no fingerprint available to correlate lifecycle evidence." },
  ])("keeps missing correlation distinct from an empty history: $notice", async ({ overrides, notice }) => {
    prepareCertificateEvidence(overrides);
    const drawer = await openCertificateEvidence();
    expect((await within(drawer).findAllByText(notice)).length).toBeGreaterThan(0);
    expect(within(drawer).queryByText("no connector delivery receipt yet")).not.toBeInTheDocument();
    // The cockpit may read tenant totals. No scoped lifecycle read may guess
    // the same-name identity or use a link without an exact fingerprint.
    expect(apiMock.connectorDeliveries.mock.calls.some(([options]) => options?.identityId)).toBe(false);
    expect(apiMock.rotationRuns.mock.calls.some(([options]) => options?.identityId)).toBe(false);
  });

  it("lets the operator choose each actual linked identity without mixing delivery proof", async () => {
    const receipt = prepareCertificateEvidence({ identity_ids: ["history-a", "history-b", "history-a"] });
    apiMock.connectorDeliveries.mockImplementation(async (options?: { identityId?: string }) => ({
      items: options?.identityId ? [{ ...receipt, identity_id: options.identityId, id: `delivery-${options.identityId}`, target: options.identityId }] : [],
    }));
    const drawer = await openCertificateEvidence();
    const selector = await within(drawer).findByRole("combobox", { name: "Lifecycle identity" });
    expect(within(selector).getAllByRole("option")).toHaveLength(2);
    expect(await within(drawer).findByText("delivered nginx/history-a after 4 attempts")).toBeInTheDocument();
    fireEvent.change(selector, { target: { value: "history-b" } });
    expect(await within(drawer).findByText("delivered nginx/history-b after 4 attempts")).toBeInTheDocument();
    expect(within(drawer).queryByText("delivered nginx/history-a after 4 attempts")).not.toBeInTheDocument();
    expect(within(drawer).getByRole("link", { name: "Open selected identity" })).toHaveAttribute("href", "/identities?identity=history-b");
    expect(apiMock.connectorDeliveries.mock.calls.some(([options]) => options?.identityId === "same-name-decoy")).toBe(false);
  });

  it("loads older certificate evidence from page two without treating partial history as absence", async () => {
    const receipt = prepareCertificateEvidence();
    apiMock.connectorDeliveries.mockImplementation(async (options?: { identityId?: string; cursor?: string }) => {
      if (!options?.identityId) return { items: [] };
      if (options.cursor === "older-history") return { items: [receipt] };
      return { items: [{ ...receipt, id: "newer-leaf-delivery", fingerprint: "newer-leaf", detail: "Newer leaf only" }], next_cursor: "older-history" };
    });
    const drawer = await openCertificateEvidence();
    const more = await within(drawer).findByRole("button", { name: "Load more delivery records" });
    expect(within(drawer).queryByText("no connector delivery receipt yet")).not.toBeInTheDocument();
    expect(within(drawer).queryByText("Historical target readback")).not.toBeInTheDocument();
    fireEvent.click(more);
    expect(await within(drawer).findByText("Historical target readback")).toBeInTheDocument();
    expect(within(drawer).queryByText("Newer leaf only")).not.toBeInTheDocument();
    expect(apiMock.connectorDeliveries).toHaveBeenCalledWith({ identityId: "history-a", limit: 50, cursor: "older-history" });
  });

  it("reports an unavailable certificate history and recovers through its explicit retry", async () => {
    const receipt = prepareCertificateEvidence();
    let unavailable = true;
    apiMock.connectorDeliveries.mockImplementation(async (options?: { identityId?: string }) => {
      if (!options?.identityId) return { items: [] };
      if (unavailable) throw new Error("history dependency unavailable");
      return { items: [receipt] };
    });
    const drawer = await openCertificateEvidence();
    const retry = await within(drawer).findByRole("button", { name: "Retry delivery history" });
    expect(within(drawer).queryByText("no connector delivery receipt yet")).not.toBeInTheDocument();
    expect(within(drawer).queryByText("Historical target readback")).not.toBeInTheDocument();
    unavailable = false;
    fireEvent.click(retry);
    expect(await within(drawer).findByText("Historical target readback")).toBeInTheDocument();
    expect(within(drawer).queryByRole("button", { name: "Retry delivery history" })).not.toBeInTheDocument();
  });

  it("hides previously loaded certificate proof when history access is revoked and stops automatic reads", async () => {
    const receipt = prepareCertificateEvidence();
    let denied = false;
    apiMock.connectorDeliveries.mockImplementation(async (options?: { identityId?: string }) => {
      if (!options?.identityId) return { items: [] };
      if (denied) throw new ApiError(403, '{"detail":"Certificate history access removed"}');
      return { items: [receipt] };
    });
    const drawer = await openCertificateEvidence();
    expect(await within(drawer).findByText("Historical target readback")).toBeInTheDocument();
    denied = true;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_500);
    });
    const retry = await within(drawer).findByRole("button", { name: "Retry delivery history" });
    expect(within(drawer).queryByText("Historical target readback")).not.toBeInTheDocument();
    expect(within(drawer).queryByText("delivered nginx/history-target after 4 attempts")).not.toBeInTheDocument();
    expect(within(drawer).queryByText("no connector delivery receipt yet")).not.toBeInTheDocument();
    const scopedReads = () => apiMock.connectorDeliveries.mock.calls.filter(([options]) => options?.identityId === "history-a").length;
    const stoppedAt = scopedReads();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_500);
    });
    expect(scopedReads()).toBe(stoppedAt);
    denied = false;
    fireEvent.click(retry);
    expect(await within(drawer).findByText("Historical target readback")).toBeInTheDocument();
    expect(scopedReads()).toBeGreaterThan(stoppedAt);
  });

  it("rejects a receipt response for another identity even if its fingerprint matches", async () => {
    const receipt = prepareCertificateEvidence();
    apiMock.connectorDeliveries.mockImplementation(async (options?: { identityId?: string }) => ({
      items: options?.identityId ? [{ ...receipt, identity_id: "unrelated-identity", detail: "Wrong identity proof" }] : [],
    }));
    const drawer = await openCertificateEvidence();
    expect(await within(drawer).findByRole("button", { name: "Retry delivery history" })).toBeInTheDocument();
    expect(within(drawer).queryByText("Wrong identity proof")).not.toBeInTheDocument();
    expect(within(drawer).queryByText("no connector delivery receipt yet")).not.toBeInTheDocument();
  });

  it("renders the selected certificate's real delivery and verification evidence in its drawer", async () => {
    const certificate = {
      id: "selected-leaf",
      tenant_id: "tenant-1",
      subject: "CN=nginx.example.test",
      fingerprint: "selected-fingerprint",
      status: "superseded",
      identity_ids: ["selected-identity"],
      not_after: "2026-08-30T12:00:00Z",
    };
    const receipt = {
      id: "selected-delivery",
      tenant_id: "tenant-1",
      identity_id: "selected-identity",
      destination: "connector.deploy",
      connector: "nginx",
      target: "managed-nginx",
      fingerprint: "selected-fingerprint",
      status: "delivered",
      attempts: 3,
      outbox_id: 42,
      idempotency_key: "renew:selected",
      created_at: "2026-08-24T10:00:00Z",
      updated_at: "2026-08-24T10:00:01Z",
      rollback_ref: "restore selected predecessor",
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    apiMock.identities.mockResolvedValue([{ id: "selected-identity", kind: "x509_certificate", name: "nginx.example.test", status: "deployed" }]);
    apiMock.connectorDeliveries.mockResolvedValue({
      items: [
        {
          ...receipt,
          id: "newer-delivery",
          fingerprint: "newer-fingerprint",
          attempts: 1,
          updated_at: "2026-08-24T11:00:00Z",
          idempotency_key: "renew:newer",
          rollback_ref: "newer-only rollback",
        },
        {
          ...receipt,
          id: "selected-observation",
          outbox_id: undefined,
          status: "verified",
          attempts: 1,
          idempotency_key: "renew:selected:verified",
          updated_at: "2026-08-24T10:00:02Z",
          detail: "Selected leaf served by NGINX",
          rollback_ref: "",
        },
        receipt,
      ],
    });
    apiMock.rotationRuns.mockResolvedValue({
      items: [
        {
          id: "selected-rotation",
          tenant_id: "tenant-1",
          identity_id: "selected-identity",
          successor_fingerprint: "selected-fingerprint",
          status: "succeeded",
          trigger: "scheduler",
          idempotency_key: "selected-run",
          created_at: "2026-08-24T10:00:00Z",
          updated_at: "2026-08-24T10:00:03Z",
        },
      ],
    });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    const drawer = await screen.findByRole("dialog", { name: "Certificate details" });
    const timeline = await within(drawer).findByRole("region", { name: "Credential activity timeline" });
    expect(await within(timeline).findByText("delivered nginx/managed-nginx after 3 attempts")).toBeInTheDocument();
    expect(within(timeline).getByText("Selected leaf served by NGINX")).toBeInTheDocument();
    expect(within(timeline).getByText("restore selected predecessor")).toBeInTheDocument();
    expect(within(timeline).queryByText("newer-only rollback")).not.toBeInTheDocument();
    expect(within(timeline).queryByText("no connector delivery receipt yet")).not.toBeInTheDocument();
  });

  it("links to the exact backend review even outside the expiry queue", async () => {
    const certificate = {
      id: "long-lived",
      tenant_id: "tenant-1",
      subject: "CN=jobs.example.test",
      owner_id: "team-platform",
      fingerprint: "jobs-leaf",
      status: "active",
      not_after: "2027-08-30T12:00:00Z",
      identity_ids: ["jobs"],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    apiMock.identities.mockResolvedValue([{ id: "jobs", kind: "x509_certificate", name: "jobs.example.test", owner_id: "team-platform", status: "deployed" }]);
    const state = renderHook(auth.useAuth).result.current;
    const session = vi
      .spyOn(auth, "useAuth")
      .mockReturnValue({ ...state, user: { tenant_id: "tenant-1", subject: "operator", permissions: ["certs:read", "identities:read", "connectors:read"] } });
    try {
      renderPage();
      fireEvent.click(await screen.findByRole("button", { name: "View" }));
      const drawer = within(await screen.findByRole("dialog", { name: "Certificate details" }));
      expect(await drawer.findByRole("link", { name: "Backend verification" })).toHaveAttribute("href", "/identities?identity=jobs#backend-verification");
      expect(drawer.getByRole("button", { name: /Renew jobs.example.test/ })).toBeInTheDocument();
      expect(drawer.getByRole("button", { name: /Renew jobs.example.test/ })).toBeDisabled();
      expect(drawer.getByRole("button", { name: /Renew jobs.example.test/ })).toHaveAccessibleDescription(/identities:write/);
    } finally {
      session.mockRestore();
    }
  });

  it("names the owner in the Team column and never prints the owner's ID", async () => {
    const ownerID = "6f1c2b7e-3a44-4c0e-9d51-0a1b2c3d4e5f";
    const certificate = {
      id: "named-owner",
      tenant_id: "tenant-1",
      subject: "CN=jobs.example.test",
      owner_id: ownerID,
      fingerprint: "jobs-leaf",
      status: "active",
      not_after: "2027-08-30T12:00:00Z",
      identity_ids: ["jobs"],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.owners.mockResolvedValue([]);
    const state = renderHook(auth.useAuth).result.current;
    const session = vi
      .spyOn(auth, "useAuth")
      .mockReturnValue({ ...state, user: { tenant_id: "tenant-1", subject: "operator", permissions: ["certs:read", "owners:read"] } });
    try {
      renderPage();
      await screen.findAllByText("jobs.example.test");
      await waitFor(() => expect(apiMock.owners).toHaveBeenCalled());
      expect(screen.queryByText(ownerID)).not.toBeInTheDocument();
      expect(await screen.findByText("Owner record unavailable")).toBeInTheDocument();
    } finally {
      session.mockRestore();
    }
  });

  it("explains why a fresh thirty-day certificate is already in the renewal window", async () => {
    const fresh = {
      id: "new-short-lived",
      tenant_id: "tenant-1",
      subject: "CN=short.example",
      owner_id: "team-platform",
      fingerprint: "short-leaf",
      status: "active",
      not_before: "2026-08-24T11:59:58Z",
      not_after: "2026-09-23T11:59:58Z",
    };
    apiMock.certificatePage.mockResolvedValue({ items: [fresh] });
    renderPage();
    const queue = await screen.findByRole("table", { name: "Certificate action queue" });
    expect(repeatedRegionNames(document.body)).toEqual([]);
    expect(await within(queue).findByText(/short.example/)).toBeVisible();
    expect(within(queue).getByText(/Expires within 30 days/)).toBeVisible();
    expect(screen.getByText(/^1 certificate needs action[.]/)).toBeVisible();
    expect(screen.getByText(/The reminder appears when fewer than 30 days remain/)).toBeVisible();
  });

  it("routes a newly issued certificate to its exact identity and exposes revocation without offering renewal", async () => {
    const certificate = {
      id: "fresh-leaf",
      tenant_id: "tenant-1",
      subject: "CN=fresh.example",
      owner_id: "team-platform",
      fingerprint: "fresh-fp",
      status: "active",
      not_after: "2026-08-30T12:00:00Z",
      identity_ids: ["fresh-identity"],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    apiMock.identities.mockResolvedValue([
      { id: "wrong-identity", kind: "x509_certificate", name: "fresh.example", owner_id: "team-platform", status: "deployed" },
      { id: "fresh-identity", kind: "x509_certificate", name: "fresh.example", owner_id: "team-platform", status: "issued" },
    ]);
    renderPage();
    const queue = await screen.findByRole("table", { name: "Certificate action queue" });
    expect(await within(queue).findByRole("link", { name: "Review identity lifecycle" })).toHaveAttribute("href", "/identities?identity=fresh-identity");
    expect(within(queue).queryByRole("link", { name: "Start renewal" })).not.toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(await within(detail).findByRole("link", { name: "Review identity lifecycle" })).toHaveAttribute("href", "/identities?identity=fresh-identity");
    expect(within(detail).queryByRole("button", { name: /Renew/ })).not.toBeInTheDocument();
    expect(within(detail).getByRole("link", { name: "Start incident response" })).toHaveAttribute("href", "/incidents?identity=fresh-identity");
    expect(within(detail).getByRole("link", { name: "View in credential graph" })).toHaveAttribute("href", "/graph?node=cert%3Afresh-leaf");
    expect(within(detail).getByRole("link", { name: "Review revocation" })).toHaveAttribute("href", "/certificates?tab=crlct&certificate_id=fresh-leaf");
    fireEvent.click(within(detail).getByRole("link", { name: "Review revocation" }));
    const center = await screen.findByRole("region", { name: "Revocation center" });
    expect(await within(center).findByRole("combobox", { name: "Managed certificate" })).toHaveValue("certificate:fresh-leaf");
    expect(screen.getByRole("tab", { name: "Revocation & CT" })).toHaveAttribute("aria-selected", "true");
  });
  it("distinguishes a zero-count signed list from local revocations until Refresh reads a later list", async () => {
    const first = {
      tenant_id: "tenant-1",
      ca_id: "issuer-1",
      full_number: 1,
      full_url: "/crl/tenant-1",
      revoked_count: 0,
      shard_count: 1,
      shards: [],
      this_update: "2026-08-24T11:59:07Z",
      next_update: "2026-08-25T11:59:07Z",
    };
    apiMock.crlDistributions.mockResolvedValue({ items: [first] });
    renderPage();
    fireEvent.click(await screen.findByRole("tab", { name: "Revocation & CT" }));
    const panel = await screen.findByRole("region", { name: "CRL distribution" });
    expect(await within(panel).findByRole("link", { name: "#1" })).toHaveAttribute("href", first.full_url);
    expect(panel).toHaveTextContent("Counts come from each CA’s last published full CRL. A newer local revocation may still be missing.");
    expect(panel).toHaveTextContent("Use Refresh to check for a later list.");
    expect(panel).toHaveTextContent("Revoked serials on this list");
    expect(within(panel).getByText("0", { selector: "dd" })).toBeInTheDocument();
    expect(panel).toHaveTextContent("Signed list time (thisUpdate)");
    expect(panel).toHaveTextContent("Next update due (nextUpdate)");
    const [issued, due] = within(panel).getAllByRole("time");
    expect(issued).toHaveAttribute("datetime", first.this_update);
    expect(issued).toHaveTextContent(/11:59:07.*UTC/);
    expect(due).toHaveAttribute("datetime", first.next_update);
    const refresh = screen.getByRole("button", { name: "Refresh" });
    expect(refresh).toHaveAccessibleDescription("Refresh reads published lists and relay reports. It does not publish a list or test a client.");
    const second = { ...first, full_number: 2, revoked_count: 1, this_update: "2026-08-24T11:59:55Z" };
    apiMock.crlDistributions.mockResolvedValue({ items: [second] });
    fireEvent.click(refresh);
    expect(await screen.findByRole("link", { name: "#2" })).toHaveAttribute("href", first.full_url);
    const updated = within(screen.getByRole("region", { name: "CRL distribution" }));
    expect(updated.queryByRole("link", { name: "#1" })).not.toBeInTheDocument();
    expect(updated.getByText("1", { selector: "dd" })).toBeInTheDocument();
    expect(updated.getAllByRole("time")[0]).toHaveAttribute("datetime", second.this_update);
    expect(updated.getAllByRole("time")[0]).toHaveTextContent(/11:59:55.*UTC/);
  });

  it("keeps issuer counts separate and never invents an update time from a missing or malformed clock", async () => {
    const first = {
      tenant_id: "tenant-1",
      ca_id: "issuer-1",
      full_number: 1,
      full_url: "/crl/tenant-1",
      revoked_count: 0,
      shard_count: 1,
      shards: [],
      this_update: "0001-01-01T00:00:00Z",
      next_update: "unknown-issuer-time",
    };
    const other = {
      ...first,
      ca_id: "issuer-2",
      full_url: "/crl/tenant-1/authorities/issuer-2",
      revoked_count: 3,
      this_update: "2026-08-24T11:59:07Z",
      next_update: "2026-08-25T11:59:07Z",
    };
    apiMock.crlDistributions.mockResolvedValue({ items: [first, other] });
    renderPage("America/New_York");
    fireEvent.click(await screen.findByRole("tab", { name: "Revocation & CT" }));
    const panel = await screen.findByRole("region", { name: "CRL distribution" });
    const [one, two] = await within(panel).findAllByRole("listitem");
    expect(one).toHaveTextContent("issuer-1");
    expect(within(one).getByText("0", { selector: "dd" })).toBeInTheDocument();
    expect(within(one).getAllByText("Time unavailable")).toHaveLength(2);
    expect(within(one).queryByRole("time")).not.toBeInTheDocument();
    expect(one).not.toHaveTextContent(first.next_update);
    expect(two).toHaveTextContent("issuer-2");
    expect(within(two).getByText("3", { selector: "dd" })).toBeInTheDocument();
    expect(within(two).getAllByRole("time")[0]).toHaveTextContent(/7:59:07.*(EDT|GMT-4)/);
    expect(within(two).getAllByRole("time")[0]).toHaveAttribute("datetime", other.this_update);
  });

  it("observes publication that completes after the initial revocation read", async () => {
    const distribution = {
      tenant_id: "tenant-1",
      ca_id: "issuer-1",
      full_number: 2,
      full_url: "/crl/tenant-1",
      revoked_count: 1,
      shard_count: 0,
      shards: [],
      this_update: "2026-08-24T12:00:00Z",
      next_update: "2026-08-25T12:00:00Z",
    };
    apiMock.crlDistributions.mockResolvedValue({ items: [distribution] });
    renderPage();
    fireEvent.click(await screen.findByRole("tab", { name: "Revocation & CT" }));
    expect(await screen.findByText("CAs: 1; shards: 0; revoked serials: 1.")).toBeInTheDocument();
    apiMock.crlDistributions.mockResolvedValue({ items: [{ ...distribution, full_number: 3, revoked_count: 2 }] });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_500);
    });
    expect(await screen.findByText("CAs: 1; shards: 0; revoked serials: 2.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "#3" })).toHaveAttribute("href", "/crl/tenant-1");
  });

  it("hides a refused publication snapshot, stops polling, and permits explicit read recovery", async () => {
    const distribution = {
      tenant_id: "tenant-1",
      ca_id: "issuer-1",
      full_number: 2,
      full_url: "/crl/tenant-1",
      revoked_count: 1,
      shard_count: 0,
      shards: [],
      this_update: "2026-08-24T12:00:00Z",
      next_update: "2026-08-25T12:00:00Z",
    };
    apiMock.crlDistributions.mockResolvedValue({ items: [distribution] });
    renderPage();
    fireEvent.click(await screen.findByRole("tab", { name: "Revocation & CT" }));
    expect(await screen.findByText("CAs: 1; shards: 0; revoked serials: 1.")).toBeInTheDocument();
    apiMock.crlDistributions.mockRejectedValue(new ApiError(403, '{"detail":"Certificate evidence permission removed"}'));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_500);
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("No published CRL was loaded. Publication is not proven.");
    expect(screen.queryByText("CAs: 1; shards: 0; revoked serials: 1.")).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "#2" })).not.toBeInTheDocument();
    const callsAfterDenial = apiMock.crlDistributions.mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(apiMock.crlDistributions).toHaveBeenCalledTimes(callsAfterDenial);
    apiMock.crlDistributions.mockResolvedValue({ items: [{ ...distribution, full_number: 3, revoked_count: 2 }] });
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("CAs: 1; shards: 0; revoked serials: 2.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  beforeEach(() => {
    vi.clearAllMocks();
    signInWithDirectory();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.setSystemTime(new Date("2026-08-24T12:00:00Z"));
    localStorage.clear();

    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "cert-expired",
          tenant_id: "tenant-1",
          subject: "CN=checkout.prod.example",
          issuer: "CN=Production CA",
          status: "active",
          fingerprint: "fp-expired",
          not_after: "2026-08-23T12:00:00Z",
          deployment_location: "production / ingress / checkout",
          attributes: { environment: "production", team_name: "Payments" },
        },
        {
          id: "cert-renewal-failed",
          identity_ids: ["identity-api"],
          tenant_id: "tenant-1",
          subject: "CN=api.prod.example",
          issuer: "CN=Production CA",
          status: "active",
          fingerprint: "fp-api",
          not_after: "2026-08-27T12:00:00Z",
          owner_id: "team-platform",
          deployment_location: "connector.deploy",
          attributes: { team_id: "team-platform" },
        },
        {
          id: "cert-planned",
          identity_ids: ["identity-jobs"],
          tenant_id: "tenant-1",
          subject: "CN=jobs.stage.example",
          issuer: "CN=Issuing CA",
          status: "active",
          fingerprint: "fp-jobs",
          not_after: "2026-09-13T12:00:00Z",
          owner_id: "team-platform",
          deployment_location: "staging / worker / jobs",
          attributes: { environment: "staging", team_id: "team-platform" },
        },
      ],
    });
    apiMock.certificateHealth.mockResolvedValue({
      generated_at: "2026-08-24T12:00:00Z",
      inventory_path: "/api/v1/certificates",
      expiring_path: "/api/v1/certificates?expiring_before=2026-09-23T12:00:00Z",
      expiry_buckets: [],
      source_breakdown: [],
      expiring: [],
      summary: {
        total: 3,
        active: 3,
        expired: 1,
        expiring_7d: 2,
        expiring_30d: 3,
        expiring_90d: 3,
        revoked: 0,
        superseded: 0,
        external_source_count: 0,
        imported_count: 0,
        discovered_count: 0,
        unknown_expiry_count: 0,
        health: "critical",
      },
    });
    apiMock.getCertificate.mockResolvedValue({
      id: "cert-renewal-failed",
      identity_ids: ["identity-api"],
      tenant_id: "tenant-1",
      subject: "CN=api.prod.example",
      issuer: "CN=Production CA",
      status: "active",
      fingerprint: "fp-api",
      not_after: "2026-08-27T12:00:00Z",
      owner_id: "team-platform",
      deployment_location: "production / load balancer / api",
    });
    apiMock.crlDistributions.mockResolvedValue({ items: [] });
    apiMock.revocationHealth.mockResolvedValue(undefined);
    apiMock.rogueCertificates.mockResolvedValue(undefined);
    apiMock.risk.mockResolvedValue([]);
    apiMock.rotationRuns.mockResolvedValue({
      items: [
        {
          id: "rotation-failed",
          tenant_id: "tenant-1",
          identity_id: "identity-api",
          predecessor_fingerprint: "fp-api",
          status: "failed",
          trigger: "scheduled",
          error: "upstream CA timed out",
          created_at: "2026-08-24T10:00:00Z",
          updated_at: "2026-08-24T10:05:00Z",
        },
        {
          id: "rotation-ok",
          tenant_id: "tenant-1",
          identity_id: "identity-jobs",
          predecessor_fingerprint: "fp-old-jobs",
          successor_fingerprint: "fp-jobs",
          status: "succeeded",
          trigger: "scheduled",
          created_at: "2026-08-20T10:00:00Z",
          updated_at: "2026-08-20T10:05:00Z",
          completed_at: "2026-08-20T10:05:00Z",
        },
        {
          id: "unrelated-secret-rotation",
          tenant_id: "tenant-1",
          identity_id: "identity-secret",
          predecessor_fingerprint: "secret-version-1",
          status: "failed",
          trigger: "scheduled",
          created_at: "2026-08-24T10:00:00Z",
          updated_at: "2026-08-24T10:05:00Z",
        },
        {
          id: "cancelled-certificate-rotation",
          tenant_id: "tenant-1",
          identity_id: "identity-jobs",
          status: "cancelled",
          trigger: "scheduled",
          created_at: "2026-08-18T10:00:00Z",
          updated_at: "2026-08-18T10:05:00Z",
          completed_at: "2026-08-18T10:05:00Z",
        },
      ],
    });
    apiMock.connectorDeliveries.mockResolvedValue({
      items: [
        {
          id: "delivery-failed",
          tenant_id: "tenant-1",
          identity_id: "identity-api",
          fingerprint: "fp-api",
          connector: "f5",
          target: "api-load-balancer",
          destination: "production / load balancer / api",
          status: "verify_failed",
          attempts: 3,
          detail: "new certificate was not observed",
          rollback: "available",
          created_at: "2026-08-24T10:06:00Z",
          updated_at: "2026-08-24T10:12:00Z",
        },
        {
          id: "delivery-ok",
          tenant_id: "tenant-1",
          identity_id: "identity-jobs",
          fingerprint: "fp-jobs",
          connector: "kubernetes",
          target: "jobs-worker",
          destination: "staging / worker / jobs",
          status: "verified",
          attempts: 1,
          rollback: "available",
          created_at: "2026-08-20T10:06:00Z",
          updated_at: "2026-08-20T10:08:00Z",
        },
        {
          id: "unrelated-secret-delivery",
          tenant_id: "tenant-1",
          identity_id: "identity-secret",
          fingerprint: "secret-version-2",
          connector: "vault",
          target: "payment-secret",
          destination: "secret/production/payment",
          status: "failed",
          attempts: 2,
          detail: "secret target rejected the update",
          rollback: "available",
          created_at: "2026-08-24T10:06:00Z",
          updated_at: "2026-08-24T10:08:00Z",
        },
      ],
    });
    apiMock.owners.mockResolvedValue([
      {
        id: "team-platform",
        tenant_id: "tenant-1",
        kind: "team",
        name: "Platform Trust",
        email: "platform@example.test",
        environment: "production",
        escalation_chain: ["oncall@example.test"],
        ownership_attested: true,
        ownership_complete: true,
        ownership_current: true,
      },
    ]);
    apiMock.identities.mockResolvedValue([
      { id: "identity-api", kind: "x509_certificate", name: "api.prod.example", owner_id: "team-platform", status: "renewal_failed" },
      { id: "identity-jobs", kind: "x509_certificate", name: "jobs.stage.example", owner_id: "team-platform", status: "deployed" },
    ]);
    apiMock.notifications.mockResolvedValue({
      items: [
        {
          id: "notification-dead",
          tenant_id: "tenant-1",
          certificate_id: "cert-expired",
          destination: "payments-oncall@example.test",
          status: "dead",
          attempts: 4,
          severity: "critical",
          subject: "CN=checkout.prod.example",
          last_error: "mailbox rejected the message",
          created_at: "2026-08-24T09:00:00Z",
        },
      ],
    });
    apiMock.notificationChannels.mockResolvedValue({
      items: [{ id: "email", label: "Email", category: "email", delivery: "outbox", configured: true, enabled: true }],
    });
    apiMock.notificationRoutingPolicies.mockResolvedValue({
      items: [
        {
          id: "urgent-certificates",
          tenant_id: "tenant-1",
          name: "Urgent certificates",
          default_channels: ["email"],
          channels_by_severity: { critical: ["email"] },
          digest_interval_seconds: 0,
          digest_timezone: "UTC",
          digest_preview: { interval_seconds: 0, next_run_at: "2026-08-24T12:00:00Z", timezone: "UTC" },
          created_at: "2026-08-01T00:00:00Z",
          updated_at: "2026-08-01T00:00:00Z",
        },
      ],
    });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  async function beginOwnerSearch() {
    const owners = Array.from({ length: 7 }, (_, index) => ({
      tenant_id: "tenant-1",
      name: index === 0 ? "Alex Doe" : "Morgan Lee",
      kind: "user",
      id: "00000000-0000-4000-8000-00000000000" + index,
      environment: "region-" + index,
      service: "Billing",
      escalation_chain: [],
    }));
    apiMock.owners.mockResolvedValue([{ ...owners[0], tenant_id: "other-tenant", id: "foreign", name: "Morgan Lee" }, ...owners]);
    apiMock.owner.mockImplementation(async (id: string) => owners.find((owner) => owner.id === id));
    renderPage();
    await screen.findByRole("table", { name: "Certificate action queue" });
    fireEvent.click(screen.getByRole("button", { name: "Add certificate" }));
    const form = within(screen.getByRole("form", { name: "Add certificate" }));
    fireEvent.change(form.getByLabelText("Certificate PEM"), { target: { value: "fixture" } });
    fireEvent.click(form.getByRole("button", { name: "Next: assign ownership" }));
    const search = form.getByRole("searchbox", { name: "Find owner by name" });
    const idField = form.getByRole("combobox", { name: "Owner ID" });
    const review = form.getByRole("button", { name: "Next: review" });
    return { form, owners, search, idField, review };
  }

  it.each([
    ["2099-01-02T12:00:00Z", true],
    ["2020-01-02T12:00:00Z", false],
  ])("says that a retired certificate which ends on %s is still valid: %s", async (notAfter, stillValid) => {
    prepareCertificateEvidence();
    const certificate = {
      id: "history-leaf",
      subject: "CN=history.example.test",
      fingerprint: "history-fingerprint",
      status: "superseded",
      not_after: notAfter,
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    const drawer = await openCertificateEvidence();
    await within(drawer).findByText("Deployment location");
    expect(Boolean(within(drawer).queryByText(/not revoked: it stays valid at its CA until 2099-01-02/))).toBe(stillValid);
  });

  it("keeps a typed name out of the import until the operator chooses its exact owner", async () => {
    const { form, owners, search, idField, review } = await beginOwnerSearch();
    const selected = owners[0];
    apiMock.ingestCertificate.mockResolvedValue({ id: "leaf", subject: "CN=lab", owner_id: selected.id });
    fireEvent.change(search, { target: { value: "alex doe" } });
    expect(review).toBeDisabled();
    expect(idField).toHaveValue("");
    fireEvent.submit(screen.getByRole("form", { name: "Add certificate" }));
    expect(apiMock.ingestCertificate).not.toHaveBeenCalled();
    await act(async () => {
      fireEvent.click(form.getByRole("button", { name: /Choose Alex Doe/ }));
    });
    expect(search).toHaveValue("");
    expect(idField).toHaveValue(selected.id);
    expect(form.getByText("Alex Doe")).toBeVisible();
    expect(form.getByText(selected.id)).toBeVisible();
    expect(form.getByRole("link", { name: /Review alert contacts/ })).toHaveAttribute("href", "/owners?owner=" + selected.id);
    await act(async () => {
      fireEvent.click(review);
    });
    expect(form.getByText("Alex Doe")).toBeVisible();
    expect(form.getByText(selected.id)).toBeVisible();
    await act(async () => {
      fireEvent.click(form.getByRole("button", { name: "Ingest certificate" }));
    });
    expect(apiMock.ingestCertificate).toHaveBeenCalledTimes(1);
    expect(apiMock.ingestCertificate).toHaveBeenCalledWith(expect.objectContaining({ owner_id: selected.id, pem: "fixture" }));
  });

  it("paginates duplicate names and keeps the exact keyboard choice until an edit clears it", async () => {
    const { form, owners, search, idField, review } = await beginOwnerSearch();
    const user = userEvent.setup({ advanceTimers: (ms) => void vi.advanceTimersByTime(ms) });
    fireEvent.change(search, { target: { value: "Morgan Lee" } });
    expect(form.getAllByRole("button", { name: /Choose Morgan Lee/ })).toHaveLength(5);
    expect(form.queryByText("foreign")).not.toBeInTheDocument();
    expect(review).toBeDisabled();
    expect(apiMock.owner).not.toHaveBeenCalled();
    fireEvent.click(form.getByRole("button", { name: "Next owners" }));
    const last = form.getByRole("button", { name: /Choose Morgan Lee/ });
    expect(last).toHaveTextContent(owners[6].id);
    expect(last).toHaveTextContent("region-6");
    fireEvent.click(form.getByRole("button", { name: "Previous owners" }));
    search.focus();
    await user.tab();
    await user.tab();
    const second = form.getAllByRole("button", { name: /Choose Morgan Lee/ })[1];
    expect(second).toHaveFocus();
    expect(second).toHaveTextContent(owners[2].id);
    await user.keyboard("{Enter}");
    expect(idField).toHaveValue(owners[2].id);
    expect(form.getByText(owners[2].id)).toBeVisible();
    expect(form.getByRole("link", { name: /Review alert contacts/ })).toHaveAttribute("href", "/owners?owner=" + owners[2].id);
    expect(review).toBeEnabled();
    fireEvent.change(search, { target: { value: "No such owner" } });
    expect(form.getByText(/No matching owner/)).toBeVisible();
    expect(form.queryByRole("link", { name: /Review alert contacts/ })).not.toBeInTheDocument();
    expect(idField).toHaveValue("");
    expect(review).toBeDisabled();
    fireEvent.change(search, { target: { value: "" } });
    expect(review).toBeEnabled();
    expect(idField).toHaveValue("");
    fireEvent.change(idField, { target: { value: "Morgan Lee" } });
    expect(review).toBeDisabled();
    expect(apiMock.ingestCertificate).not.toHaveBeenCalled();
  });

  it("checks expiry response access during certificate import without sending the certificate", async () => {
    const state = renderHook(auth.useAuth).result.current;
    const session = vi.spyOn(auth, "useAuth").mockReturnValue({
      ...state,
      user: {
        tenant_id: "tenant-1",
        subject: "editor",
        permissions: ["certs:read", "certs:write", "owners:read", "owners:write", "notifications:read", "access:read"],
      },
    });
    const person = { id: "duty-17", name: "Morgan", tenant_id: "tenant-1", kind: "user", email: "test@example.test", escalation_chain: ["backup"] };
    apiMock.owners.mockResolvedValue([person, { ...person, id: "other-33" }]);
    apiMock.owner.mockResolvedValue({
      ...person,
      expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: true },
      expiry_response_access: { primary: "missing", next_backup: "granted" },
    });
    try {
      renderPage();
      await screen.findByRole("table", { name: "Certificate action queue" });
      fireEvent.click(screen.getByRole("button", { name: "Add certificate" }));
      const form = within(screen.getByRole("form", { name: "Add certificate" }));
      fireEvent.change(form.getByLabelText("Certificate PEM"), { target: { value: "fixture" } });
      fireEvent.click(form.getByRole("button", { name: "Next: assign ownership" }));
      const input = form.getByRole("combobox", { name: "Owner ID" });
      expect(form.getByText(/No owner selected\. A team alert alone/)).toBeVisible();
      fireEvent.change(input, { target: { value: "unknown" } });
      expect(form.getByText(/does not match a loaded contact/)).toBeVisible();
      expect(apiMock.owner).not.toHaveBeenCalled();
      await act(async () => {
        fireEvent.change(input, { target: { value: "duty-17" } });
      });
      expect(form.getByText("Primary lacks alert response permissions.")).toBeVisible();
      expect(form.getByText("Next backup has alert response permissions.")).toBeVisible();
      expect(form.getByRole("link", { name: "Review alert contacts (opens in new tab)" })).toHaveAttribute("href", "/owners?owner=duty-17");
      await act(async () => {
        fireEvent.click(form.getByRole("button", { name: "Next: review" }));
      });
      expect(form.getByText("Primary lacks alert response permissions.")).toBeVisible();
      expect(form.getByText("duty-17")).toBeVisible();
      expect(apiMock.owner.mock.calls.every((args) => args[0] === "duty-17")).toBe(true);
      expect(apiMock.ingestCertificate).not.toHaveBeenCalled();
    } finally {
      session.mockRestore();
    }
  });

  it.each([true, false])("checks the owner actually saved with directory access %s", async (canRead) => {
    const state = renderHook(auth.useAuth).result.current;
    const permissions = ["certs:read", "certs:write"];
    if (canRead) permissions.push("owners:read", "owners:write", "notifications:read", "access:read");
    const session = vi.spyOn(auth, "useAuth").mockReturnValue({
      ...state,
      user: { tenant_id: "tenant-1", subject: "importer", permissions },
    });
    const saved = { id: "original-owner", tenant_id: "tenant-1", kind: "user", name: "Saved contact", email: "saved@example.test" };
    apiMock.owners.mockResolvedValue([saved, { ...saved, id: "requested-owner", name: "Requested contact" }]);
    apiMock.owner.mockImplementation(async (id: string) => ({
      ...saved,
      id,
      expiry_readiness: { status: "checked", primary_eligible: true, backup_eligible: false },
      expiry_response_access: { primary: id === saved.id ? "granted" : "missing" },
    }));
    apiMock.ingestCertificate.mockResolvedValue({
      id: "retained-leaf",
      tenant_id: "tenant-1",
      subject: "CN=retained.test",
      fingerprint: "fp-retained",
      owner_id: saved.id,
    });
    try {
      renderPage();
      await screen.findByRole("table", { name: "Certificate action queue" });
      fireEvent.click(screen.getByRole("button", { name: "Add certificate" }));
      const form = within(screen.getByRole("form", { name: "Add certificate" }));
      fireEvent.change(form.getByLabelText("Certificate PEM"), { target: { value: "fixture" } });
      fireEvent.click(form.getByRole("button", { name: "Next: assign ownership" }));
      await act(async () => {
        fireEvent.change(form.getByRole("combobox", { name: "Owner ID" }), { target: { value: "requested-owner" } });
      });
      await act(async () => {
        fireEvent.click(form.getByRole("button", { name: "Next: review" }));
      });
      await act(async () => {
        fireEvent.click(form.getByRole("button", { name: "Ingest certificate" }));
      });
      const receipt = screen.getByText(/Ingested CN=retained.test/).closest("section")!;
      expect(receipt).toHaveTextContent("original-owner");
      expect(receipt).toHaveTextContent(/different owner/i);
      expect(receipt).not.toHaveTextContent("Requested contact");
      expect(receipt).not.toHaveTextContent("Primary lacks alert response permissions.");
      if (canRead) {
        expect(receipt).toHaveTextContent("Saved contact");
        expect(receipt).toHaveTextContent("Primary has alert response permissions.");
        expect(within(receipt).getByRole("link", { name: "Review certificate ownership" })).toHaveAttribute("href", "/owners?certificate=retained-leaf");
        expect(within(receipt).getByRole("link", { name: /Review alert contacts/ })).toHaveAttribute("href", "/owners?owner=original-owner");
      } else {
        expect(apiMock.owners).not.toHaveBeenCalled();
        expect(apiMock.owner).not.toHaveBeenCalled();
        expect(receipt).not.toHaveTextContent("Saved contact");
        expect(within(receipt).queryByRole("link")).not.toBeInTheDocument();
      }
    } finally {
      session.mockRestore();
    }
  });

  it("links an owner missing a contact to their record without hiding a failed renewal", async () => {
    signInWithDirectory({ retryRenewal: true });
    const [owner] = await apiMock.owners();
    apiMock.owners.mockResolvedValue([{ ...owner, kind: "user", name: "Casey Example", email: "", escalation_chain: [] }]);
    renderPage();
    const queue = await screen.findByRole("table", { name: "Certificate action queue" });
    const row = within(queue).getByRole("row", { name: /api\.prod\.example/i });
    expect(within(row).getByText(/Casey Example; no alert contact/)).toBeInTheDocument();
    expect(within(row).getByRole("link", { name: "Check alert contacts" })).toHaveAttribute("href", "/owners?owner=team-platform");
    expect(within(row).getByRole("link", { name: "Retry renewal" })).toHaveAttribute("href", "/identities?identity=identity-api");
  });
  it("keeps intentionally expiring JIT credentials in inventory without renewal or owner-gap alarms", async () => {
    const jit = {
      id: "jit-cert",
      tenant_id: "tenant-1",
      subject: "spiffe://demo.trstctl.local/ephemeral/ns/qa/sa/requester",
      fingerprint: "jit-fingerprint",
      status: "active",
      source: "discovery:network",
      expected_ephemeral_expiry: true,
      not_after: "2026-08-24T12:10:00Z",
    };
    apiMock.certificatePage.mockResolvedValue({ items: [jit] });
    apiMock.getCertificate.mockResolvedValue(jit);
    const health = await apiMock.certificateHealth();
    apiMock.certificateHealth.mockResolvedValue({
      ...health,
      summary: { ...health.summary, total: 1, active: 1, expected_ephemeral: 1, expired: 0, expiring_7d: 0, expiring_30d: 0, expiring_90d: 0, health: "ok" },
    });
    renderPage();
    const cockpit = await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(await within(cockpit).findByText(/^No certificate needs action/)).toBeInTheDocument();
    expect(within(cockpit).getByText("0", { selector: "[data-metric='owner-gaps']" })).toBeInTheDocument();
    expect(within(cockpit).queryByText("Manual renewal")).not.toBeInTheDocument();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    expect(within(inventory).getByText(/ephemeral\/ns\/qa\/sa\/requester/)).toBeInTheDocument();
    expect(within(inventory).getByText("JIT · expires as designed")).toBeInTheDocument();
  });

  it("says that a workload proves itself again for the certificate that it got by attestation", async () => {
    const attested = {
      id: "attested-cert",
      tenant_id: "tenant-1",
      subject: "CN=build-job",
      fingerprint: "attested-fingerprint",
      status: "active",
      source: "attested:github_oidc",
      enrollment_protocol: "attested",
      expected_ephemeral_expiry: true,
      not_after: "2026-08-24T12:10:00Z",
    };
    apiMock.certificatePage.mockResolvedValue({
      items: [attested, { ...attested, id: "brokered-cert", subject: "CN=ops-agent", enrollment_protocol: "broker" }],
    });
    apiMock.getCertificate.mockResolvedValue(attested);
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    expect(within(inventory).getAllByText("Short-lived · ends as designed")).toHaveLength(2);
    expect(within(inventory).queryByText(/JIT/)).not.toBeInTheDocument();
    await userEvent.setup().click(within(inventory).getAllByRole("button", { name: "View" })[0]!);
    expect(await screen.findByRole("link", { name: "See how workloads get the next one →" })).toHaveAttribute("href", "/workloads");
    expect(screen.getAllByText("Its workload proves itself for each one; no standing owner record").length).toBeGreaterThan(0);
  });

  it("uses exact enrolled-controller provenance for cert-manager renewal without claiming deployment", async () => {
    const certificate = {
      id: "cert-manager-leaf",
      tenant_id: "tenant-1",
      subject: "CN=workload.example.test",
      issuer: "CN=Managed CA",
      status: "active",
      fingerprint: "d".repeat(64),
      not_after: "2026-08-25T12:00:00Z",
      owner_id: "team-platform",
      kubernetes_provenance: [
        {
          cluster_id: "sha256:" + "a".repeat(64),
          namespace: "apps",
          request_name: "workload-6",
          request_uid: "request-uid-6",
          certificate_name: "workload",
          certificate_uid: "certificate-uid",
          fingerprint: "d".repeat(64),
          controller_id: "agent-1",
          report_id: "report-1",
          observed_at: "2026-08-24T11:00:00Z",
          source: "cert-manager",
        },
      ],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage();
    const queue = await screen.findByRole("table", { name: "Certificate action queue" });
    const row = within(queue).getByRole("row", { name: /workload.example.test/ });
    expect(within(row).getByText("cert-manager renewal observed")).toBeInTheDocument();
    expect(within(row).queryByText("Manual renewal")).not.toBeInTheDocument();
    expect(within(row).getByRole("link", { name: "Review cert-manager request →" })).toHaveAttribute("href", "/workloads?kubernetes_request=request-uid-6");
    const inventory = screen.getByRole("table", { name: "Inventoried certificates" });
    fireEvent.click(within(inventory).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText("Certificate UID: certificate-uid")).toBeInTheDocument();
    expect(within(detail).getByText("No trstctl-managed rotation run is recorded for this leaf. The cert-manager request is shown below.")).toBeInTheDocument();
    expect(within(detail).queryByText("No renewal history for this certificate yet.")).not.toBeInTheDocument();
    expect(within(detail).getByText(/Check the Kubernetes Secret and workload endpoint separately/)).toBeInTheDocument();
    expect(within(detail).queryByText(/Found, not managed/)).not.toBeInTheDocument();
  });

  it("names trstctl's own Certificate objects as such, not as cert-manager", async () => {
    const certificate = {
      id: "native-leaf",
      tenant_id: "tenant-1",
      subject: "CN=web.example.test",
      issuer: "CN=Managed CA",
      status: "active",
      fingerprint: "e".repeat(64),
      not_after: "2026-08-25T12:00:00Z",
      owner_id: "team-platform",
      kubernetes_provenance: [
        {
          cluster_id: "sha256:" + "a".repeat(64),
          namespace: "apps",
          request_name: "web",
          request_uid: "native-uid",
          certificate_name: "web",
          certificate_uid: "native-uid",
          fingerprint: "e".repeat(64),
          controller_id: "agent-1",
          report_id: "report-1",
          observed_at: "2026-08-24T11:00:00Z",
          source: "native",
        },
      ],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage();
    const queue = await screen.findByRole("table", { name: "Certificate action queue" });
    const row = within(queue).getByRole("row", { name: /web.example.test/ });
    expect(within(row).getByText("Kubernetes Certificate renewal observed")).toBeInTheDocument();
    expect(within(row).queryByText("cert-manager renewal observed")).not.toBeInTheDocument();
    expect(within(row).getByRole("link", { name: "Review Kubernetes Certificate →" })).toHaveAttribute("href", "/workloads?kubernetes_request=native-uid");
    fireEvent.click(within(screen.getByRole("table", { name: "Inventoried certificates" })).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText("Kubernetes Certificate renewal observed")).toBeInTheDocument();
    expect(within(detail).queryByText(/CertificateRequest:/)).not.toBeInTheDocument();
    expect(within(detail).queryByText(/cert-manager/)).not.toBeInTheDocument();
  });

  it("keeps inventory and certificate details on the selected local calendar day", async () => {
    const certificate = {
      id: "midnight-cert",
      tenant_id: "tenant-1",
      subject: "CN=midnight.example.test",
      status: "active",
      fingerprint: "midnight-fp",
      not_before: "2026-08-30T23:24:48Z",
      not_after: "2026-08-31T00:24:48Z",
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage("America/New_York");
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /midnight.example.test/ });
    // A certificate that lives an hour shows the time of its end, in the page's zone.
    expect(within(row).getByText(/^Aug 30, 2026, 8:24 PM \S+$/)).toBeInTheDocument();
    expect(within(row).queryByText(/Aug 31, 2026/)).not.toBeInTheDocument();
    fireEvent.click(within(row).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText(/^Aug 30, 2026, 8:24 PM \S+$/)).toBeInTheDocument();
    expect(detail.querySelector('time[datetime="2026-08-31T00:24:48Z"]')).not.toBeNull();
  });

  it("keeps the exact ID and correct contact for each assigned certificate sharing a hostname", async () => {
    const [owner] = await apiMock.owners();
    const ids = ["sensor-1", "sensor-10", "sensor+11"];
    const owners = ids.map((id) => ({ ...owner, id: "contact+" + id, name: "Casey Example", kind: "user" as const, email: "", escalation_chain: [] }));
    apiMock.owners.mockResolvedValue(owners);
    apiMock.certificatePage.mockResolvedValue({
      items: ids.map((id, index) => ({
        id,
        owner_id: "contact+" + id,
        tenant_id: "tenant-1",
        subject: "CN=sensor.devices.example.test",
        source: "protocol:cmp",
        issuer: "CN=Device CA",
        fingerprint: "fingerprint-" + index,
        status: "active",
        not_after: "2026-09-04T12:00:00Z",
      })),
    });
    renderPage();
    const queue = within(await screen.findByRole("table", { name: "Certificate action queue" }));
    const rows = await queue.findAllByRole("row", { name: /sensor\.devices\.example\.test/ });
    expect(rows).toHaveLength(3);
    for (const id of ids) {
      const label = queue.getByText("certificate/" + id);
      const row = label.closest("tr")!;
      const link = within(row).getByRole("link", { name: "Check alert contacts" });
      expect(link).toHaveAttribute("href", "/owners?owner=" + encodeURIComponent("contact+" + id));
    }
  });

  it("distinguishes three same-name certificates and opens ownership for exactly one inventory record", async () => {
    const ids = ["sensor-1", "sensor-10", "sensor+11"];
    apiMock.certificatePage.mockResolvedValue({
      items: ids.map((id, index) => ({
        id,
        tenant_id: "tenant-1",
        subject: "CN=sensor.devices.example.test",
        source: "protocol:cmp",
        issuer: "CN=Device CA",
        fingerprint: "fingerprint-" + index,
        status: "active",
        not_after: "2026-09-04T12:00:00Z",
      })),
    });
    renderPage();
    const queue = within(await screen.findByRole("table", { name: "Certificate action queue" }));
    const rows = await queue.findAllByRole("row", { name: /sensor\.devices\.example\.test/ });
    expect(rows).toHaveLength(3);
    for (const id of ids) {
      const label = queue.getByText("certificate/" + id);
      const row = label.closest("tr")!;
      const link = within(row).getByRole("link", { name: "Assign owner" });
      expect(link).toHaveAttribute("href", "/owners?status=orphaned&certificate=" + encodeURIComponent(id));
    }
  });

  it("gives the reason for a device certificate that the server lists as needing action", async () => {
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "late-device",
          tenant_id: "tenant-1",
          subject: "CN=late.devices.example.test",
          source: "protocol:est",
          enrollment_protocol: "est",
          client_renewal: "EST",
          needs_action: true,
          issuer: "CN=Device CA",
          fingerprint: "fingerprint-late",
          status: "active",
          not_after: "2026-09-04T12:00:00Z",
        },
      ],
    });
    renderPage();
    const queue = within(await screen.findByRole("table", { name: "Certificate action queue" }));
    const row = (await queue.findByText("certificate/late-device")).closest("tr")!;
    expect(within(row).getByText(/^Its device has not renewed it/)).toBeInTheDocument();
  });

  it("says that the client renews a device certificate that is not late, and does not call it a problem", async () => {
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "fresh-device",
          tenant_id: "tenant-1",
          subject: "CN=fresh.devices.example.test",
          source: "protocol:est",
          enrollment_protocol: "est",
          client_renewal: "EST",
          needs_action: false,
          issued_by_trstctl: true,
          issuer: "CN=Device CA",
          fingerprint: "fingerprint-fresh",
          status: "active",
          not_before: "2026-08-31T10:00:00Z",
          not_after: "2026-09-03T10:00:00Z",
        },
      ],
    });
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /fresh.devices.example.test/ });
    expect(within(row).getAllByText("Its client renews it (EST)").length).toBeGreaterThan(0);
    expect(within(row).queryByText(/Replace certificate/)).not.toBeInTheDocument();
    expect(within(row).queryByText(/critical/i)).not.toBeInTheDocument();
  });

  it("puts the whole urgent answer, evidence, and next actions in the default first view", async () => {
    signInWithDirectory({ retryRenewal: true });
    const view = renderPage();

    const cockpit = await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(within(cockpit).getByText("1", { selector: "[data-metric='expired']" })).toBeInTheDocument();
    const expired = within(cockpit).getByText("1", { selector: "[data-metric='expired']" });
    expect(expired.closest("a")).toHaveAttribute("href", "/certificates?expiry=expired");
    const active = within(cockpit).getByRole("link", { name: /Active records, including expired/ });
    expect(within(active).getByText("3", { selector: "[data-metric='active']" })).toBeVisible();
    expect(within(cockpit).getByText("2", { selector: "[data-metric='expiring-7d']" })).toBeInTheDocument();
    expect(within(cockpit).getByText("3", { selector: "[data-metric='expiring-30d']" })).toBeInTheDocument();
    expect(within(cockpit).getByText("1", { selector: "[data-metric='owner-gaps']" })).toBeInTheDocument();
    expect(within(cockpit).getByText(/1 renewal failed/i)).toBeInTheDocument();
    expect(within(cockpit).getByText(/1 deployment failed verification/i)).toBeInTheDocument();

    expect(within(cockpit).getByRole("img", { name: "Certificate work arriving over the next 90 days" })).toBeInTheDocument();
    expect(within(cockpit).getByRole("table", { name: "Certificate work arrival data" })).toBeInTheDocument();
    expect(within(cockpit).getByRole("img", { name: "Renewal and deployment outcomes by week" })).toBeInTheDocument();
    const outcomeTable = within(cockpit).getByRole("table", { name: "Renewal and deployment outcome data" });
    expect(outcomeTable).toBeInTheDocument();
    const outcomeTotals = within(outcomeTable)
      .getAllByRole("row")
      .slice(1)
      .reduce(
        (totals, row) => {
          const cells = within(row).getAllByRole("cell");
          return { succeeded: totals.succeeded + Number(cells[0]?.textContent ?? 0), failed: totals.failed + Number(cells[1]?.textContent ?? 0) };
        },
        { succeeded: 0, failed: 0 },
      );
    // An intentional stop is neither a successful renewal nor a failure.
    expect(outcomeTotals).toEqual({ succeeded: 2, failed: 2 });

    const queue = within(cockpit).getByRole("table", { name: "Certificate action queue" });
    const expiredRow = within(queue).getByRole("row", { name: /checkout\.prod\.example/i });
    expect(within(expiredRow).getByText("production")).toBeInTheDocument();
    expect(within(expiredRow).getByText("Expired 1 day ago")).toBeInTheDocument();
    expect(within(expiredRow).getByText("Manual renewal")).toBeInTheDocument();
    expect(within(expiredRow).getByText("No accountable owner")).toBeInTheDocument();
    expect(within(expiredRow).getByRole("link", { name: "Assign owner" })).toHaveAttribute("href", "/owners?status=orphaned&certificate=cert-expired");
    expect(within(cockpit).getByText("1", { selector: "[data-metric='owner-gaps']" }).closest("a")).toHaveAttribute("href", "/owners?status=orphaned");

    const failedRow = within(queue).getByRole("row", { name: /api\.prod\.example/i });
    expect(within(failedRow).getByText("production")).toBeInTheDocument();
    expect(within(failedRow).getByText("Renewal failed")).toBeInTheDocument();
    expect(within(failedRow).getByText("Platform Trust")).toBeInTheDocument();
    expect(within(failedRow).getByText(/deployment verification failed/i)).toBeInTheDocument();
    expect(within(failedRow).getByRole("link", { name: "Retry renewal" })).toHaveAttribute("href", "/identities?identity=identity-api");

    const alertSafety = within(cockpit).getByRole("region", { name: "Urgent alert delivery safety" });
    expect(within(alertSafety).getByText(/route is configured/i)).toBeInTheDocument();
    expect(within(alertSafety).getByText(/1 urgent alert is dead/i)).toBeInTheDocument();
    expect(within(alertSafety).getByText(/does not prove a human received it/i)).toBeInTheDocument();
    expect(within(alertSafety).getByRole("link", { name: "Repair alert delivery" })).toHaveAttribute("href", "/notifications?view=failures");

    const inventory = screen.getByRole("table", { name: "Inventoried certificates" });
    const inventoryRow = within(inventory).getByRole("row", { name: /api\.prod\.example/i });
    fireEvent.click(within(inventoryRow).getByRole("button", { name: /review/i }));
    const detail = await screen.findByRole("dialog", { name: /certificate details/i });
    expect(within(detail).getByText("Effective ownership")).toBeInTheDocument();
    expect(within(detail).getByRole("link", { name: "Platform Trust" })).toHaveAttribute("href", "/owners?owner=team-platform");
    expect(within(detail).getByText("Current ownership · Alert contact saved")).toBeInTheDocument();
    expect(within(detail).queryByText(/Alert contact reachable/i)).not.toBeInTheDocument();

    expect(await axe(view.container)).toHaveNoViolations();
  });

  it("keeps an agent-reported mismatch out of successful deployments before the probe receipt arrives", async () => {
    const prior = await apiMock.connectorDeliveries();
    apiMock.connectorDeliveries.mockResolvedValue({
      items: [
        { ...prior.items[0], destination: "connector.deploy", status: "delivered", reason: "agent_delivered_verification_failed" },
        ...prior.items.slice(1),
      ],
    });
    renderPage();
    const cockpit = await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(within(cockpit).getByText(/1 deployment failed verification/i)).toBeInTheDocument();
    const queue = within(cockpit).getByRole("table", { name: "Certificate action queue" });
    const row = within(queue).getByRole("row", { name: /api\.prod\.example/i });
    expect(within(row).getByText(/deployment verification failed/i)).toBeInTheDocument();
    const counts = within(within(cockpit).getByRole("table", { name: "Renewal and deployment outcome data" }))
      .getAllByRole("row")
      .slice(1)
      .reduce((n, row) => n + Number(within(row).getAllByRole("cell")[1]?.textContent ?? 0), 0);
    expect(counts).toBe(2);
  });
  it("clears the current deployment alert after a verified recovery while retaining failed history", async () => {
    const prior = await apiMock.connectorDeliveries();
    apiMock.connectorDeliveries.mockResolvedValue({
      items: [
        ...prior.items,
        {
          ...prior.items[0],
          id: "delivery-recovered",
          status: "verified",
          attempts: 1,
          detail: "stock listener matches the replacement",
          created_at: "2026-08-24T10:13:00Z",
          updated_at: "2026-08-24T10:14:00Z",
        },
      ],
    });

    renderPage();
    const cockpit = await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(within(cockpit).getByText(/0 deployments/)).toBeInTheDocument();
    expect(within(cockpit).queryByText(/1 deployment failed verification/)).not.toBeInTheDocument();
    const queue = within(cockpit).getByRole("table", { name: "Certificate action queue" });
    const row = within(queue).getByRole("row", { name: /api\.prod\.example/i });
    expect(within(row).queryByText(/deployment verification failed/i)).not.toBeInTheDocument();
    const historicalOutcomes = within(cockpit).getByRole("table", { name: "Renewal and deployment outcome data" });
    const historicalTotals = within(historicalOutcomes)
      .getAllByRole("row")
      .slice(1)
      .reduce(
        (totals, historicalRow) => {
          const cells = within(historicalRow).getAllByRole("cell");
          return { succeeded: totals.succeeded + Number(cells[0]?.textContent ?? 0), failed: totals.failed + Number(cells[1]?.textContent ?? 0) };
        },
        { succeeded: 0, failed: 0 },
      );
    expect(historicalTotals).toEqual({ succeeded: 3, failed: 2 });
  });

  it("identifies SPIFFE certificates and routes fresh attestation without inventing key custody", async () => {
    const certificate = {
      id: "workload-cert",
      tenant_id: "tenant-1",
      subject: "",
      sans: ["spiffe://prod/payments"],
      issuer: "CN=Issuing CA",
      status: "active",
      fingerprint: "fp-workload",
      source: "attested:k8s_sat",
      not_before: "2026-08-24T11:59:00Z",
      not_after: "2026-08-24T12:45:00Z",
      custody_summary: "Key custody was not recorded for this credential.",
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage();
    const queue = await screen.findByRole("table", { name: "Certificate action queue" });
    expect(within(queue).getByRole("row", { name: /spiffe:\/\/prod\/payments/ })).toHaveTextContent("Expires in 45 min");
    const inventory = screen.getByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /spiffe:\/\/prod\/payments/ });
    fireEvent.click(within(row).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByRole("link", { name: "Replace with fresh workload proof" })).toHaveAttribute("href", "/workloads?workflow=attested");
    expect(within(detail).getByText(/cannot establish where the private key was created or how it is protected/i)).toBeInTheDocument();
    expect(within(detail).queryByText(/predates custody|found by discovery/)).not.toBeInTheDocument();
    expect(detail.querySelector('time[datetime="2026-08-24T12:45:00Z"]')).not.toBeNull();
  });

  it("lists where a matching key was seen without turning it into custody (A121)", async () => {
    const certificate = {
      id: "imported-cert",
      tenant_id: "tenant-1",
      subject: "CN=seen.a121.example",
      sans: ["seen.a121.example"],
      issuer: "CN=Outside CA",
      status: "active",
      fingerprint: "fp-imported",
      source: "import",
      not_before: "2026-10-24T00:00:00Z",
      not_after: "2027-10-24T00:00:00Z",
      custody_summary: "Key custody was not recorded for this credential.",
      key_observations: [
        {
          agent: "web-1",
          path: "/etc/ssl/private/seen.key",
          file_mode: "0600",
          encrypted: false,
          key_format: "PKCS8",
          first_observed: "2026-10-24T10:00:00Z",
          last_observed: "2026-10-24T12:00:00Z",
        },
      ],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /seen\.a121\.example/ });
    fireEvent.click(within(row).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText("Matching key seen on hosts")).toBeInTheDocument();
    expect(within(detail).getByText(/web-1: \/etc\/ssl\/private\/seen\.key \(mode 0600, not encrypted, PKCS8\), last reported/)).toBeInTheDocument();
    expect(within(detail).getByText(/not how the key was made/)).toBeInTheDocument();
    expect(within(detail).getByText("Key custody was not recorded for this credential.")).toBeInTheDocument();
  });

  it("shows the relays' signed revocation answers for a certificate known only from a scan (A211)", async () => {
    const observation = {
      issuer_subject: "CN=A211 Scanned Issuing CA",
      certificate_id: "scanned-cert",
      certificate_subject: "CN=scanned.a211.example",
      certificate_fingerprint: "fp-scanned",
      certificate_serial: "a211",
      status: "fresh",
      detail_code: "",
      latency_ms: 4,
      signature_verified: true,
      scope: "certificate",
      probe_id: "probe-1",
      observed_by_agent_id: "relay-1",
      observed_by_agent_name: "relay-edge",
      evidence_digest: "digest",
      observed_at: "2026-10-28T03:00:00Z",
    };
    const certificate = {
      id: "scanned-cert",
      tenant_id: "tenant-1",
      subject: "CN=scanned.a211.example",
      sans: ["scanned.a211.example"],
      issuer: "CN=A211 Scanned Issuing CA",
      status: "active",
      fingerprint: "fp-scanned",
      source: "discovery:network",
      not_before: "2026-10-24T00:00:00Z",
      not_after: "2027-10-24T00:00:00Z",
      revocation_observations: [
        { ...observation, target_key: "k-crl", protocol: "crl", endpoint: "http://pki.example/a211.crl", certificate_listed: true },
        { ...observation, target_key: "k-ocsp", protocol: "ocsp", endpoint: "http://ocsp.example/a211", response_status: "revoked" },
      ],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /scanned\.a211\.example/ });
    fireEvent.click(within(row).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText("Revocation answers from relays")).toBeInTheDocument();
    expect(
      within(detail).getByText(/CRL http:\/\/pki\.example\/a211\.crl: the CRL lists this serial \(its own serial, signature verified\)/),
    ).toBeInTheDocument();
    expect(within(detail).getByText(/OCSP http:\/\/ocsp\.example\/a211: OCSP answered revoked \(its own serial, signature verified\)/)).toBeInTheDocument();
    expect(within(detail).getAllByText(/by relay-edge$/)).toHaveLength(2);
  });

  it("shows the relays' revocation answers for a certificate known only from a cloud listing (B13-L1)", async () => {
    const certificate = {
      id: "cloud-cert",
      tenant_id: "tenant-1",
      subject: "CN=edge.b13l1.example",
      sans: ["edge.b13l1.example"],
      issuer: "CN=B13 Issuing CA",
      status: "active",
      fingerprint: "fp-cloud",
      source: "discovery:cloud:aws-acm",
      deployment_location: "us-east-1",
      not_before: "2026-10-24T00:00:00Z",
      not_after: "2027-10-24T00:00:00Z",
      revocation_observations: [
        {
          issuer_subject: "CN=B13 Issuing CA",
          certificate_id: "cloud-cert",
          certificate_subject: "CN=edge.b13l1.example",
          certificate_fingerprint: "fp-cloud",
          certificate_serial: "b13",
          status: "fresh",
          detail_code: "",
          latency_ms: 3,
          signature_verified: true,
          scope: "certificate",
          probe_id: "probe-2",
          observed_by_agent_id: "relay-1",
          observed_by_agent_name: "relay-edge",
          evidence_digest: "digest",
          observed_at: "2026-11-12T03:00:00Z",
          target_key: "k-ocsp-cloud",
          protocol: "ocsp",
          endpoint: "http://ocsp.example/b13",
          response_status: "good",
        },
      ],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /edge\.b13l1\.example/ });
    fireEvent.click(within(row).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText(/known only from a network scan or a cloud listing is checked for its own serial/)).toBeInTheDocument();
    expect(within(detail).getByText(/OCSP http:\/\/ocsp\.example\/b13: OCSP answered good \(its own serial, signature verified\)/)).toBeInTheDocument();
  });

  it("recovers a scanned certificate's bytes from the endpoint it names and says where they came from", async () => {
    const scanned = {
      id: "scanned-bytes",
      tenant_id: "tenant-1",
      subject: "CN=bytes.example",
      sans: ["bytes.example"],
      issuer: "CN=Internal CA",
      status: "active",
      fingerprint: "fp-bytes",
      source: "discovery:network",
      deployment_location: "10.0.0.5:443",
      certificate_bytes_held: false,
      not_before: "2026-10-24T00:00:00Z",
      not_after: "2027-10-24T00:00:00Z",
    };
    apiMock.certificatePage.mockResolvedValue({ items: [scanned] });
    apiMock.getCertificate.mockResolvedValueOnce(scanned).mockResolvedValueOnce({
      ...scanned,
      certificate_bytes_held: true,
      der_recovery: { method: "endpoint", evidence: "10.0.0.5:443", recovered_at: "2026-10-28T08:00:00Z" },
    });
    apiMock.recoverCertificateDER.mockResolvedValue({
      certificate_id: "scanned-bytes",
      fingerprint: "fp-bytes",
      method: "endpoint",
      outcome: "recovered",
      evidence: "10.0.0.5:443",
    });
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    fireEvent.click(within(within(inventory).getByRole("row", { name: /bytes\.example/ })).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText(/trstctl holds only what was recorded about this certificate/)).toBeInTheDocument();
    fireEvent.click(within(detail).getByRole("button", { name: "Read from 10.0.0.5:443" }));
    await vi.waitFor(() =>
      expect(apiMock.recoverCertificateDER).toHaveBeenCalledWith(
        "scanned-bytes",
        { method: "endpoint", allow_private_endpoint: true, private_egress_cidrs: ["10.0.0.5/32"] },
        expect.any(String),
      ),
    );
    expect(await within(detail).findByText(/Read from the endpoint 10\.0\.0\.5:443 on/)).toBeInTheDocument();
    expect(within(detail).queryByRole("button", { name: "Look up in this tenant's CA records" })).not.toBeInTheDocument();
  });

  it("shows each CT log's SCT check and inclusion proof for an issued certificate", async () => {
    const certificate = {
      id: "logged-cert",
      tenant_id: "tenant-1",
      subject: "CN=logged.example",
      sans: ["logged.example"],
      issuer: "CN=trstctl Issuing CA",
      status: "active",
      fingerprint: "fp-logged",
      source: "issued",
      not_before: "2026-10-24T00:00:00Z",
      not_after: "2027-10-24T00:00:00Z",
      transparency: [
        {
          submission_id: "sub-1",
          log_url: "https://ct.example/good",
          entry_type: "certificate",
          sct_timestamp: "2026-10-28T03:00:00Z",
          sct_status: "verified",
          inclusion_status: "verified",
          leaf_index: 41,
          tree_size: 42,
          root_hash: "ab".repeat(32),
        },
        {
          submission_id: "sub-2",
          log_url: "https://ct.example/bad",
          entry_type: "precertificate",
          sct_timestamp: "2026-10-28T03:00:00Z",
          sct_status: "invalid",
          sct_reason: "ctlog: SCT signature: the signature does not verify",
          inclusion_status: "not_checked",
        },
        {
          submission_id: "sub-3",
          log_url: "https://ct.example/unkeyed",
          entry_type: "certificate",
          sct_timestamp: "2026-10-28T03:00:00Z",
          sct_status: "unverified",
          sct_reason: "no public key was named for this log",
          inclusion_status: "not_checked",
        },
      ],
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /logged\.example/ });
    fireEvent.click(within(row).getByRole("button", { name: "Review" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText("Certificate Transparency")).toBeInTheDocument();
    expect(
      within(detail).getByText(
        /https:\/\/ct\.example\/good \(certificate, logged .*\): SCT signature verified with the log's key; inclusion proven: entry 41 of a signed tree of 42/,
      ),
    ).toBeInTheDocument();
    expect(
      within(detail).getByText(
        /https:\/\/ct\.example\/bad \(precertificate, .*\): SCT invalid: ctlog: SCT signature: the signature does not verify; inclusion not checked$/,
      ),
    ).toBeInTheDocument();
    expect(within(detail).getByText(/SCT not verified: no public key was named for this log; inclusion not checked$/)).toBeInTheDocument();
  });

  it("says when a key origin was derived from the retained issuance event, and names the event", async () => {
    const certificate = {
      id: "pre-custody-cert",
      tenant_id: "tenant-1",
      subject: "CN=old.acme.example",
      sans: ["old.acme.example"],
      issuer: "CN=trstctl Issuing CA",
      status: "active",
      fingerprint: "fp-old",
      source: "protocol:acme",
      not_before: "2026-07-01T00:00:00Z",
      not_after: "2027-07-01T00:00:00Z",
      key_origin: "requester",
      key_origin_derivation: "protocol_enrollment",
      key_origin_proof_event_id: "evt-acme-0701",
      custody_summary:
        "The requester supplied the public key; the control plane did not receive its private key for this issuance. This origin was derived from the certificate's retained issuance record.",
    };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /old\.acme\.example/ });
    fireEvent.click(within(row).getByRole("button", { name: "View" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText(/derived after the fact/)).toBeInTheDocument();
    expect(within(detail).getByText(/an ACME, EST, SCEP or CMP enrollment signed the client's own CSR/)).toBeInTheDocument();
    expect(within(detail).getByText(/Proving event: evt-acme-0701/)).toBeInTheDocument();
  });

  it("names a device-bound claim the TPM signed and downloads its evidence for offline checking (A131)", async () => {
    const certificate = {
      id: "device-bound-cert",
      tenant_id: "tenant-1",
      subject: "CN=host-01.devices.example",
      sans: ["host-01.devices.example"],
      issuer: "CN=trstctl Issuing CA",
      status: "active",
      fingerprint: "fp-device",
      source: "protocol:acme",
      not_before: "2026-07-01T00:00:00Z",
      not_after: "2027-07-01T00:00:00Z",
      key_origin: "device",
      key_storage: "device_bound",
      key_exportable: "non_exportable",
      key_generated_by: "tpm-ak:sha256:abcd",
      custody_summary: "The private key was generated on the device and cannot leave it.",
    };
    const evidence = { certificate_id: "device-bound-cert", format: "tpm-webauthn", credential: "e30=", binding: "e30=" };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    apiMock.certificateKeyAttestation.mockResolvedValue(asServed(evidence));
    const createObjectURL = vi.fn(() => "blob:key-attestation");
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    renderPage();
    const inventory = await screen.findByRole("table", { name: "Inventoried certificates" });
    const row = within(inventory).getByRole("row", { name: /host-01\.devices\.example/ });
    fireEvent.click(within(row).getByRole("button", { name: "View" }));
    const detail = await screen.findByRole("dialog", { name: "Certificate details" });
    expect(within(detail).getByText(/The device's TPM attested at issuance/)).toBeInTheDocument();
    fireEvent.click(within(detail).getByRole("button", { name: "Download the attestation evidence" }));
    await vi.waitFor(() => expect(apiMock.certificateKeyAttestation).toHaveBeenCalledWith("device-bound-cert"));
    await vi.waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:key-attestation");
    click.mockRestore();
  });

  it("keeps an assigned active certificate actionable at expiry with no other incident", async () => {
    signInWithDirectory({ requestCertificate: true });
    vi.useFakeTimers({ shouldAdvanceTime: false });
    vi.setSystemTime(new Date("2026-08-24T12:00:00Z"));
    const [owner] = await apiMock.owners();
    apiMock.owners.mockResolvedValue([{ ...owner, kind: "user", name: "Casey Example" }]);
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "short-assigned",
          tenant_id: "tenant-1",
          owner_id: owner.id,
          subject: "CN=assigned.example.test",
          status: "active",
          lifecycle_status: "active",
          expected_ephemeral_expiry: false,
          fingerprint: "short-assigned-fp",
          not_after: "2026-08-24T12:00:00.500Z",
        },
      ],
    });
    await act(async () => {
      renderPage();
    });
    const queue = within(screen.getByRole("table", { name: "Certificate action queue" }));
    expect(queue.getByText("Expires in under 1 min")).toBeVisible();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1100);
    });
    const row = within(queue.getByRole("row", { name: /assigned\.example\.test/ }));
    expect(row.getByText("Already expired")).toBeVisible();
    expect(row.getByText("Certificate is expired")).toBeVisible();
    expect(row.getByText("Casey Example")).toBeVisible();
    expect(row.getByText("certificate/short-assigned")).toBeVisible();
    expect(row.getByRole("link", { name: /Replace certificate/ })).toHaveAttribute("href", expect.stringMatching(/^\/request\?replaces=/));
    expect(queue.queryByText("Expires within 7 days")).toBeNull();
  });

  it("separates assigned overdue leaves from intentionally ephemeral or retired certificates", async () => {
    const [owner] = await apiMock.owners();
    const leaf = {
      tenant_id: "tenant-1",
      owner_id: owner.id,
      subject: "CN=shared.example.test",
      issuer: "CN=Operations",
      source: "secrets-api",
      status: "expired",
      lifecycle_status: "active",
      expected_ephemeral_expiry: false,
      not_after: "2026-08-24T11:58:10Z",
    };
    const items = [
      { id: "outstanding" },
      { id: "cached", status: "active" },
      { id: "ephemeral", expected_ephemeral_expiry: true },
      { id: "retired", status: "superseded" },
      { id: "revoked", status: "revoked" },
      { id: "lifecycle-retired", lifecycle_status: "superseded" },
      { id: "lifecycle-revoked", lifecycle_status: "revoked" },
      { id: "future", status: "active", not_after: "2027-08-24T11:00:00Z" },
    ].map((item) => ({ ...leaf, ...item, fingerprint: "fp-" + item.id }));
    // The server lists what needs a person; the inventory has all of them.
    apiMock.certificatePage.mockImplementation(async (options?: { needsAction?: boolean }) => ({ items: options?.needsAction ? items.slice(0, 2) : items }));
    renderPage();
    const queue = within(await screen.findByRole("table", { name: "Certificate action queue" }));
    expect(queue.getByText("certificate/outstanding")).toBeInTheDocument();
    expect(queue.getByText("certificate/cached")).toBeInTheDocument();
    expect(queue.queryByRole("link", { name: /Replace certificate/ })).toBeNull();
    const limitedRow = within(queue.getByText("certificate/outstanding").closest("tr")!);
    expect(limitedRow.getByRole("link", { name: /Review certificate/ })).toHaveAttribute("href", "/certificates?fingerprint=fp-outstanding");
    expect(queue.getAllByText("Certificate is expired")).toHaveLength(2);
    expect(queue.getAllByRole("row")).toHaveLength(3);
    for (const item of items.slice(2)) expect(queue.queryByText("certificate/" + item.id)).toBeNull();
  });

  it("lets the operator reach every overdue certificate in the loaded page while preserving estate totals", async () => {
    const [owner] = await apiMock.owners();
    const items = Array.from({ length: 12 }, (_, i) => ({
      id: "batch-" + i,
      tenant_id: "tenant-1",
      owner_id: owner.id,
      subject: "CN=shared.example.test",
      status: "expired",
      lifecycle_status: "active",
      fingerprint: "fp-" + i,
      not_after: "2026-08-24T11:58:10Z",
    }));
    const initial = await apiMock.certificateHealth();
    apiMock.certificateHealth.mockResolvedValue({ ...initial, summary: { ...initial.summary, total: 73, expired: 36 } });
    apiMock.certificatePage.mockResolvedValue({ items, next_cursor: "more-on-another-page" });
    renderPage();
    const queue = within(await screen.findByRole("table", { name: "Certificate action queue" }));
    const expand = screen.getByRole("button", { name: "Show all 12 loaded actions" });
    expect(expand).toHaveAttribute("aria-expanded", "false");
    expect(queue.getAllByText("Certificate is expired")).toHaveLength(10);
    fireEvent.click(expand);
    expect(expand).toHaveAttribute("aria-expanded", "true");
    expect(queue.getAllByText("Certificate is expired")).toHaveLength(12);
    for (const item of items) expect(queue.getByText("certificate/" + item.id)).toBeVisible();
    expect(screen.getByText("36", { selector: "[data-metric='expired']" })).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Show the first 10 actions" }));
    expect(queue.getAllByText("Certificate is expired")).toHaveLength(10);
    expect(inventoryReads()).toHaveLength(1);
  });

  it("reads the queue and the counts from the whole inventory, not from the rows on the page", async () => {
    const [owner] = await apiMock.owners();
    const row = (id: string, extra = {}) => ({
      id,
      tenant_id: "tenant-1",
      owner_id: owner.id,
      subject: `CN=${id}.example.test`,
      status: "active",
      fingerprint: "fp-" + id,
      // An hour of life: due soon, and renewed without anybody.
      not_after: "2026-08-24T13:00:00Z",
      ...extra,
    });
    const page = Array.from({ length: 20 }, (_, i) => row("site-" + i));
    const initial = await apiMock.certificateHealth();
    const health = (needs_action: number) => ({
      ...initial,
      without_owner: 7,
      expiring_by_15_days: [40, 0, 3, 0, 0, 0],
      renewal: { automatic: 1240, manual: 3, manual_expiring_47d: 0, needs_action },
    });
    apiMock.certificateHealth.mockResolvedValue(health(0));
    apiMock.certificatePage.mockImplementation(async (options?: { needsAction?: boolean }) =>
      options?.needsAction ? { items: [] } : { items: page, next_cursor: "more" },
    );
    const quiet = renderPage();
    const cockpit = within(await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" }));
    expect(await cockpit.findByText("No certificate needs action. trstctl renews 1,240.")).toBeInTheDocument();
    expect(cockpit.getByText("7", { selector: "[data-metric='owner-gaps']" })).toBeInTheDocument();
    const windows = within(cockpit.getByRole("table", { name: "Certificate work arrival data" })).getAllByRole("cell");
    expect(windows.map((cell) => cell.textContent)).toEqual(["40", "0", "3", "0", "0", "0"]);
    quiet.unmount();

    apiMock.certificateHealth.mockResolvedValue({
      ...health(0),
      renewal: { automatic: 0, client_renewed: 9, manual: 0, manual_expiring_47d: 0, needs_action: 0 },
    });
    const devicesView = renderPage();
    const devices = within(await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" }));
    expect(
      await devices.findByText(
        "No certificate needs action. 9 are renewed by whatever asked for them: a device or client that enrolled over ACME, EST, SCEP or CMP, or a Kubernetes cluster, including cert-manager and the trstctl controller. trstctl does not renew these itself. It tells you when one is late.",
      ),
    ).toBeInTheDocument();
    devicesView.unmount();

    apiMock.certificateHealth.mockResolvedValue(health(130));
    const beyond = row("beyond-the-page", { status: "expired", lifecycle_status: "active", not_after: "2026-08-20T12:00:00Z" });
    apiMock.certificatePage.mockImplementation(async (options?: { needsAction?: boolean }) =>
      options?.needsAction ? { items: [beyond], next_cursor: "more" } : { items: page, next_cursor: "more" },
    );
    renderPage();
    expect(await screen.findByText(/^130 certificates need action/)).toBeInTheDocument();
    const queue = within(screen.getByRole("table", { name: "Certificate action queue" }));
    expect(queue.getAllByRole("row")).toHaveLength(2);
    expect(queue.getByText("beyond-the-page.example.test")).toBeInTheDocument();
  });

  it("updates a short-lived deadline when expiry passes while the page stays open", async () => {
    // This test owns the clock: coverage/instrumentation latency must not
    // advance a 500 ms lifetime before the initial assertion observes it.
    vi.useFakeTimers({ shouldAdvanceTime: false });
    vi.setSystemTime(new Date("2026-08-24T12:00:00Z"));
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "brief-cert",
          tenant_id: "tenant-1",
          subject: "CN=brief.test",
          status: "active",
          fingerprint: "brief-fp",
          not_after: "2026-08-24T12:00:00.500Z",
        },
      ],
    });
    await act(async () => {
      renderPage();
    });
    const queue = screen.getByRole("table", { name: "Certificate action queue" });
    expect(within(queue).getByText("Expires in under 1 min")).toBeInTheDocument();
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(within(queue).getByText("Already expired")).toBeInTheDocument();
    expect(within(queue).queryByText("Expires today")).not.toBeInTheDocument();
  });

  it("refreshes server totals at expiry without counting only the loaded certificate page", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    vi.setSystemTime(new Date("2026-08-24T12:00:00Z"));
    const initial = await apiMock.certificateHealth();
    apiMock.certificateHealth
      .mockClear()
      .mockResolvedValueOnce({ ...initial, summary: { ...initial.summary, total: 100, expired: 0 } })
      .mockImplementation(async () => ({ ...initial, generated_at: new Date().toISOString(), summary: { ...initial.summary, total: 100, expired: 38 } }));
    apiMock.certificatePage.mockResolvedValue({
      items: [{ id: "brief", subject: "CN=brief.test", status: "active", fingerprint: "brief-fp", not_after: "2026-08-24T12:00:00.500Z" }],
      next_cursor: "more-pages",
    });
    await act(async () => {
      renderPage();
      await vi.advanceTimersByTimeAsync(25);
    });
    const cockpit = screen.getByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(cockpit.querySelector('[data-metric="expired"]')).toHaveTextContent("0");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1100);
    });
    expect(within(cockpit).getByText("Already expired")).toBeInTheDocument();
    expect(apiMock.certificateHealth).toHaveBeenCalledTimes(2);
    // React commits the clock effect at the end of act; deliver the query
    // notification scheduled by that effect in a separate timer turn.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(25);
    });
    expect(cockpit.querySelector('[data-metric="expired"]')).toHaveTextContent("38");
    expect(apiMock.certificateHealth).toHaveBeenCalledTimes(2);
    expect(apiMock.owners).toHaveBeenCalledTimes(1);
    expect(apiMock.notificationChannels).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(31_000);
    });
    expect(apiMock.certificateHealth).toHaveBeenCalledTimes(3);
    expect(inventoryReads()).toHaveLength(1);
  });

  it("makes failed expiry refresh unavailable instead of presenting a stale safe zero", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    const initial = await apiMock.certificateHealth();
    apiMock.certificateHealth
      .mockClear()
      .mockResolvedValueOnce({ ...initial, summary: { ...initial.summary, expired: 0 } })
      .mockRejectedValue(new Error("dependency unavailable"));
    await act(async () => {
      renderPage();
      await vi.advanceTimersByTimeAsync(25);
    });
    const cockpit = screen.getByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(cockpit.querySelector('[data-metric="expired"]')).toHaveTextContent("0");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(32_000);
    });
    expect(within(cockpit).getByText(/Expiry totals are unavailable/)).toBeInTheDocument();
    expect(cockpit.querySelector('[data-metric="expired"]')).not.toHaveTextContent(/^0$/);
    expect(screen.getByRole("table", { name: "Inventoried certificates" })).toBeInTheDocument();
  });

  it("counts the complete owner-gap population while keeping the visible work queue bounded", async () => {
    const certificates = Array.from({ length: 12 }, (_, index) => ({
      id: `cert-unowned-${index}`,
      tenant_id: "tenant-1",
      subject: `CN=service-${index}.prod.example`,
      issuer: "CN=Production CA",
      status: "active",
      fingerprint: `fp-unowned-${index}`,
      not_after: "2026-08-30T12:00:00Z",
      deployment_location: "production",
    }));
    apiMock.certificatePage.mockResolvedValue({ items: certificates });
    apiMock.certificateHealth.mockResolvedValue({
      generated_at: "2026-08-24T12:00:00Z",
      inventory_path: "/api/v1/certificates",
      expiring_path: "/api/v1/certificates?expiring_before=2026-09-23T12:00:00Z",
      expiry_buckets: [],
      source_breakdown: [],
      expiring: [],
      summary: {
        total: 12,
        active: 12,
        expired: 0,
        expiring_7d: 12,
        expiring_30d: 12,
        expiring_90d: 12,
        revoked: 0,
        superseded: 0,
        external_source_count: 0,
        imported_count: 0,
        discovered_count: 0,
        unknown_expiry_count: 0,
        health: "critical",
      },
    });

    renderPage();
    const cockpit = await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(within(cockpit).getByText(/12 certificates need action/i)).toBeInTheDocument();
    expect(within(cockpit).getByText("12", { selector: "[data-metric='owner-gaps']" })).toBeInTheDocument();
    expect(within(within(cockpit).getByRole("table", { name: "Certificate action queue" })).getAllByRole("row")).toHaveLength(11);
  });

  it("keeps a certificate-only operator on allowed evidence without reporting false zeroes", async () => {
    const state = renderHook(auth.useAuth).result.current;
    const session = vi.spyOn(auth, "useAuth").mockReturnValue({
      ...state,
      user: { tenant_id: "tenant-1", subject: "cert-reader", permissions: ["certs:read", "certs:write"] },
    });
    try {
      renderPage();
      const area = within(await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" }));
      await area.findByRole("table", { name: "Certificate action queue" });
      for (const call of [
        apiMock.owners,
        apiMock.identities,
        apiMock.rotationRuns,
        apiMock.connectorDeliveries,
        apiMock.notifications,
        apiMock.notificationChannels,
        apiMock.notificationRoutingPolicies,
      ]) {
        expect(call).not.toHaveBeenCalled();
      }
      expect(area.getByText(/Renewal failures were not checked/)).toBeVisible();
      expect(area.getByText(/Deployment failures were not checked/)).toBeVisible();
      expect(area.queryByText(/0 renewals failed|0 deployments|0 urgent alerts/i)).not.toBeInTheDocument();
      for (const link of area.getAllByRole("link")) expect(link.getAttribute("href")).toMatch(/^\/certificates(\?|$)/);
      const row = area.getByRole("row", { name: /checkout\.prod\.example/i });
      expect(within(row).getByRole("link", { name: "Review certificate" })).toHaveAttribute("href", "/certificates?fingerprint=fp-expired");
      apiMock.getCertificateByFingerprint.mockResolvedValue({
        id: "cert-expired",
        tenant_id: "tenant-1",
        subject: "CN=checkout.prod.example",
        fingerprint: "fp-expired",
        status: "active",
      });
      fireEvent.click(within(row).getByRole("link", { name: "Review certificate" }));
      const drawer = await screen.findByRole("dialog", { name: /Certificate details/i });
      await within(drawer).findByRole("link", { name: "Review revocation" });
      expect(apiMock.getCertificateByFingerprint).toHaveBeenCalledWith("fp-expired");
      for (const link of within(drawer).getAllByRole("link")) expect(link.getAttribute("href")).toMatch(/^\/certificates([?/]|$)/);
    } finally {
      session.mockRestore();
    }
  });

  it("preserves verified renewal failures if delivery evidence is unavailable", async () => {
    apiMock.connectorDeliveries.mockRejectedValue(new Error("unavailable"));
    renderPage();
    const area = within(await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" }));
    await area.findByText("1 renewal failed");
    expect(apiMock.connectorDeliveries).toHaveBeenCalled();
    expect(area.getByText(/Deployment failures were not checked/)).toBeVisible();
    expect(area.queryByText(/0 deployments/)).not.toBeInTheDocument();
    expect(area.getByText(/The outcome chart needs/)).toBeVisible();
  });

  it("shows measured zeroes when every contributing read returned an empty list", async () => {
    apiMock.connectorDeliveries.mockResolvedValue({ items: [] });
    apiMock.rotationRuns.mockResolvedValue({ items: [] });
    renderPage();
    const area = within(await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" }));
    await area.findByText("0 renewals failed");
    expect(area.getByText(/^0 deployments/)).toBeVisible();
    expect(area.queryByText(/The outcome chart needs/)).not.toBeInTheDocument();
  });

  it("labels owner coverage as not checked when its tenant evidence API is unavailable", async () => {
    apiMock.owners.mockRejectedValue(new Error("owner projection unavailable"));
    renderPage();
    const cockpit = await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(within(cockpit).getByText("Not checked", { selector: "[data-metric='owner-gaps']" })).toBeInTheDocument();
  });
  it("keeps a superseded discovery baseline out of the work queue and the arrival bins (DP2-030)", async () => {
    vi.setSystemTime(new Date("2026-08-24T12:00:00Z"));
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "cert-baseline",
          tenant_id: "tenant-1",
          subject: "CN=superseded.partner-lab.example",
          issuer: "CN=Old Vendor CA",
          // The listener now verifiably serves its managed certificate; this observed
          // baseline is retired, so its missing owner and its expiry tomorrow are not work.
          status: "superseded",
          fingerprint: "fp-baseline",
          not_after: "2026-08-25T12:00:00Z",
          deployment_location: "127.0.0.1:10443",
          attributes: {},
        },
      ],
    });
    apiMock.certificateHealth.mockResolvedValue({
      generated_at: "2026-08-24T12:00:00Z",
      inventory_path: "/api/v1/certificates",
      expiring_path: "/api/v1/certificates?expiring_before=2026-09-23T12:00:00Z",
      expiry_buckets: [],
      source_breakdown: [],
      expiring: [],
      summary: {
        total: 1,
        active: 0,
        expired: 0,
        expiring_7d: 0,
        expiring_30d: 0,
        expiring_90d: 0,
        revoked: 0,
        superseded: 1,
        external_source_count: 1,
        imported_count: 0,
        discovered_count: 1,
        unknown_expiry_count: 0,
        health: "ok",
      },
    });
    renderPage();
    const cockpit = await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" });
    const arrival = within(cockpit).getByRole("table", { name: "Certificate work arrival data" });
    expect(within(arrival).getByRole("row", { name: /^0–14 days/ })).toHaveTextContent(/0–14 days\s*0$/);
    expect(within(cockpit).queryByText(/superseded\.partner-lab\.example/)).toBeNull();
  });
  it("counts a certificate in its 30th day once: within 30 days and in the 15–29 bin, never under 30–44 (DP2-012)", async () => {
    vi.setSystemTime(new Date("2026-08-24T12:00:00Z"));
    apiMock.certificatePage.mockResolvedValue({
      items: [
        {
          id: "cert-day30",
          tenant_id: "tenant-1",
          subject: "CN=edge.partner-lab.example",
          issuer: "CN=Issuing CA",
          status: "active",
          fingerprint: "fp-day30",
          // 29 days 23 hours out: within 30 days by the served half-open rule, and
          // "30 days" once rounded up for display. It must be counted exactly once.
          not_after: "2026-09-23T11:00:00Z",
          owner_id: "team-platform",
          deployment_location: "127.0.0.1:10443",
          attributes: { team_id: "team-platform" },
        },
      ],
    });
    apiMock.certificateHealth.mockResolvedValue({
      generated_at: "2026-08-24T12:00:00Z",
      inventory_path: "/api/v1/certificates",
      expiring_path: "/api/v1/certificates?expiring_before=2026-09-23T12:00:00Z",
      expiry_buckets: [],
      source_breakdown: [],
      expiring: [],
      summary: {
        total: 1,
        active: 1,
        expired: 0,
        expiring_7d: 0,
        expiring_30d: 1,
        expiring_90d: 1,
        revoked: 0,
        superseded: 0,
        external_source_count: 0,
        imported_count: 0,
        discovered_count: 0,
        unknown_expiry_count: 0,
        health: "critical",
      },
    });
    renderPage();
    const cockpit = await screen.findByRole("region", { name: "Certificate Lifecycle cockpit" });
    expect(within(cockpit).getByText("1", { selector: "[data-metric='expiring-30d']" })).toBeInTheDocument();
    const arrival = within(cockpit).getByRole("table", { name: "Certificate work arrival data" });
    expect(within(arrival).getByRole("row", { name: /^15–29 days/ })).toHaveTextContent(/15–29 days\s*1$/);
    expect(within(arrival).getByRole("row", { name: /^30–44 days/ })).toHaveTextContent(/30–44 days\s*0$/);
  });
});
