import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, cleanup, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { IdentityCertificateEvidence } from "@/pages/identities/IdentityCertificateEvidence";
import { formatDateTime } from "@/i18n/format";
import { IntlProvider, useTranslation } from "@/i18n/I18nProvider";

const { read, detail, retry, actor } = vi.hoisted(() => ({
  read: vi.fn(),
  detail: vi.fn(),
  retry: vi.fn(),
  actor: { tenant_id: "qa", subject: "owner", permissions: ["connectors:write"] },
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: actor }) }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, identityDeploymentEvidence: read, connectorDelivery: detail, retryHostDelivery: retry } };
});
const fixture = () => ({
  identity_id: "selected",
  read_at: "2030-01-01T10:05:00Z",
  receipt: {
    id: "restored-receipt",
    identity_id: "selected",
    fingerprint: "exact-restored-leaf",
    status: "rolled_back",
    connector: "traefik",
    target: "same-endpoint",
    updated_at: "2030-01-01T10:00:00Z",
  },
  certificate: {
    id: "exact-certificate",
    fingerprint: "exact-restored-leaf",
    serial: "abcd",
    status: "superseded",
    not_before: "2030-01-01T09:00:00Z",
    not_after: "2030-01-02T09:00:00Z",
  },
});
function TimeZoneControl() {
  const { setTimeZone } = useTranslation();
  return <button onClick={() => setTimeZone("UTC")}>Use UTC for evidence</button>;
}
function show(timeZone = "UTC") {
  return render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US" initialTimeZone={timeZone}>
        <AppQueryProvider>
          <IdentityCertificateEvidence identityId="selected" />
          <TimeZoneControl />
        </AppQueryProvider>
      </IntlProvider>
    </MemoryRouter>,
  );
}
describe("exact certificate evidence in identity detail", () => {
  beforeEach(() => {
    cleanup();
    read.mockReset();
    detail.mockReset();
    retry.mockReset();
    actor.permissions = ["connectors:write"];
  });
  const failedHost = () => {
    const base = fixture();
    const receipt = {
      ...base.receipt,
      tenant_id: "qa",
      destination: "connector.deploy",
      connector: "nginx",
      attempts: 1,
      outbox_id: 327,
      status: "delivered",
      reason: "agent_delivered_verification_failed",
      idempotency_key: "initial",
    };
    const review = { identity_id: receipt.identity_id, fingerprint: receipt.fingerprint, target_id: "destination-id", target_revision: "original", attempt: 1 };
    const evidence = { ...base, receipt, certificate: { ...base.certificate, status: "active" } };
    read.mockResolvedValue(evidence);
    detail.mockResolvedValue({ ...receipt, retry: review });
    return { evidence, receipt, review };
  };
  it("shows the failed check and retries the exact delivery from the drawer without a new issuance", async () => {
    const { evidence, receipt, review } = failedHost();
    const user = userEvent.setup();
    show();
    const badge = await screen.findByText(/same-endpoint/);
    expect(badge).toHaveTextContent("Verification failed");
    expect(badge).not.toHaveTextContent(/delivered/i);
    const action = await screen.findByRole("button", { name: "Retry delivery" });
    expect(detail).toHaveBeenCalledWith(receipt.id);
    expect(screen.getByText(/no new order/i)).toHaveTextContent(receipt.target);
    const recovery = screen.getByRole("region", { name: "Listener verification failed" });
    expect(within(recovery).getByText(receipt.fingerprint)).toBeVisible();
    expect(badge.querySelector('[data-status-value="verify_failed"] [data-status-dot="critical"]')).toBeInTheDocument();
    expect(retry).not.toHaveBeenCalled();
    const verified = { ...receipt, status: "verified", reason: "endpoint_serving_deployed_identity", attempts: 2 };
    retry.mockResolvedValue({ status: "queued", receipt_id: receipt.id, retry: review });
    detail.mockResolvedValue({ ...receipt, retry_pending: true });
    await user.click(action);
    expect(retry).toHaveBeenCalledWith(receipt.id, review, expect.any(String));
    expect(await within(recovery).findByText(/Waiting for a new listener check/)).toBeVisible();
    expect(badge).toHaveTextContent("Verification failed");
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
    detail.mockResolvedValue(verified);
    read.mockResolvedValue({ ...evidence, receipt: verified });
    await user.click(await screen.findByRole("button", { name: "Check result" }));
    expect(await screen.findByText(/^verified$/i)).toBeInTheDocument();
    expect(screen.queryByText("Verification failed")).not.toBeInTheDocument();
    expect(retry).toHaveBeenCalledTimes(1);
  });
  it.each(["superseded", "revoked"])("keeps the failure visible without retrying a %s certificate", async (status) => {
    const { evidence } = failedHost();
    evidence.certificate.status = status;
    read.mockResolvedValue(evidence);
    show();
    expect(await screen.findByText("Verification failed")).toBeInTheDocument();
    expect(detail).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
  });
  it("does not offer a retry to a viewer", async () => {
    failedHost();
    actor.permissions = [];
    show();
    expect(await screen.findByText("Verification failed")).toBeInTheDocument();
    await screen.findByRole("button", { name: "Check result" });
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
    expect(retry).not.toHaveBeenCalled();
  });
  it("withholds a retry on stale or conflicting receipt identity", async () => {
    const { receipt, review } = failedHost();
    detail.mockResolvedValue({ ...receipt, identity_id: "other", retry: review });
    show();
    await screen.findByRole("alert");
    expect(screen.getByText("Verification failed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
    expect(retry).not.toHaveBeenCalled();
  });
  it("uses the operator's time zone for all evidence dates and updates when the preference changes", async () => {
    read.mockResolvedValue(fixture());
    const user = userEvent.setup();
    show("America/New_York");
    await screen.findByRole("link", { name: "Review this certificate and revocation" });
    expect(screen.getByText(/Jan 1, 2030,\s4:00\sAM/)).toBeInTheDocument();
    expect(screen.getByText(/Jan 2, 2030,\s4:00\sAM/)).toBeInTheDocument();
    expect(screen.getByText(/same-endpoint/)).toHaveTextContent(/Jan 1, 2030,\s5:00\sAM/);
    await user.click(screen.getByRole("button", { name: "Use UTC for evidence" }));
    expect(screen.getByText(/Jan 1, 2030,\s9:00\sAM/)).toBeInTheDocument();
    expect(screen.getByText(/Jan 2, 2030,\s9:00\sAM/)).toBeInTheDocument();
    expect(screen.getByText(/same-endpoint/)).toHaveTextContent(/Jan 1, 2030,\s10:00\sAM/);
  });
  it.each(["superseded", "revoked"])("shows dates and exact certificate link without hiding a %s leaf or claiming current service", async (status) => {
    const data = fixture();
    data.certificate.status = status;
    read.mockResolvedValue(data);
    show();
    const link = await screen.findByRole("link", { name: "Review this certificate and revocation" });
    expect(link).toHaveAttribute("href", "/certificates?tab=crlct&certificate_id=exact-certificate");
    expect(read).toHaveBeenCalledWith("selected");
    expect(screen.getByText(formatDateTime(data.certificate.not_after))).toBeInTheDocument();
    expect(screen.getByText(formatDateTime(data.certificate.not_before))).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`^${status}$`, "i"))).toBeInTheDocument();
    expect(screen.getByText(/historical evidence; a replacement or target change/)).toBeInTheDocument();
    expect(screen.getByText(/same-endpoint/)).toHaveTextContent(formatDateTime(data.receipt.updated_at));
  });
  it("distinguishes missing deployment from missing certificate metadata", async () => {
    read.mockResolvedValue({ identity_id: "selected", read_at: fixture().read_at });
    const view = show();
    await screen.findByText("No completed certificate deployment is recorded for this identity.");
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
    view.unmount();
    read.mockResolvedValue({ ...fixture(), certificate: undefined });
    show();
    await screen.findByText("The completed receipt has no matching certificate metadata.");
    expect(screen.getByText(/same-endpoint/)).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });
  it.each(["identity", "receipt", "fingerprint"])("refuses mismatched %s evidence", async (field) => {
    const data = fixture();
    if (field === "identity") data.identity_id = "other";
    if (field === "receipt") data.receipt.identity_id = "other";
    if (field === "fingerprint") data.certificate.fingerprint = "other";
    read.mockResolvedValue(data);
    show();
    await screen.findByRole("alert");
    expect(screen.getByText("Certificate evidence does not match this identity and deployment receipt.")).toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });
  it("retries a failed read without turning failure into empty evidence", async () => {
    read.mockRejectedValueOnce(new Error("Access denied")).mockResolvedValueOnce(fixture());
    const user = userEvent.setup();
    show();
    await screen.findByText("Access denied");
    expect(screen.queryByText(/No completed certificate deployment/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Reload certificate evidence" }));
    await screen.findByRole("link", { name: "Review this certificate and revocation" });
    expect(read).toHaveBeenCalledTimes(2);
  });
});
