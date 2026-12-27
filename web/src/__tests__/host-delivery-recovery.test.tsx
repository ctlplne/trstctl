import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { api, type ConnectorDelivery, type HostDeliveryRetry } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { HostDeliveryRecovery } from "@/pages/connectors/HostDeliveryRecovery";

const auth = vi.hoisted(() => ({ user: { tenant_id: "tenant-a", subject: "operator", permissions: ["connectors:write"] } }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
vi.mock("@/lib/api", () => ({ api: { connectorDelivery: vi.fn(), retryHostDelivery: vi.fn() } }));

const review: HostDeliveryRetry = { target_id: "third", target_revision: "rev-3", identity_id: "orders-3", attempt: 1, fingerprint: "b".repeat(64) };
const stale: ConnectorDelivery = {
  tenant_id: "tenant-a",
  id: "failed",
  identity_id: review.identity_id,
  connector: "nginx",
  destination: "connector.deploy",
  target: "orders-3",
  status: "verify_failed",
  reason: "endpoint_serving_fingerprint_mismatch",
  attempts: 1,
  created_at: "2026-12-16T00:00:00Z",
  updated_at: "2026-12-16T00:00:00Z",
  fingerprint: review.fingerprint,
  idempotency_key: "original:verified",
};
const initial = { ...stale, retry: review };
const accepted = { receipt_id: stale.id, status: "queued" as const, retry: review };
const recovered: ConnectorDelivery = { ...stale, status: "verified", reason: "endpoint_serving_deployed_identity", attempts: 2 };

function show() {
  const changed = vi.fn();
  render(
    <AppQueryProvider>
      <HostDeliveryRecovery initial={stale} onResult={changed} />
    </AppQueryProvider>,
  );
  return changed;
}

describe("host delivery recovery", () => {
  beforeEach(() => {
    auth.user.permissions = ["connectors:write"];
    vi.mocked(api.connectorDelivery).mockReset().mockResolvedValue(initial);
    vi.mocked(api.retryHostDelivery).mockReset().mockResolvedValue(accepted);
  });
  it("keeps the failed check visible until a later attempt verifies that same listener", async () => {
    const user = userEvent.setup();
    vi.mocked(api.connectorDelivery)
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce({ ...stale, retry_pending: true })
      .mockResolvedValue(recovered);
    const changed = show();
    await user.click(await screen.findByRole("button", { name: "Retry delivery" }));
    expect(api.retryHostDelivery).toHaveBeenCalledWith("failed", review, expect.any(String));
    await screen.findByText(/Waiting for a new listener check/);
    expect(changed).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
    await user.click(await screen.findByRole("button", { name: "Check result" }));
    await waitFor(() => expect(changed).toHaveBeenCalledWith(recovered));
    expect(api.retryHostDelivery).toHaveBeenCalledTimes(1);
  });
  it("does not repeat a command with a new key after a lost response", async () => {
    const user = userEvent.setup();
    vi.mocked(api.retryHostDelivery).mockRejectedValueOnce(new Error("lost"));
    show();
    await user.click(await screen.findByRole("button", { name: "Retry delivery" }));
    await screen.findByRole("alert");
    await user.click(await screen.findByRole("button", { name: "Retry delivery" }));
    const calls = vi.mocked(api.retryHostDelivery).mock.calls;
    expect(calls).toHaveLength(2);
    expect(calls[0][2]).toBeTruthy();
    expect(calls[1][2]).toBe(calls[0][2]);
  });
  it("stops reporting a queued retry when the destination changes before the host takes the job", async () => {
    vi.mocked(api.connectorDelivery)
      .mockResolvedValueOnce(initial)
      .mockResolvedValueOnce({ ...stale, retry_pending: true })
      .mockResolvedValue(stale);
    const changed = show();
    await userEvent.click(await screen.findByRole("button", { name: "Retry delivery" }));
    await screen.findByText(/Waiting for a new listener check/);
    await userEvent.click(await screen.findByRole("button", { name: "Check result" }));
    await screen.findByText(/cannot be repeated on the original host/);
    expect(screen.queryByText(/Waiting for a new listener check/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
    expect(changed).not.toHaveBeenCalled();
  });
  it("shows a read-only operator the failure without offering a write", async () => {
    auth.user.permissions = ["connectors:read"];
    show();
    await screen.findByText(/connectors:write/);
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
  });
  it.each([
    { tenant_id: "elsewhere" },
    { target: "orders-2" },
    { identity_id: "other" },
    { id: "other" },
    { fingerprint: "changed" },
    { retry: { ...review, attempt: 3 } },
    { retry: { ...review, fingerprint: "changed" } },
  ])("refuses a changed receipt %o", async (change) => {
    vi.mocked(api.connectorDelivery).mockResolvedValue({ ...initial, ...change });
    show();
    await screen.findByRole("alert");
    expect(screen.queryByRole("button", { name: "Retry delivery" })).not.toBeInTheDocument();
    expect(api.retryHostDelivery).not.toHaveBeenCalled();
  });
  it("requires a new review after a second failed attempt", async () => {
    vi.mocked(api.connectorDelivery).mockResolvedValue({ ...initial, attempts: 2, retry: { ...review, attempt: 2 } });
    const changed = show();
    await waitFor(() => expect(changed).toHaveBeenCalledWith(expect.objectContaining({ attempts: 2 })));
    expect(api.retryHostDelivery).not.toHaveBeenCalled();
  });
  it("does not call another host's response a queued retry", async () => {
    vi.mocked(api.retryHostDelivery).mockResolvedValue({ ...accepted, retry: { ...review, target_id: "other" } });
    show();
    await userEvent.click(await screen.findByRole("button", { name: "Retry delivery" }));
    await screen.findByRole("alert");
    expect(screen.queryByText(/Waiting for a new listener check/)).not.toBeInTheDocument();
  });

  it.each([
    ["target_refused", "The new certificate waits to be delivered", /again by itself/],
    ["native_delivery_failed", "The new certificate did not arrive", /stopped delivering/],
  ])("offers a retry of a delivery that trstctl makes itself (%s)", async (reason, title, help) => {
    const own: ConnectorDelivery = { ...stale, connector: "aws-acm", target: "shop", status: "failed", reason };
    vi.mocked(api.connectorDelivery).mockResolvedValue({ ...own, retry: review });
    vi.mocked(api.retryHostDelivery).mockResolvedValue(accepted);
    render(
      <AppQueryProvider>
        <HostDeliveryRecovery initial={own} onResult={vi.fn()} />
      </AppQueryProvider>,
    );
    expect(screen.getByRole("heading", { name: title })).toBeInTheDocument();
    expect(await screen.findByText(help)).toBeInTheDocument();
    vi.mocked(api.connectorDelivery).mockResolvedValue({ ...own, retry_pending: true });
    await userEvent.click(screen.getByRole("button", { name: "Retry delivery" }));
    expect(api.retryHostDelivery).toHaveBeenCalledWith(own.id, review, expect.any(String));
    expect(await screen.findByText(/until the target has the certificate/)).toBeInTheDocument();
  });
});
