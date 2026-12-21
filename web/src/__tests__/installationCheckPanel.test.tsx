import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { InstallationCheckPanel } from "@/components/certs/InstallationCheckPanel";
import { ApiError } from "@/lib/api";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    connectorTargets: vi.fn(),
    getInstallationCheck: vi.fn(),
    previewInstallationCheck: vi.fn(),
    requestInstallationCheck: vi.fn(),
    bindIdentityConnectorTarget: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const identity = "6b9f7c2e-1d3a-4c5b-8e7f-0a1b2c3d4e5f";
const agent = "41cd512b-3d03-4a40-80ed-cd71545ecbe1";
const target = {
  id: "0f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a",
  name: "payments-nginx",
  connector: "nginx",
  enabled: true,
  revision_id: "rev-1",
  tenant_id: "11111111-1111-1111-1111-111111111111",
  created_at: "2026-12-21T00:00:00Z",
  config: { executor: "agent", required_agent_id: agent, verify_address: "127.0.0.1:8443", verify_server_name: "payments.svc" },
};
const fingerprint = "a".repeat(64);

const readyPreview = {
  ready: true,
  reasons: [],
  identity_id: identity,
  target_id: target.id,
  target_name: target.name,
  connector: "nginx",
  verify_address: "127.0.0.1:8443",
  server_name: "payments.svc",
  fingerprint,
  key_origin: "requester",
  renewal_key: "host_generated" as const,
  review_sha256: "b".repeat(64),
  checks: ["The installed certificate file holds this exact leaf (SHA-256 fingerprint)."],
  renewal_key_options: [
    { value: "unchanged" as const, label: "Keep my key and renew manually", consequence: "Automatic renewal stays off." },
    {
      value: "host_generated" as const,
      label: "Let the host agent create a new key at each renewal",
      consequence: "This replaces the key you created. The current pair is kept as the rollback copy.",
    },
  ],
};

const check = (status: "queued" | "verified" | "failed", extra: Record<string, unknown> = {}) => ({
  check_id: "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d",
  identity_id: identity,
  certificate_id: "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
  fingerprint,
  target_id: target.id,
  target_revision: "rev-1",
  agent_id: agent,
  connector: "nginx",
  verify_address: "127.0.0.1:8443",
  server_name: "payments.svc",
  renewal_key: "host_generated" as const,
  requested_by: "eval-admin",
  requested_at: "2026-12-21T00:00:00Z",
  status,
  explanation: status === "verified" ? "The host agent found this certificate installed with its matching key." : "Waiting for the host agent.",
  managed_renewal: status === "verified",
  ...extra,
});

describe("installation check before managed renewal", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMock.connectorTargets.mockResolvedValue({ items: [target, { ...target, id: "c0ffee00-0000-4000-8000-000000000000", name: "inline", config: {} }] });
    apiMock.getInstallationCheck.mockRejectedValue(new ApiError(404, "{}"));
  });

  it("asks for an explicit key choice, shows the consequence and runs the reviewed check", async () => {
    apiMock.previewInstallationCheck.mockResolvedValue(readyPreview);
    apiMock.requestInstallationCheck.mockResolvedValue(check("verified", { next_step: "Managed renewal is on." }));
    render(<InstallationCheckPanel identityId={identity} identityStatus="issued" boundTargetId={target.id} canWrite canIssue />);
    const select = await screen.findByRole("combobox");
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(2));
    expect(select).toHaveValue(target.id);
    fireEvent.click(screen.getByRole("radio", { name: /Let the host agent create a new key/ }));
    fireEvent.click(screen.getByRole("button", { name: "Review installation check" }));
    await screen.findByText(/This replaces the key you created/);
    expect(apiMock.previewInstallationCheck).toHaveBeenCalledWith(identity, target.id, "host_generated");
    fireEvent.click(screen.getByRole("button", { name: "Run installation check" }));
    await screen.findByText("Managed renewal is on.");
    const [id, input, key] = apiMock.requestInstallationCheck.mock.calls[0]!;
    expect(id).toBe(identity);
    expect(input).toEqual({ target_id: target.id, renewal_key: "host_generated", review_sha256: readyPreview.review_sha256 });
    expect(typeof key).toBe("string");
    expect(screen.getByText("Verified on the listener")).toBeInTheDocument();
  });

  it("offers binding first and shows why a check cannot run", async () => {
    apiMock.previewInstallationCheck.mockResolvedValue({
      ...readyPreview,
      ready: false,
      review_sha256: undefined,
      reasons: ["Bind this certificate to the destination where it is installed, then check again."],
    });
    apiMock.bindIdentityConnectorTarget.mockResolvedValue({ id: identity });
    const changed = vi.fn();
    render(<InstallationCheckPanel identityId={identity} identityStatus="issued" canWrite canIssue onChanged={changed} />);
    const select = await screen.findByRole("combobox");
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(2));
    fireEvent.change(select, { target: { value: target.id } });
    fireEvent.click(screen.getByRole("button", { name: "Bind to this destination" }));
    await waitFor(() => expect(apiMock.bindIdentityConnectorTarget).toHaveBeenCalledWith(identity, { target_id: target.id }));
    expect(changed).toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Review installation check" }));
    await screen.findByText(/Bind this certificate to the destination where it is installed/);
    expect(screen.queryByRole("button", { name: "Run installation check" })).toBeNull();
  });

  it("does not offer managed renewal without certs:issue and stays read-only without write access", async () => {
    const { unmount } = render(<InstallationCheckPanel identityId={identity} identityStatus="issued" boundTargetId={target.id} canWrite canIssue={false} />);
    await screen.findByRole("combobox");
    fireEvent.click(screen.getByRole("radio", { name: /Let the host agent create a new key/ }));
    expect(screen.getByText(/needs certs:issue/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Review installation check" })).toBeDisabled();
    unmount();
    apiMock.getInstallationCheck.mockResolvedValue(check("failed", { failure_code: "listener_mismatch", next_step: "Reload the service." }));
    render(<InstallationCheckPanel identityId={identity} identityStatus="issued" boundTargetId={target.id} canWrite={false} canIssue={false} />);
    await screen.findByText("Reload the service.");
    expect(screen.getByText("Check failed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Review installation check" })).toBeNull();
  });

  it("restores the recorded key choice and shows the observation time in the console format", async () => {
    apiMock.getInstallationCheck.mockResolvedValue(
      check("verified", { observed_at: "2026-12-21T09:26:29+05:30", evidence_digest: "c".repeat(64), next_step: "Managed renewal is on." }),
    );
    render(<InstallationCheckPanel identityId={identity} identityStatus="deployed" boundTargetId={target.id} canWrite canIssue />);
    await screen.findByText("Managed renewal is on.");
    expect(screen.getByRole("radio", { name: /Let the host agent create a new key/ })).toBeChecked();
    expect(screen.queryByText("2026-12-21T09:26:29+05:30")).toBeNull();
    expect(screen.getByText(/2026/)).toBeInTheDocument();
  });
});
