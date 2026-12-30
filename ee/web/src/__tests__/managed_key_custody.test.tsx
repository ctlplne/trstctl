// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RbacProvider } from "@/components/rbac";
import { ToastProvider } from "@/components/ToastProvider";
import { ApiError } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";
import { ManagedKeyCustodyWorkspace } from "../pages/cahierarchy/CAHierarchyCustodyParts";

const session = vi.hoisted(() => ({
  tenant_id: "tenant-a",
  subject: "eval-admin",
  permissions: ["issuers:read", "issuers:write"],
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: session }) }));

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    editions: vi.fn(),
    managedKeyCustody: vi.fn(),
    listManagedKeys: vi.fn(),
    getManagedKey: vi.fn(),
    getManagedKeyOperation: vi.fn(),
    verifyManagedKeyCustody: vi.fn(),
    previewManagedKeyGeneration: vi.fn(),
    generateManagedKey: vi.fn(),
    rotateManagedKey: vi.fn(),
    revokeManagedKey: vi.fn(),
    zeroizeManagedKey: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function renderCustody(permissions: readonly string[] | null = null) {
  return render(
    <MemoryRouter>
      <AppQueryProvider>
        <ToastProvider>
          <RbacProvider permissions={permissions}>
            <ManagedKeyCustodyWorkspace />
          </RbacProvider>
        </ToastProvider>
      </AppQueryProvider>
    </MemoryRouter>,
  );
}

function licensed(mode: "enabled" | "read_only" | "off") {
  apiMock.editions.mockResolvedValue({ features: [{ name: "byok", mode }] });
}

describe("managed key custody", { timeout: 15_000 }, () => {
  beforeEach(() => {
    localStorage.clear();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    licensed("enabled");
    apiMock.listManagedKeys.mockResolvedValue({ items: [], next_cursor: "" });
    apiMock.generateManagedKey.mockResolvedValue({
      key_id: "kms/root-1",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "active",
      public_der: "BASE64PUBLICDER",
    });
    apiMock.verifyManagedKeyCustody.mockResolvedValue({
      key_id: "kms/root-1",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "active",
      public_der: "BASE64PUBLICDER",
      custody_status: "verified",
      custody_checked_at: "2026-10-07T20:00:00Z",
    });
    apiMock.managedKeyCustody.mockResolvedValue({
      enabled: true,
      lifecycle_attached: true,
      ready: true,
      configured_provider: "gcp-kms",
      configuration_mode: "startup_static",
      secret_delivery: "file_reference_only",
      restart_required: false,
      security_boundary: "Private keys stay in the selected provider. Provider credentials are file references read only by the isolated signer.",
      blockers: [],
      providers: [
        {
          id: "aws",
          label: "AWS KMS",
          custody: "AWS keeps the private key.",
          requirements: [
            {
              key: "region",
              label: "AWS region",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_AWS_REGION",
              description: "Region containing the key.",
            },
          ],
        },
        {
          id: "azure-key-vault",
          label: "Azure Key Vault / Managed HSM",
          custody: "Azure keeps the private key.",
          requirements: [
            {
              key: "vault_url",
              label: "Vault URL",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_AZURE_VAULT_URL",
              description: "Approved vault URL.",
            },
          ],
        },
        {
          id: "gcp-kms",
          label: "Google Cloud KMS",
          custody: "Google keeps the private key.",
          requirements: [
            {
              key: "parent",
              label: "Key ring resource",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_GCP_PARENT",
              description: "Full key ring parent.",
            },
          ],
        },
        {
          id: "pkcs11",
          label: "PKCS#11 HSM",
          custody: "The HSM keeps the private key.",
          requirements: [
            {
              key: "module_path",
              label: "PKCS#11 module",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_PKCS11_MODULE_PATH",
              description: "Signer-only module path.",
            },
          ],
        },
        {
          id: "tpm2",
          label: "TPM 2.0",
          custody: "The TPM keeps the private key.",
          requirements: [
            {
              key: "path",
              label: "TPM device or socket",
              kind: "value",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_TPM2_PATH",
              description: "TPM resource path.",
            },
          ],
        },
        {
          id: "yubihsm2",
          label: "YubiHSM 2",
          custody: "YubiHSM keeps the private key.",
          requirements: [
            {
              key: "user_pin_file",
              label: "Authentication file",
              kind: "secret_file",
              required: true,
              environment_variable: "TRSTCTL_MANAGED_KEYS_YUBIHSM2_USER_PIN_FILE",
              description: "Signer-only mode-0600 file.",
            },
          ],
        },
      ],
    });
    apiMock.previewManagedKeyGeneration.mockResolvedValue({
      ready: true,
      effect_free: true,
      provider: "gcp-kms",
      provider_label: "Google Cloud KMS",
      algorithm: "ECDSA-P256",
      configuration_mode: "startup_static",
      restart_required: false,
      extractable: false,
      private_key_location: "Google Cloud KMS",
      required_permission: "keys:write",
      approval_required: false,
      requirements: [
        {
          key: "parent",
          label: "Key ring resource",
          kind: "value",
          required: true,
          environment_variable: "TRSTCTL_MANAGED_KEYS_GCP_PARENT",
          description: "Full key ring parent.",
        },
      ],
      preview_writes: [],
      preview_external_effects: [],
      execution_writes: ["One tenant-scoped byok.key.generated event and its managed-key projection."],
      execution_external_effects: ["One durable managedkey.command outbox intent to the isolated signer and selected custody provider."],
      proof: ["Provider key handle", "public-key fingerprint", "non-extractable state", "immutable audit event"],
      blockers: [],
    });
    apiMock.rotateManagedKey.mockResolvedValue({
      key_id: "kms/root-1",
      algorithm: "ECDSA-P256",
      version: 2,
      state: "active",
      public_der: "ROTATEDDER",
    });
    apiMock.revokeManagedKey.mockResolvedValue({
      key_id: "kms/root-1",
      algorithm: "ECDSA-P256",
      version: 2,
      state: "revoked",
      public_der: "ROTATEDDER",
    });
    apiMock.zeroizeManagedKey.mockResolvedValue({
      key_id: "kms/root-1",
      algorithm: "ECDSA-P256",
      version: 2,
      state: "deletion_pending",
    });
  });

  it("configures, previews, then generates managed-key custody without private key bytes", async () => {
    const user = userEvent.setup();
    renderCustody();

    expect(await screen.findByRole("heading", { name: "Managed key custody" })).toBeInTheDocument();
    expect(screen.getByText("Records survive restart. Prove custody before use.")).toBeInTheDocument();
    const provider = await screen.findByRole("combobox", {
      name: "Custody provider",
    });
    expect(within(provider).getAllByRole("option")).toHaveLength(6);
    expect(screen.getByText("Configured now: Google Cloud KMS")).toBeInTheDocument();
    expect(screen.getByText("Key ring resource")).toBeInTheDocument();
    expect(screen.getByText("TRSTCTL_MANAGED_KEYS_GCP_PARENT")).toBeInTheDocument();
    expect(apiMock.generateManagedKey).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Review generation plan" }));
    await waitFor(() =>
      expect(apiMock.previewManagedKeyGeneration).toHaveBeenCalledWith({
        provider: "gcp-kms",
        algorithm: "ECDSA-P256",
      }),
    );
    expect(await screen.findByRole("heading", { name: "Nothing changed yet" })).toBeInTheDocument();
    expect(screen.getByText("0 preview writes · 0 outside calls")).toBeInTheDocument();
    expect(screen.getByText("One tenant-scoped byok.key.generated event and its managed-key projection.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));

    await waitFor(() =>
      expect(apiMock.generateManagedKey).toHaveBeenCalledWith({
        provider: "gcp-kms",
        algorithm: "ECDSA-P256",
      }),
    );
    expect(await screen.findByText("kms/root-1")).toBeInTheDocument();
    expect(screen.getByText("Version 1")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Verify key" }));
    await waitFor(() => expect(apiMock.verifyManagedKeyCustody).toHaveBeenCalledWith("kms/root-1", undefined, "gcp-kms"));
    expect(await screen.findByText(/Verified then/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Rotate key kms/root-1" }));
    await waitFor(() => expect(apiMock.rotateManagedKey).toHaveBeenCalledWith("kms/root-1", expect.any(String), "gcp-kms"));
    expect(await screen.findByText("Version 2")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Revoke key kms/root-1" }));
    await waitFor(() => expect(apiMock.revokeManagedKey).toHaveBeenCalledWith("kms/root-1", expect.any(String), "gcp-kms"));
    expect(await screen.findByText("revoked")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Request deletion kms/root-1" }));
    await waitFor(() => expect(apiMock.zeroizeManagedKey).toHaveBeenCalledWith("kms/root-1", expect.any(String), "gcp-kms"));
    expect((await screen.findAllByText("Deletion pending")).length).toBeGreaterThan(0);
    expect(screen.getByText(/Provider may retain this key/)).toBeInTheDocument();
    expect(screen.queryByText(/BEGIN PRIVATE KEY/)).not.toBeInTheDocument();
    expect(screen.queryByText(/PRIVATE KEY-----/)).not.toBeInTheDocument();
  });

  // A199: several providers run at once; a pinned tenant starts on its pin.
  it("offers every running provider and starts a pinned tenant on its pin", async () => {
    const base = await apiMock.managedKeyCustody();
    apiMock.managedKeyCustody.mockResolvedValue({
      ...base,
      configured_provider: "pkcs11",
      configured_providers: ["pkcs11", "aws"],
      tenant_provider: "aws",
    });
    renderCustody();
    expect(await screen.findByText("Running now: PKCS#11 HSM, AWS KMS")).toBeInTheDocument();
    expect(screen.getByText("This tenant's managed keys are pinned to AWS KMS.")).toBeInTheDocument();
    expect(await screen.findByRole("combobox", { name: "Custody provider" })).toHaveValue("aws");
  });

  it("shows an old active lifecycle key as unavailable when the last provider proof failed", async () => {
    const user = userEvent.setup();
    const lost = {
      provider: "gcp-kms",
      key_id: "kms/lost",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "active",
      public_der: "SAVEDPUBLIC",
      extractable: false,
      custody_status: "unavailable",
      custody_checked_at: "2026-10-07T20:00:00Z",
      created_at: "2026-10-01T00:00:00Z",
      updated_at: "2026-10-01T00:00:00Z",
    };
    apiMock.listManagedKeys.mockResolvedValue({
      items: [lost],
      next_cursor: "",
    });
    apiMock.getManagedKey.mockResolvedValue(lost);
    renderCustody();
    await user.click(await screen.findByRole("button", { name: "Inspect key" }));
    expect(screen.getAllByText("kms/lost").length).toBeGreaterThan(1);
    expect(screen.getAllByText(/Could not verify/).length).toBeGreaterThan(0);
    expect(screen.getByText("Lifecycle state")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Verify key" })).toBeEnabled();
  });

  // A168-L3: an inventory row names the provider's own dates for the key —
  // when the cloud KMS created it and, once deletion is scheduled, when it
  // will delete it — and a key without them shows neither.
  it("shows the provider's own creation and deletion dates in the managed-key inventory", async () => {
    const dated = {
      provider: "aws-kms",
      key_id: "kms/dated",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "deletion_pending",
      extractable: false,
      custody_status: "verified",
      created_at: "2026-11-13T09:00:07Z",
      updated_at: "2026-11-13T09:00:07Z",
      provider_created_at: "2026-11-13T09:00:01Z",
      provider_deletion_at: "2026-12-13T09:00:01Z",
    };
    const undated = {
      ...dated,
      key_id: "kms/undated",
      state: "active",
      provider_created_at: undefined,
      provider_deletion_at: undefined,
    };
    apiMock.listManagedKeys.mockResolvedValue({
      items: [dated, undated],
      next_cursor: "",
    });
    renderCustody();
    const inventory = await screen.findByRole("list", { name: "Managed keys" });
    const rows = within(inventory).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText(/Created at the provider /)).toBeInTheDocument();
    expect(within(rows[0]).getByText(/Provider deletes it /)).toBeInTheDocument();
    expect(within(rows[1]).queryByText(/Created at the provider|Provider deletes it/)).not.toBeInTheDocument();
  });

  it("refreshes the selected managed-key detail when a queued proof fails", async () => {
    const user = userEvent.setup();
    const pending = {
      provider: "aws-kms",
      key_id: "kms/lost-after-restart",
      algorithm: "RSA-2048",
      version: 1,
      state: "active",
      extractable: false,
      custody_status: "pending",
      created_at: "2026-10-01T00:00:00Z",
      updated_at: "2026-10-01T00:00:00Z",
    };
    const unavailable = {
      ...pending,
      custody_status: "unavailable",
      custody_checked_at: "2026-10-07T20:00:00Z",
    };
    apiMock.listManagedKeys.mockResolvedValueOnce({ items: [pending], next_cursor: "" }).mockResolvedValue({ items: [unavailable], next_cursor: "" });
    apiMock.getManagedKey.mockResolvedValueOnce(pending).mockResolvedValue(unavailable);
    renderCustody();
    await user.click(await screen.findByRole("button", { name: "Inspect key" }));
    const detail = screen.getByRole("heading", { name: /^Managed key$/ }).closest("section");
    expect(detail).not.toBeNull();
    expect(within(detail!).getByText("Checking provider")).toBeInTheDocument();

    const custody = screen.getByRole("heading", { name: "Managed key custody" }).closest("section");
    expect(custody).not.toBeNull();
    await user.click(within(custody!).getByRole("button", { name: "Refresh status" }));
    await waitFor(() => expect(within(detail!).getByText(/Could not verify/)).toBeInTheDocument());
    expect(apiMock.getManagedKey).toHaveBeenCalledTimes(2);
  });

  it("keeps the selected key visible while an accepted provider proof later fails", async () => {
    const user = userEvent.setup();
    const id = "managedkey:" + "a".repeat(64);
    const receipt = {
      operation_id: id,
      status: "queued",
      status_url: `/api/v1/managed-keys/operations/${id}`,
    };
    apiMock.verifyManagedKeyCustody.mockResolvedValueOnce(receipt);
    const key = {
      key_id: "kms/root-1",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "active",
      custody_checked_at: "2026-10-01T00:00:00Z",
    };
    apiMock.getManagedKey.mockResolvedValueOnce({ ...key, custody_status: "pending" }).mockResolvedValue({ ...key, custody_status: "unavailable" });
    apiMock.getManagedKeyOperation.mockResolvedValueOnce(receipt).mockResolvedValue({
      ...receipt,
      status: "failed",
      provider: "gcp-kms",
      action: "verify_custody",
      key_id: "kms/root-1",
    });
    renderCustody();
    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));
    await user.click(await screen.findByRole("button", { name: "Verify key" }));
    expect(await screen.findByText("Accepted. Checking provider.")).toBeInTheDocument();
    expect(screen.getByText("Version 1")).toBeInTheDocument();
    const detail = screen.getByRole("heading", { name: /^Managed key$/ }).closest<HTMLElement>("section");
    expect(within(detail!).getByText("Checking provider")).toBeInTheDocument();
    expect(screen.queryByText("Managed key action failed")).not.toBeInTheDocument();
    await waitFor(() => expect(apiMock.getManagedKeyOperation).toHaveBeenCalledWith(id));
    const operationPanel = screen.getByText("Accepted. Checking provider.").closest<HTMLElement>('[role="status"]');
    await user.click(within(operationPanel!).getByRole("button", { name: "Refresh status" }));
    expect(await screen.findByText(/Managed key operation failed\. Confirm provider state before requesting another change/)).toBeInTheDocument();
    expect(within(detail!).getByText(/Could not verify/)).toBeInTheDocument();
    expect(screen.getByText("Version 1")).toBeInTheDocument();
  });

  it.each([
    ["signer_capacity", /managed_keys\.tenant_key_limits/, true],
    ["deletion_pending", /purge is unconfirmed.*check provider inventory and confirm purge/i, true],
    ["signer_capacity", /managed_keys\.tenant_key_limits/, false],
    ["unrecognized", /Managed key operation failed\. Confirm provider state before requesting another change/, true],
  ] as const)("explains a failed generation (%s) and scopes the audit link, case %#", async (code, guidance, audit) => {
    const user = userEvent.setup();
    const id = "managedkey:" + "b".repeat(64);
    const receipt = { operation_id: id, status: "queued", status_url: `/api/v1/managed-keys/operations/${id}` };
    apiMock.generateManagedKey.mockResolvedValueOnce(receipt);
    apiMock.getManagedKeyOperation.mockResolvedValue({
      ...receipt,
      status: "failed",
      failure_code: code,
      next_action: "untrusted provider text",
      audit_url: "https://unrelated.invalid/audit",
    });
    renderCustody(audit ? ["keys:write", "keys:read", "audit:read"] : ["keys:write", "keys:read"]);
    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));
    expect(await screen.findByText(guidance)).toBeInTheDocument();
    expect(screen.queryByText("untrusted provider text")).not.toBeInTheDocument();
    const link = screen.queryByRole("link", { name: "View this operation in audit" });
    const handoff = screen.queryByText("Ask an audit reader to check this operation ID.");
    if (audit) {
      expect(link).toHaveAttribute("href", `/audit?q=${encodeURIComponent(id)}`);
      expect(handoff).not.toBeInTheDocument();
    } else {
      expect(link).not.toBeInTheDocument();
      expect(handoff).toBeInTheDocument();
    }
    expect(apiMock.getManagedKey).not.toHaveBeenCalled();
    expect(apiMock.generateManagedKey).toHaveBeenCalledTimes(1);
  });

  it.each([true, false])("distinguishes a queued cloud key waiting for reconciliation and clears it without resubmitting (audit %s)", async (audit) => {
    const user = userEvent.setup();
    const id = "managedkey:" + "d".repeat(64);
    const accepted = { operation_id: id, status: "queued", status_url: `/api/v1/managed-keys/operations/${id}` };
    const uncertain = {
      ...accepted,
      provider: "aws-kms",
      action: "generate",
      next_action: "untrusted provider text",
      audit_url: "https://unrelated.invalid/audit",
    };
    apiMock.generateManagedKey.mockResolvedValueOnce(accepted);
    apiMock.getManagedKeyOperation.mockResolvedValue(uncertain);
    renderCustody(audit ? ["keys:write", "keys:read", "audit:read"] : ["keys:write", "keys:read"]);
    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));
    const notice = await screen.findByText(/Key creation is unconfirmed/);
    const panel = within(notice.closest<HTMLElement>('[role="status"]')!);
    expect(panel.getByText(`trstctl-cli managed-keys operation ${id}`)).toBeInTheDocument();
    expect(screen.queryByText("untrusted provider text")).not.toBeInTheDocument();
    const link = panel.queryByRole("link", { name: "View this operation in audit" });
    if (audit) expect(link).toHaveAttribute("href", `/audit?q=${encodeURIComponent(id)}`);
    else {
      expect(link).not.toBeInTheDocument();
      expect(panel.getByText("Ask an audit reader to check this operation ID.")).toBeInTheDocument();
    }
    apiMock.getManagedKeyOperation.mockResolvedValue({ ...accepted, status: "completed", provider: "aws-kms", action: "generate" });
    await user.click(panel.getByRole("button", { name: "Refresh status" }));
    expect(await screen.findByText("Action recorded. Key refreshed.")).toBeInTheDocument();
    expect(screen.queryByText(/Key creation is unconfirmed/)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "View this operation in audit" })).not.toBeInTheDocument();
    expect(apiMock.generateManagedKey).toHaveBeenCalledTimes(1);
  });

  it("shows a genuine pending managed-key approval as a waiting state with the exact request", async () => {
    const user = userEvent.setup();
    const requestId = "bea71d61-2826-5abf-917a-2163186ca94b";
    apiMock.rotateManagedKey.mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({
          status: 403,
          code: "managed_key_approval_pending",
          approval_request_id: requestId,
          intent_digest: "sha256:" + "a".repeat(64),
          detail: "dual control: exact request awaits two distinct approvals",
        }),
      ),
    );
    renderCustody();
    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));
    await user.click(await screen.findByRole("button", { name: "Rotate key kms/root-1" }));

    expect(await screen.findByText("Approval needed")).toBeInTheDocument();
    expect(screen.getByText(requestId)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open approval requests" })).toHaveAttribute("href", "/approvals");
    expect(screen.getByText("Key unchanged.", { exact: false })).toBeInTheDocument();
    expect(screen.queryByText("Managed key action failed")).not.toBeInTheDocument();
    expect(screen.getByText("Version 1")).toBeInTheDocument();
    const firstRequestKey = apiMock.rotateManagedKey.mock.calls[0]?.[1];
    expect(firstRequestKey).toEqual(expect.any(String));
    await user.click(screen.getByRole("button", { name: "Rotate key kms/root-1" }));
    await waitFor(() => expect(apiMock.rotateManagedKey).toHaveBeenCalledTimes(2));
    expect(apiMock.rotateManagedKey.mock.calls[1]?.[1]).toBe(firstRequestKey);
    expect(await screen.findByText("Version 2")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Rotate key kms/root-1" }));
    await waitFor(() => expect(apiMock.rotateManagedKey).toHaveBeenCalledTimes(3));
    expect(apiMock.rotateManagedKey.mock.calls[2]?.[1]).not.toBe(firstRequestKey);
  });

  it("does not present an unrelated managed-key refusal as an approval request", async () => {
    const user = userEvent.setup();
    apiMock.rotateManagedKey.mockRejectedValueOnce(new ApiError(403, JSON.stringify({ status: 403, detail: "permission denied" })));
    renderCustody();
    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    await user.click(await screen.findByRole("button", { name: "Continue to generation" }));
    await user.click(screen.getByRole("button", { name: "Generate managed key" }));
    await user.click(await screen.findByRole("button", { name: "Rotate key kms/root-1" }));

    expect(await screen.findByText("Managed key action failed")).toBeInTheDocument();
    expect(screen.queryByText("Approval needed")).not.toBeInTheDocument();
  });

  it("keeps generation locked when the server preview names a deployment blocker", async () => {
    const user = userEvent.setup();
    apiMock.managedKeyCustody.mockResolvedValueOnce({
      ...(await apiMock.managedKeyCustody()),
      enabled: false,
      lifecycle_attached: false,
      ready: false,
      configured_provider: "",
      restart_required: true,
      blockers: ["Managed-key custody is disabled. Enable it and restart the control plane and isolated signer."],
    });
    apiMock.previewManagedKeyGeneration.mockResolvedValueOnce({
      ...(await apiMock.previewManagedKeyGeneration()),
      ready: false,
      restart_required: true,
      blockers: ["Managed-key custody is disabled. Apply the startup configuration and restart."],
    });
    renderCustody();

    await user.click(await screen.findByRole("button", { name: "Review generation plan" }));
    expect(await screen.findByText("Managed-key custody is disabled. Apply the startup configuration and restart.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continue to generation" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Generate managed key" })).not.toBeInTheDocument();
  });

  it("says once that a license is needed, without asking for custody or offering a form", async () => {
    licensed("off");
    renderCustody();
    expect(await screen.findByRole("note")).toHaveTextContent("Managed keys need an Enterprise license.");
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(apiMock.managedKeyCustody).not.toHaveBeenCalled();
    expect(apiMock.listManagedKeys).not.toHaveBeenCalled();
  });

  it("keeps existing keys usable after the license lapses and takes away only what makes a new one", async () => {
    const user = userEvent.setup();
    licensed("read_only");
    const key = {
      provider: "aws-kms",
      key_id: "kms/held",
      algorithm: "ECDSA-P256",
      version: 1,
      state: "active",
      extractable: false,
    };
    apiMock.listManagedKeys.mockResolvedValue({
      items: [key],
      next_cursor: "",
    });
    apiMock.getManagedKey.mockResolvedValue(key);
    apiMock.managedKeyCustody.mockResolvedValue({
      ...(await apiMock.managedKeyCustody()),
      configured_provider: "aws",
    });
    renderCustody();
    await user.click(await screen.findByRole("button", { name: "Inspect key" }));
    expect(screen.getByRole("button", { name: "Verify key" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Revoke key kms/held" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Request deletion kms/held" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Rotate key kms/held" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Review generation plan" })).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("renew the license to create a new key or key version");
  });
});
