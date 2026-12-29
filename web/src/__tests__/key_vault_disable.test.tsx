import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError } from "@/lib/apiTransport";
import { KeyVaultDisablePanel, parseKeyVaultResource } from "@/pages/certificates/KeyVaultDisablePanel";

const { perms, mocks } = vi.hoisted(() => ({
  perms: { allowed: new Set<string>(["certs:read", "identities:write"]) },
  mocks: { listKeyVaultDisables: vi.fn(), disableKeyVaultCertificate: vi.fn() },
}));

vi.mock("@/components/rbac", () => ({ useCan: (permission: string) => perms.allowed.has(permission) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));

const location = "https://corp-vault.vault.azure.net/certificates/web-tls/abc123";
const row = {
  id: "kv-1",
  certificate_id: "c1",
  resource_id: location,
  status: "disabled" as const,
  revoked: false,
  note: "n",
  reason: "key left the team",
  requested_by: "ops@example.test",
  requested_at: "2026-12-23T08:00:00Z",
  disabled_at: "2026-12-23T08:01:00Z",
  vault_updated_at: "2026-12-23T08:01:00Z",
};

describe("disabling a certificate version in Key Vault", () => {
  beforeEach(() => {
    perms.allowed = new Set(["certs:read", "identities:write"]);
    for (const mock of Object.values(mocks)) mock.mockReset();
    mocks.listKeyVaultDisables.mockResolvedValue({ items: [] });
  });

  it("reads the vault, name and version from the certificate id", () => {
    expect(parseKeyVaultResource(location)).toEqual({ vault: "corp-vault.vault.azure.net", name: "web-tls", version: "abc123" });
    expect(parseKeyVaultResource("not a url")).toBeNull();
  });

  it("says nothing was disabled yet", async () => {
    render(<KeyVaultDisablePanel certificateId="c1" location={location} />);
    expect(await screen.findByText("This certificate was never disabled in the vault.")).toBeInTheDocument();
    expect(screen.getByText(/not a revocation|stop getting it/i)).toBeInTheDocument();
  });

  it("shows the vault's readback for each disable and the failure reason", async () => {
    mocks.listKeyVaultDisables.mockResolvedValue({ items: [row, { ...row, id: "kv-2", status: "failed", failure: "The vault refused the write token." }] });
    render(<KeyVaultDisablePanel certificateId="c1" location={location} />);
    const table = await screen.findByRole("table", { name: "Disables in Key Vault" });
    expect(within(table).getByText(/The vault reads the version back as disabled/)).toBeInTheDocument();
    expect(within(table).getByText("The vault refused the write token.")).toBeInTheDocument();
  });

  it("names the vault, the version and what stops before it disables", async () => {
    const user = userEvent.setup();
    mocks.disableKeyVaultCertificate.mockResolvedValue({ ...row, status: "queued" });
    render(<KeyVaultDisablePanel certificateId="c1" location={location} />);
    await user.click(await screen.findByRole("button", { name: "Disable this certificate version in corp-vault.vault.azure.net" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("abc123")).toBeInTheDocument();
    expect(within(dialog).getByText("web-tls")).toBeInTheDocument();
    expect(within(dialog).getByText(/Applications that read this version from corp-vault.vault.azure.net stop getting it/)).toBeInTheDocument();
    const confirm = within(dialog).getByRole("button", { name: "Disable version abc123 in corp-vault.vault.azure.net" });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole("textbox", { name: /Reason/ }), "key left the team");
    await user.click(confirm);
    await waitFor(() => expect(mocks.disableKeyVaultCertificate).toHaveBeenCalledWith("c1", { reason: "key left the team" }, expect.any(String)));
    expect(await screen.findByText(/The request is sent to corp-vault.vault.azure.net/)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("shows the refusal in the dialog and keeps it open", async () => {
    const user = userEvent.setup();
    mocks.disableKeyVaultCertificate.mockRejectedValue(new ApiError(409, JSON.stringify({ status: 409, detail: "no write credential for this vault" })));
    render(<KeyVaultDisablePanel certificateId="c1" location={location} />);
    await user.click(await screen.findByRole("button", { name: /Disable this certificate version/ }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Reason/ }), "why");
    await user.click(within(dialog).getByRole("button", { name: /Disable version abc123/ }));
    expect(await within(dialog).findByText(/no write credential for this vault/)).toBeInTheDocument();
  });

  it("offers no action without the permission and says which one", async () => {
    perms.allowed = new Set(["certs:read"]);
    render(<KeyVaultDisablePanel certificateId="c1" location={location} />);
    expect(await screen.findByText(/Ask an administrator for the permission to change identities/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Disable this certificate version/ })).not.toBeInTheDocument();
  });

  it("says when the history cannot be read or loaded", async () => {
    perms.allowed = new Set(["identities:write"]);
    const { unmount } = render(<KeyVaultDisablePanel certificateId="c1" location={location} />);
    expect(screen.getByText(/You may not read the history/)).toBeInTheDocument();
    unmount();
    perms.allowed = new Set(["certs:read"]);
    mocks.listKeyVaultDisables.mockRejectedValue(new ApiError(500, JSON.stringify({ status: 500, detail: "store down" })));
    render(<KeyVaultDisablePanel certificateId="c1" location={location} />);
    expect(await screen.findByText("The history could not be loaded.", { selector: "p" })).toBeInTheDocument();
  });
});
