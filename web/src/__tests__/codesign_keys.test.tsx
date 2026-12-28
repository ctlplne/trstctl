import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppQueryProvider } from "@/lib/query";
import { CodeSigningKeys } from "@/pages/codesigning/CodeSigningKeys";

const { mocks } = vi.hoisted(() => ({
  mocks: { listCodeSigningKeys: vi.fn(), setCodeSigningKeyState: vi.fn(), createCodeSigningKey: vi.fn() },
}));

const held = vi.hoisted(() => ({ rights: null as string[] | null }));
vi.mock("@/components/rbac", () => ({ useCan: (right: string) => held.rights === null || held.rights.includes(right) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));

const key = {
  key_id: "release-key",
  state: "active",
  algorithm: "ECDSA-P256",
  location: "signer",
  certificate_subject: "CN=release signer",
  certificate_issuer: "CN=Acme CA",
  certificate_fingerprint: "ab".repeat(32),
  certificate_not_after: "2027-06-01T00:00:00Z",
};

describe("signing keys table", () => {
  beforeEach(() => {
    held.rights = null;
    mocks.listCodeSigningKeys.mockReset().mockResolvedValue({ items: [key] });
    mocks.setCodeSigningKeyState.mockReset().mockResolvedValue({ ...key, state: "disabled" });
  });

  it("shows where a key is held and its certificate, and switches it off with a reason", async () => {
    const user = userEvent.setup();
    render(
      <AppQueryProvider>
        <CodeSigningKeys />
      </AppQueryProvider>,
    );
    expect(await screen.findByText("release-key")).toBeInTheDocument();
    expect(screen.getByText("CN=release signer")).toBeInTheDocument();
    expect(screen.getByText("The signer")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Switch off" }));
    await user.type(screen.getByLabelText("Reason for key release-key"), "key moved to the new HSM");
    await user.click(screen.getByRole("button", { name: "Switch off" }));
    await waitFor(() => expect(mocks.setCodeSigningKeyState).toHaveBeenCalledTimes(1));
    expect(mocks.setCodeSigningKeyState).toHaveBeenCalledWith("release-key", true, { reason: "key moved to the new HSM" }, expect.any(String));
  });

  it("says that a revoked key does not sign, why, and offers the exchange", async () => {
    mocks.listCodeSigningKeys.mockResolvedValue({
      items: [
        { ...key, state: "revoked", compromised: true, certificate_revoked_at: "2027-01-02T00:00:00Z", certificate_revocation_reason: "keyCompromise" },
        { ...key, key_id: "old-key", state: "retired", replaced_by: "release-key-2" },
      ],
    });
    render(
      <AppQueryProvider>
        <CodeSigningKeys />
      </AppQueryProvider>,
    );
    expect(await screen.findByText("Revoked")).toBeInTheDocument();
    expect(screen.queryByText("On")).not.toBeInTheDocument();
    expect(screen.getByText(/Certificate revoked .*keyCompromise/)).toBeInTheDocument();
    expect(screen.getByText(/Recorded as stolen or exposed/)).toBeInTheDocument();
    expect(screen.getByText("Sign with release-key-2 instead")).toBeInTheDocument();
    // An exchanged key has nothing left to exchange.
    expect(screen.getAllByRole("button", { name: "Exchange" })).toHaveLength(1);
  });

  it("makes a key by name, without a configuration file", async () => {
    mocks.createCodeSigningKey.mockReset().mockResolvedValue({ ...key, key_id: "release-2027" });
    const user = userEvent.setup();
    render(
      <AppQueryProvider>
        <CodeSigningKeys />
      </AppQueryProvider>,
    );
    await user.type(await screen.findByLabelText("Name of the new key"), "release-2027");
    await user.click(screen.getByRole("button", { name: "Make a key" }));
    await waitFor(() => expect(mocks.createCodeSigningKey).toHaveBeenCalledWith({ key_id: "release-2027", algorithm: "ecdsa-p256" }, expect.any(String)));
    expect(await screen.findByRole("status")).toHaveTextContent("Key release-2027 is made");
  });

  it("lets a person who may only sign stop a key, and says why it is off once", async () => {
    held.rights = ["keys:sign"];
    mocks.listCodeSigningKeys.mockResolvedValue({ items: [key, { ...key, key_id: "off-key", state: "disabled", disabled_reason: "laptop lost" }] });
    const user = userEvent.setup();
    render(
      <AppQueryProvider>
        <CodeSigningKeys />
      </AppQueryProvider>,
    );
    expect(await screen.findByText("laptop lost")).toBeInTheDocument();
    expect(screen.getAllByText("laptop lost")).toHaveLength(1);
    // Starting again, and every other change, stays with those who manage keys.
    expect(screen.queryByRole("button", { name: "Switch on" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Exchange" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Switch off" }));
    expect(screen.getByText(/takes effect at once/i)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Reason for key release-key"), "token leaked");
    await user.click(screen.getByRole("button", { name: "Switch off" }));
    await waitFor(() => expect(mocks.setCodeSigningKeyState).toHaveBeenCalledWith("release-key", true, { reason: "token leaked" }, expect.any(String)));
  });
});
