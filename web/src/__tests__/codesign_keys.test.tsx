import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppQueryProvider } from "@/lib/query";
import { CodeSigningKeys } from "@/pages/codesigning/CodeSigningKeys";

const { mocks } = vi.hoisted(() => ({ mocks: { listCodeSigningKeys: vi.fn(), setCodeSigningKeyState: vi.fn() } }));

vi.mock("@/components/rbac", () => ({ useCan: () => true }));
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
});
