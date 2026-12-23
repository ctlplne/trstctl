import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError } from "@/lib/apiTransport";
import { CodeSigningKeyCSRForm } from "@/pages/codesigning/CodeSigningKeyCSR";
import { CodeSigningRekorEntry } from "@/pages/codesigning/CodeSigningRekorEntry";

const { perms, mocks, download } = vi.hoisted(() => ({
  perms: { allowed: new Set<string>(["certs:read", "keys:write"]) },
  mocks: { getCodeSigningRekorBundle: vi.fn(), createCodeSigningKeyCSR: vi.fn() },
  download: vi.fn(),
}));

vi.mock("@/components/rbac", () => ({ useCan: (permission: string) => perms.allowed.has(permission) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));
vi.mock("@/lib/downloadText", () => ({ downloadText: download }));

const bundle = {
  operation_id: "op-1",
  log_index: 4711,
  log_id: "c0ffee",
  entry_uuid: "24296fb2",
  integrated_time: 1766476800,
  recorded_at: "2026-12-23T08:00:00Z",
  cosign_bundle: '{"mediaType":"bundle"}',
};

describe("transparency log entry of a signing operation", () => {
  beforeEach(() => {
    perms.allowed = new Set(["certs:read", "keys:write"]);
    for (const mock of [...Object.values(mocks), download]) mock.mockReset();
  });

  it("shows the log entry and downloads the bundle", async () => {
    const user = userEvent.setup();
    mocks.getCodeSigningRekorBundle.mockResolvedValue(bundle);
    render(<CodeSigningRekorEntry operationId="op-1" />);
    await user.click(screen.getByRole("button", { name: "Show the transparency log entry of operation op-1" }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("4711")).toBeInTheDocument();
    expect(within(dialog).getByText("24296fb2")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Download the bundle" }));
    expect(download).toHaveBeenCalledWith("op-1.sigstore-bundle.json", '{"mediaType":"bundle"}', "application/json");
  });

  it("says when the log has no entry yet", async () => {
    const user = userEvent.setup();
    mocks.getCodeSigningRekorBundle.mockRejectedValue(new ApiError(404, JSON.stringify({ status: 404, detail: "not recorded" })));
    render(<CodeSigningRekorEntry operationId="op-1" />);
    await user.click(screen.getByRole("button", { name: /Show the transparency log entry/ }));
    expect(await screen.findByText(/has no entry for this operation yet/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download the bundle" })).not.toBeInTheDocument();
  });

  it("shows an error when the entry cannot be read", async () => {
    const user = userEvent.setup();
    mocks.getCodeSigningRekorBundle.mockRejectedValue(new ApiError(500, JSON.stringify({ status: 500, detail: "log unreachable" })));
    render(<CodeSigningRekorEntry operationId="op-1" />);
    await user.click(screen.getByRole("button", { name: /Show the transparency log entry/ }));
    expect(await screen.findByText("The log entry could not be read.", { selector: "p" })).toBeInTheDocument();
  });

  it("offers nothing to a person who may not read certificates", () => {
    perms.allowed = new Set();
    render(<CodeSigningRekorEntry operationId="op-1" />);
    expect(screen.getByText("Needs permission to read certificates")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});

describe("certificate request for a managed signing key", () => {
  const writeText = vi.fn();
  beforeEach(() => {
    perms.allowed = new Set(["certs:read", "keys:write"]);
    for (const mock of [...Object.values(mocks), download, writeText]) mock.mockReset();
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
  });
  afterEach(() => vi.restoreAllMocks());

  async function fill(user: ReturnType<typeof userEvent.setup>) {
    await user.type(screen.getByRole("textbox", { name: /Key identifier/ }), "key-1");
    await user.type(screen.getByRole("textbox", { name: /Name for the certificate/ }), "Release signing");
    await user.click(screen.getByRole("button", { name: "Create the request" }));
  }

  it("creates the request, then copies and downloads it", async () => {
    const user = userEvent.setup();
    mocks.createCodeSigningKeyCSR.mockResolvedValue({
      key_id: "key-1",
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nAAA\n-----END CERTIFICATE REQUEST-----\n",
    });
    writeText.mockResolvedValue(undefined);
    render(<CodeSigningKeyCSRForm />);
    await fill(user);
    await waitFor(() => expect(mocks.createCodeSigningKeyCSR).toHaveBeenCalledWith("key-1", { common_name: "Release signing" }, expect.any(String)));
    expect((await screen.findByRole("textbox", { name: "Certificate request" })) as HTMLTextAreaElement).toHaveProperty(
      "value",
      expect.stringContaining("BEGIN CERTIFICATE REQUEST"),
    );
    await user.click(screen.getByRole("button", { name: "Download" }));
    expect(download).toHaveBeenCalledWith("key-1.csr.pem", expect.stringContaining("BEGIN CERTIFICATE REQUEST"), "application/x-pem-file");
    await user.click(screen.getByRole("button", { name: "Copy" }));
    expect(await screen.findByText("Copied.")).toBeInTheDocument();
  });

  it("shows the refusal of the signer", async () => {
    const user = userEvent.setup();
    mocks.createCodeSigningKeyCSR.mockRejectedValue(new ApiError(404, JSON.stringify({ status: 404, detail: "no code-signing key with this id" })));
    render(<CodeSigningKeyCSRForm />);
    await fill(user);
    expect(await screen.findByText(/no code-signing key with this id/)).toBeInTheDocument();
    expect(screen.queryByRole("textbox", { name: "Certificate request" })).not.toBeInTheDocument();
  });

  it("is disabled without the permission and says which one", () => {
    perms.allowed = new Set(["certs:read"]);
    render(<CodeSigningKeyCSRForm />);
    expect(screen.getByText(/Ask an administrator for the permission to manage keys/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create the request" })).toBeDisabled();
  });
});
