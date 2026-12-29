import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/apiTransport";
import { SSHKRLAdoptionPanel } from "@/pages/ssh/SSHKRLAdoptionPanel";

const { perms, mocks, download } = vi.hoisted(() => ({
  perms: { allowed: new Set<string>(["ssh:krl.adopt", "ssh:krl.reset"]) },
  mocks: { listSSHKRLAdoptions: vi.fn(), adoptSSHKRL: vi.fn(), getSSHKRLAdoption: vi.fn(), resetSSHKRLAdoption: vi.fn() },
  download: vi.fn(),
}));

vi.mock("@/components/rbac", () => ({ useCan: (permission: string) => perms.allowed.has(permission) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));
vi.mock("@/lib/downloadText", () => ({ downloadText: download }));

// SHA-256 of the three bytes 1, 2, 3.
const digest = "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81";
const record = { id: "a".repeat(64), status: "adopted" as const, predecessor_version: 7, entries: 12, release_sha256: "b".repeat(64) };
const adoption = {
  status: "adopted" as const,
  predecessor_sha256: digest,
  predecessor_version: 7,
  parts: 1,
  already_carried: false,
  carried: { serial_ranges: 3, key_ids: 2, keys: 1, key_hashes: 0, scoped_to_ca: 4 },
  sole_operator: false,
  krl: { krl_version: 9 },
};

function listFile() {
  const file = new File([new Uint8Array([1, 2, 3])], "old.krl");
  Object.defineProperty(file, "arrayBuffer", { value: async () => new Uint8Array([1, 2, 3]).buffer });
  return file;
}

function renderPanel() {
  return render(
    <MemoryRouter>
      <SSHKRLAdoptionPanel />
    </MemoryRouter>,
  );
}

async function chooseFile(user: ReturnType<typeof userEvent.setup>) {
  await user.upload(screen.getByLabelText(/Revocation list file/), listFile());
  await screen.findByText(digest);
}

describe("adopting the revocation list of a previous control plane", () => {
  beforeEach(() => {
    perms.allowed = new Set(["ssh:krl.adopt", "ssh:krl.reset"]);
    for (const mock of [...Object.values(mocks), download]) mock.mockReset();
    mocks.listSSHKRLAdoptions.mockResolvedValue({ items: [], reset_keys_configured: true });
  });

  it("explains when to use it and says nothing was adopted yet", async () => {
    renderPanel();
    expect(await screen.findByText("No list was adopted yet.")).toBeInTheDocument();
    expect(screen.getByText(/You need this only when you move hosts from another control plane/)).toBeInTheDocument();
  });

  it("adopts a list after a confirmation that names the file and its digest", async () => {
    const user = userEvent.setup();
    mocks.adoptSSHKRL.mockResolvedValue(adoption);
    renderPanel();
    await chooseFile(user);
    await user.click(screen.getByRole("button", { name: "Adopt this list" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Every revocation in old.krl becomes a revocation of this control plane/)).toBeInTheDocument();
    expect(within(dialog).getByText(digest)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Adopt this list" }));
    await waitFor(() => expect(mocks.adoptSSHKRL).toHaveBeenCalledWith(expect.any(File), {}, expect.any(String)));
    expect(await screen.findByText("The list is adopted.")).toBeInTheDocument();
    expect(screen.getByText(/Carried over: 3 serial ranges, 2 key IDs, 1 keys, and 4 entries limited to one CA/)).toBeInTheDocument();
    expect(screen.getByText("The list now has version 9.")).toBeInTheDocument();
  });

  it("waits for a second administrator, then sends the same list with the approval", async () => {
    const user = userEvent.setup();
    mocks.adoptSSHKRL
      .mockResolvedValueOnce({ ...adoption, status: "pending_approval", approval_request_id: "ap-1", required_approvals: 1, approval_count: 0 })
      .mockResolvedValueOnce(adoption);
    renderPanel();
    await chooseFile(user);
    await user.click(screen.getByRole("button", { name: "Adopt this list" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Adopt this list" }));
    expect(await screen.findByText(/A second administrator must approve this list/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open approval requests" })).toHaveAttribute("href", "/approvals");
    await user.click(screen.getByRole("button", { name: "Send the list again" }));
    await waitFor(() => expect(mocks.adoptSSHKRL).toHaveBeenLastCalledWith(expect.any(File), { approvalRequestID: "ap-1" }, expect.any(String)));
    expect(await screen.findByText("The list is adopted.")).toBeInTheDocument();
  });

  it("asks a sole administrator to type the digest before adopting alone", async () => {
    const user = userEvent.setup();
    mocks.adoptSSHKRL
      .mockRejectedValueOnce(new ApiError(400, JSON.stringify({ status: 400, detail: `repeat this list's SHA-256 as confirm_sha256=${digest}` })))
      .mockResolvedValueOnce({ ...adoption, sole_operator: true });
    renderPanel();
    await chooseFile(user);
    await user.click(screen.getByRole("button", { name: "Adopt this list" }));
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Adopt this list" }));
    const alone = await screen.findByRole("button", { name: "Adopt this list on my own" });
    expect(alone).toBeDisabled();
    await user.type(screen.getByRole("textbox", { name: /SHA-256 of the file/ }), digest);
    await user.click(alone);
    await waitFor(() => expect(mocks.adoptSSHKRL).toHaveBeenLastCalledWith(expect.any(File), { confirmSHA256: digest }, expect.any(String)));
    expect(await screen.findByText("You adopted this alone. The record says so.")).toBeInTheDocument();
  });

  it("shows a refusal of the list", async () => {
    const user = userEvent.setup();
    mocks.adoptSSHKRL.mockRejectedValue(new ApiError(422, JSON.stringify({ status: 422, detail: "the list holds a signature" })));
    renderPanel();
    await chooseFile(user);
    await user.click(screen.getByRole("button", { name: "Adopt this list" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Adopt this list" }));
    expect(await within(dialog).findByText(/the list holds a signature/)).toBeInTheDocument();
  });

  it("refuses an empty file", async () => {
    const user = userEvent.setup();
    renderPanel();
    await user.upload(screen.getByLabelText(/Revocation list file/), new File([], "empty.krl"));
    expect(await screen.findByText("Choose a file that is not empty and not larger than 4 MiB.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Adopt this list" })).toBeDisabled();
  });

  it("offers nothing to a person without the permission and says which one", async () => {
    perms.allowed = new Set();
    renderPanel();
    expect(await screen.findByText(/Ask an administrator for the permission to adopt revocation lists/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Revocation list file/)).not.toBeInTheDocument();
  });

  it("says when the adopted lists cannot be loaded", async () => {
    mocks.listSSHKRLAdoptions.mockRejectedValue(new ApiError(500, JSON.stringify({ status: 500, detail: "event log unreadable" })));
    renderPanel();
    expect(await screen.findByText(/event log unreadable/)).toBeInTheDocument();
  });

  it("shows the release list and resets one adoption after a confirmation", async () => {
    const user = userEvent.setup();
    mocks.listSSHKRLAdoptions.mockResolvedValue({ items: [record], reset_keys_configured: true });
    mocks.getSSHKRLAdoption.mockResolvedValue({ ...record, release: btoa("krl") });
    mocks.resetSSHKRLAdoption.mockResolvedValue({ adoption_id: record.id });
    renderPanel();
    await user.click(await screen.findByRole("button", { name: `Open the adopted list ${"a".repeat(16)}` }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("b".repeat(64))).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Download the release list" }));
    expect(download).toHaveBeenCalledWith(`${record.id}.release.krl`, expect.any(Uint8Array), "application/octet-stream");
    await user.type(within(dialog).getByRole("textbox", { name: /Signed reset/ }), "c2lnbmVk");
    await user.click(within(dialog).getByRole("button", { name: "Take out these 12 entries" }));
    const confirm = (await screen.findAllByRole("dialog")).at(-1) as HTMLElement;
    expect(within(confirm).getByText(record.id)).toBeInTheDocument();
    await user.click(within(confirm).getByRole("button", { name: "Take this list out" }));
    await waitFor(() => expect(mocks.resetSSHKRLAdoption).toHaveBeenCalledWith(record.id, { reset: "c2lnbmVk" }, expect.any(String)));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("explains why a reset is not possible without a pinned key or the permission", async () => {
    const user = userEvent.setup();
    mocks.listSSHKRLAdoptions.mockResolvedValue({ items: [record], reset_keys_configured: false });
    mocks.getSSHKRLAdoption.mockResolvedValue(record);
    const { unmount } = renderPanel();
    await user.click(await screen.findByRole("button", { name: /Open the adopted list/ }));
    expect(await screen.findByText(/pins no reset key/)).toBeInTheDocument();
    unmount();
    perms.allowed = new Set(["ssh:krl.adopt"]);
    mocks.listSSHKRLAdoptions.mockResolvedValue({ items: [record], reset_keys_configured: true });
    renderPanel();
    await user.click(await screen.findByRole("button", { name: /Open the adopted list/ }));
    expect(await screen.findByText(/Only administrators can reset an adopted list/)).toBeInTheDocument();
  });
});
