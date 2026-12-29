import { createHash, webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RetirementWorkspace } from "@/pages/cahierarchy/CAHierarchyRetirementParts";
import type { CAAuthority } from "@/lib/api";

const { api, user, capabilities } = vi.hoisted(() => ({
  api: { caRetirementChecklist: vi.fn(), retireCAKey: vi.fn(), caRetirementStatement: vi.fn() },
  user: { tenant_id: "test-a", subject: "admin" },
  capabilities: { read: true, write: true },
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user }) }));
vi.mock("@/lib/capabilities", () => ({
  useRuntimeOperationExecution: (id: string) => ({ enforced: true, runnable: id === "retireCAKey" ? capabilities.write : capabilities.read }),
}));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api }));
vi.mock("@/components/SingleOperatorApproval", () => ({ useSingleOperatorMode: () => false, isSignedInPerson: () => false }));
vi.mock("@/pages/cahierarchy/CAReprotectionPanel", () => ({ CAReprotectionPanel: () => null }));

const candidates = [{ id: "ca-old", common_name: "Test predecessor", status: "superseded" }] as CAAuthority[];
const ready = { key_id: "ca-old", blocked: false, total: 1, accounted: 1, outstanding: [], final_epoch: 7 };
const expiry = Math.floor(Date.now() / 1000) + 3600;
function response(patch: Record<string, unknown> = {}) {
  const body = {
    domain: "trstctl/vdec/gated-destruction/approval/v1",
    tenant_id: "test-a",
    stable_key_id: "ca-old",
    final_epoch: 7,
    key_class: "ca-signing-key",
    operator: "Alice",
    not_after: expiry,
    ...patch,
  };
  const bytes = Buffer.from(JSON.stringify(body));
  return { statement: bytes.toString("base64"), statement_sha256: createHash("sha256").update(bytes).digest("hex"), key_class: body.key_class };
}
const confirm = () => screen.getByLabelText(/I understand this permanently destroys/);
const submit = () => screen.getByRole("button", { name: "Irreversibly retire key" });
const label = (name: string) => screen.getByLabelText(name);
const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
async function mount() {
  const view = render(<RetirementWorkspace candidates={candidates} openCeremonyReview={async () => {}} />);
  await screen.findByLabelText("Final dependency epoch");
  return view;
}
function prepare() {
  click("Prepare operator approval");
  fireEvent.change(label("Operator ID"), { target: { value: "Alice" } });
  fireEvent.change(label("Expiry in Unix seconds"), { target: { value: String(expiry) } });
  click("Get approval statement");
}
async function attach() {
  prepare();
  const download = await screen.findByRole("link", { name: "Download statement bytes" });
  expect(download.getAttribute("href")).toContain(response().statement);
  fireEvent.change(label("Operator signature in base64"), { target: { value: "YWJj" } });
  click("Attach approval");
}
describe("CA retirement approval review", () => {
  beforeEach(() => {
    vi.stubGlobal("crypto", webcrypto);
    capabilities.read = true;
    capabilities.write = true;
    user.tenant_id = "test-a";
    api.caRetirementChecklist.mockReset().mockResolvedValue(ready);
    api.retireCAKey.mockReset().mockResolvedValue({ key_id: "ca-old", final_epoch: 7 });
    api.caRetirementStatement.mockReset().mockResolvedValue(response());
  });
  afterEach(() => vi.unstubAllGlobals());

  it("revokes confirmation immediately after changing the epoch, even if it is changed back", async () => {
    const operator = userEvent.setup();
    await mount();
    await operator.click(confirm());
    expect(submit()).toBeEnabled();
    for (const value of ["8", "7"]) {
      fireEvent.change(label("Final dependency epoch"), { target: { value } });
      expect(confirm()).not.toBeChecked();
      expect(submit()).toBeDisabled();
    }
    expect(api.retireCAKey).not.toHaveBeenCalled();
  });
  it("invalidates confirmation on fresh evidence, approval preparation and removal", async () => {
    await mount();
    fireEvent.click(confirm());
    click("Refresh retirement evidence");
    await waitFor(() => expect(confirm()).not.toBeChecked());
    fireEvent.click(confirm());
    await attach();
    expect(confirm()).not.toBeChecked();
    expect(submit()).toBeDisabled();
    fireEvent.click(confirm());
    click("Remove approval for Alice");
    expect(confirm()).not.toBeChecked();
    expect(submit()).toBeDisabled();
    expect(api.retireCAKey).not.toHaveBeenCalled();
  });
  it("binds the exact signer, epoch, expiry and reviewer and submits only after separate confirmation", async () => {
    await mount();
    await attach();
    expect(api.caRetirementStatement).toHaveBeenCalledWith(
      "ca-old",
      { final_epoch: 7, operator: "Alice", not_after: expiry },
      { tenant_id: "test-a", subject: "admin" },
    );
    expect(api.retireCAKey).not.toHaveBeenCalled();
    fireEvent.click(confirm());
    fireEvent.click(submit());
    await waitFor(() =>
      expect(api.retireCAKey).toHaveBeenCalledWith(
        "ca-old",
        { final_epoch: 7, confirm_irreversible: true, approvals: [{ operator: "Alice", not_after: expiry, signature: "YWJj" }] },
        expect.any(String),
        { tenant_id: "test-a", subject: "admin" },
      ),
    );
  });
  it.each([
    { tenant_id: "test-b" },
    { stable_key_id: "other" },
    { operator: "Bob" },
    { not_after: expiry + 1 },
    { final_epoch: 8 },
    { domain: "different" },
    { key_class: "different" },
  ])("blocks incorrect statement fields even with matching digest %j", async (patch) => {
    api.caRetirementStatement.mockResolvedValue(response(patch));
    await mount();
    prepare();
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/i);
    expect(screen.queryByRole("link", { name: "Download statement bytes" })).toBeNull();
    expect(submit()).toBeDisabled();
  });
  it("rejects expired input before requesting any bytes", async () => {
    await mount();
    click("Prepare operator approval");
    fireEvent.change(label("Operator ID"), { target: { value: "Alice" } });
    fireEvent.change(label("Expiry in Unix seconds"), { target: { value: "1" } });
    click("Get approval statement");
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/i);
    expect(api.caRetirementStatement).not.toHaveBeenCalled();
  });
  it("rejects expired signatures at final submission", async () => {
    await mount();
    await attach();
    fireEvent.click(confirm());
    const clock = vi.spyOn(Date, "now").mockReturnValue((expiry + 1) * 1000);
    try {
      fireEvent.click(submit());
    } finally {
      clock.mockRestore();
    }
    expect(await screen.findByRole("alert")).toHaveTextContent(/expired/i);
    expect(api.retireCAKey).not.toHaveBeenCalled();
    expect(confirm()).not.toBeChecked();
  });
  it("rejects a digest mismatch without showing the signing bytes", async () => {
    api.caRetirementStatement.mockResolvedValue({ ...response(), statement_sha256: "0".repeat(64) });
    await mount();
    prepare();
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/i);
    expect(screen.queryByRole("link", { name: "Download statement bytes" })).toBeNull();
  });
  it("discards a delayed response to an earlier epoch", async () => {
    let finish!: (value: unknown) => void;
    api.caRetirementStatement.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    await mount();
    prepare();
    fireEvent.change(label("Final dependency epoch"), { target: { value: "8" } });
    finish(response());
    await waitFor(() => expect(screen.getByRole("button", { name: "Prepare operator approval" })).toBeEnabled());
    expect(screen.queryByRole("link", { name: "Download statement bytes" })).toBeNull();
    expect(api.retireCAKey).not.toHaveBeenCalled();
  });
  it("forgets attachments and confirmation when the workspace changes", async () => {
    const view = await mount();
    await attach();
    fireEvent.click(confirm());
    user.tenant_id = "test-b";
    view.rerender(<RetirementWorkspace candidates={candidates} openCeremonyReview={async () => {}} />);
    expect(await screen.findByLabelText(/I understand this permanently destroys/)).not.toBeChecked();
    expect(screen.queryByRole("button", { name: "Remove approval for Alice" })).toBeNull();
  });
  it("refuses a retirement checklist from another key", async () => {
    api.caRetirementChecklist.mockResolvedValue({ ...ready, key_id: "other-key" });
    render(<RetirementWorkspace candidates={candidates} openCeremonyReview={async () => {}} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/evidence is unavailable/i);
    expect(screen.queryByRole("button", { name: "Irreversibly retire key" })).toBeNull();
    expect(api.retireCAKey).not.toHaveBeenCalled();
  });
  it("requires another confirmation and reuses the same request key on a transport retry", async () => {
    api.retireCAKey.mockRejectedValueOnce(new Error("request interrupted"));
    await mount();
    fireEvent.click(confirm());
    fireEvent.click(submit());
    expect(await screen.findByRole("alert")).toBeVisible();
    expect(confirm()).not.toBeChecked();
    expect(submit()).toBeDisabled();
    fireEvent.click(confirm());
    fireEvent.click(submit());
    await waitFor(() => expect(api.retireCAKey).toHaveBeenCalledTimes(2));
    expect(api.retireCAKey.mock.calls[0][2]).toBeTruthy();
    expect(api.retireCAKey.mock.calls[1]).toEqual(api.retireCAKey.mock.calls[0]);
  });
  it("blocks another operator using the same policy ID and forgets approvals across epoch changes", async () => {
    await mount();
    await attach();
    click("Prepare operator approval");
    fireEvent.change(label("Operator ID"), { target: { value: "Alice" } });
    fireEvent.change(label("Expiry in Unix seconds"), { target: { value: String(expiry) } });
    expect(screen.getByRole("button", { name: "Get approval statement" })).toBeDisabled();
    fireEvent.change(label("Final dependency epoch"), { target: { value: "8" } });
    expect(screen.queryByRole("button", { name: "Remove approval for Alice" })).toBeNull();
    expect(submit()).toBeDisabled();
  });
  it("does not present issuance of statements or destructive actions without the matching gates", async () => {
    capabilities.read = false;
    capabilities.write = false;
    await mount();
    expect(screen.queryByRole("button", { name: "Prepare operator approval" })).toBeNull();
    expect(submit()).toBeDisabled();
    expect(api.caRetirementStatement).not.toHaveBeenCalled();
  });
});
