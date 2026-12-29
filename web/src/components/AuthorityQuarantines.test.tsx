import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AuthorityQuarantines } from "./AuthorityQuarantines";

const { read, release, gate, principal } = vi.hoisted(() => ({
  read: vi.fn(),
  release: vi.fn(),
  gate: { list: true, release: true },
  principal: { tenant_id: "workspace-a", subject: "reviewer" },
}));

vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: principal }) }));
vi.mock("@/lib/capabilities", () => ({
  useRuntimeOperationExecution: (operation: string) => ({
    enforced: true,
    checking: false,
    runnable: operation === "listReconcileQuarantines" ? gate.list : gate.release,
  }),
}));
vi.mock("@/lib/quarantines", async (orig) => ({
  ...(await orig<typeof import("@/lib/quarantines")>()),
  listQuarantines: read,
  releaseQuarantine: release,
}));

const hold = {
  tenant_id: "workspace-a",
  authority_id: "issuer-a",
  witness_id: "w1",
  reason: "Authorities disagree",
  state: "quarantined",
  open: true,
  entered_at: 1,
};
const receipt = { released: true, record: { ...hold, open: false, state: "consistent" } };
const signed = {
  tenant_id: hold.tenant_id,
  authority_id: hold.authority_id,
  witness_id: hold.witness_id,
  algorithm: "ECDSA_P256",
  operator_id: "approver",
  signed_at: 30,
  key_id: "ops",
  signature: "YWJj",
  public_key_der: "ZGVm",
  justification_ref: "T-02",
  release_reason_text: "Upstream corrected",
};
const queue = { quarantines: [hold], override_configured: true };

async function inspect() {
  const user = userEvent.setup();
  render(<AuthorityQuarantines />);
  expect(read).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Check quarantines" }));
  return user;
}
async function preview(user: ReturnType<typeof userEvent.setup>, data: unknown = signed) {
  const input = await screen.findByLabelText("Signed override JSON");
  await user.click(input);
  await user.paste(JSON.stringify(data));
  await user.click(screen.getByRole("button", { name: "Review override" }));
}

describe("Authority quarantine controls", () => {
  beforeEach(() => {
    principal.tenant_id = "workspace-a";
    gate.list = true;
    gate.release = true;
    read.mockReset().mockResolvedValue(queue);
    release.mockReset().mockResolvedValue(receipt);
  });
  it("makes no query without the exact read capability", () => {
    gate.list = false;
    render(<AuthorityQuarantines />);
    expect(screen.queryByRole("button", { name: "Check quarantines" })).not.toBeInTheDocument();
    expect(read).not.toHaveBeenCalled();
  });
  it.each(["reader", "key absent"])("keeps %s in inspection mode", async (mode) => {
    gate.release = mode !== "reader";
    read.mockResolvedValue({ ...queue, override_configured: mode !== "key absent" });
    await inspect();
    expect(await screen.findByText("issuer-a")).toBeInTheDocument();
    expect(screen.getByText("w1")).toBeInTheDocument();
    expect(screen.queryByLabelText("Signed override JSON")).not.toBeInTheDocument();
    expect(release).not.toHaveBeenCalled();
  });
  it("never reports a clean result or shows wrong-tenant rows on a malformed read", async () => {
    read.mockResolvedValue({ ...queue, quarantines: [{ ...hold, tenant_id: "workspace-b" }] });
    await inspect();
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/i);
    expect(screen.queryByText("issuer-a")).not.toBeInTheDocument();
    expect(screen.queryByText(/No open quarantines/i)).not.toBeInTheDocument();
  });
  it.each([{ tenant_id: "workspace-b" }, { authority_id: "issuer-b" }, { witness_id: "other" }, { private_key: "not-a-key" }, { signature: "" }])(
    "rejects mismatched or malformed overrides locally",
    async (change) => {
      const user = await inspect();
      await preview(user, { ...signed, ...change });
      expect(await screen.findByRole("alert")).toHaveTextContent(/signed override/i);
      expect(release).not.toHaveBeenCalled();
    },
  );
  it("requires explicit review, an exact receipt and independent readback before claiming release", async () => {
    read.mockResolvedValueOnce(queue).mockResolvedValueOnce({ ...queue, quarantines: [] });
    const user = await inspect();
    await preview(user);
    expect(screen.getByText(/Upstream corrected/)).toBeInTheDocument();
    expect(release).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Confirm quarantine release" }));
    expect(await screen.findByText(/release verified/i)).toBeInTheDocument();
    expect(release).toHaveBeenCalledWith(signed, expect.any(String), principal);
    expect(read).toHaveBeenCalledTimes(2);
  });
  it.each(["still held", "wrong receipt", "readback unavailable"])("withholds success when %s", async (mode) => {
    if (mode === "wrong receipt") release.mockResolvedValue({ ...receipt, record: { ...receipt.record, witness_id: "other" } });
    if (mode === "readback unavailable") read.mockResolvedValueOnce(queue).mockRejectedValueOnce(new Error("sensitive"));
    const user = await inspect();
    await preview(user);
    await user.click(screen.getByRole("button", { name: "Confirm quarantine release" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/not verified/i);
    expect(screen.queryByText(/release verified/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/sensitive/i)).not.toBeInTheDocument();
  });
  it("reuses the reviewed idempotency key after an ambiguous network error", async () => {
    release.mockRejectedValueOnce(new Error("network"));
    const user = await inspect();
    await preview(user);
    await user.click(screen.getByRole("button", { name: "Confirm quarantine release" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Confirm quarantine release" }));
    await waitFor(() => expect(release).toHaveBeenCalledTimes(2));
    expect(release.mock.calls[1][1]).toBe(release.mock.calls[0][1]);
  });
  it("drops the reviewed payload on a workspace change", async () => {
    const user = userEvent.setup();
    const view = render(<AuthorityQuarantines />);
    await user.click(screen.getByRole("button", { name: "Check quarantines" }));
    await preview(user);
    principal.tenant_id = "workspace-b";
    view.rerender(<AuthorityQuarantines />);
    expect(screen.queryByRole("button", { name: "Confirm quarantine release" })).not.toBeInTheDocument();
    expect(screen.queryByText("issuer-a")).not.toBeInTheDocument();
  });
});
