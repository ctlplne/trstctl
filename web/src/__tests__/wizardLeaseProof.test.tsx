import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RbacProvider } from "@/components/rbac";
import { ApiError } from "@/lib/api";
import { WizardLeaseProof, type WizardLeaseAttempt } from "@/pages/wizard/WizardLeaseProof";

const controls = vi.hoisted(() => ({ issue: vi.fn(), preview: false, runnable: true, unavailable: false }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, issueDynamicLease: controls.issue } };
});
vi.mock("@/auth/AuthProvider", async (original) => ({
  ...(await original<typeof import("@/auth/AuthProvider")>()),
  useAuth: () => ({ preview: controls.preview, user: { subject: "wizard-user" } }),
}));
vi.mock("@/lib/capabilities", async (original) => ({
  ...(await original<typeof import("@/lib/capabilities")>()),
  useCapabilities: () => ({ error: controls.unavailable }),
  useCapabilityExecution: (family: string, operation: string) => ({
    runnable: family === "F65" && operation === "issueDynamicSecretLease" && controls.runnable,
    checking: false,
  }),
}));

const receipt = {
  id: "lease-abc",
  provider: "postgres",
  role: "readonly",
  requested_by: "wizard-user",
  state: "active",
  issued_at: "2026-08-01T00:00:00Z",
  expires_at: "2026-08-01T00:15:00Z",
  credential: "must-stay-private",
};

function Trial({ permissions = ["*"], show = true }: { permissions?: string[]; show?: boolean }) {
  const [attempt, update] = useState<WizardLeaseAttempt | null>(null);
  return (
    <MemoryRouter>
      <RbacProvider permissions={permissions}>{show && <WizardLeaseProof attempt={attempt} onChange={update} disabled={false} />}</RbacProvider>
    </MemoryRouter>
  );
}

async function open(permissions?: string[]) {
  const user = userEvent.setup();
  const view = render(<Trial permissions={permissions} />);
  await user.click(screen.getByText(/test a dynamic secret provider/i));
  return { user, view };
}

describe("wizard dynamic lease proof", () => {
  beforeEach(() => {
    controls.issue.mockReset();
    controls.preview = false;
    controls.runnable = true;
    controls.unavailable = false;
  });

  it("blocks empty provider and role, then submits the exact trimmed pair once", async () => {
    controls.issue.mockResolvedValueOnce(receipt);
    const { user } = await open();
    const provider = screen.getByLabelText("Lease provider");
    const role = screen.getByLabelText("Lease role");
    const send = screen.getByRole("button", { name: "Issue dynamic lease" });
    await user.clear(provider);
    await user.type(provider, "  ");
    await user.clear(role);
    await user.click(send);
    expect(await screen.findAllByRole("alert")).toHaveLength(2);
    expect(controls.issue).not.toHaveBeenCalled();
    await user.type(provider, "postgres ");
    await user.type(role, " readonly ");
    await user.click(send);
    expect(await screen.findByRole("status")).toHaveTextContent(receipt.id);
    expect(controls.issue).toHaveBeenCalledTimes(1);
    expect(controls.issue).toHaveBeenCalledWith({ provider: "postgres", role: "readonly", ttl_seconds: 900 }, expect.stringMatching(/\S/));
  });

  it("explains the live effect, links to source setup and keeps a saved attempt across step changes", async () => {
    controls.issue
      .mockRejectedValueOnce(new ApiError(504, JSON.stringify({ code: "lease_request_pending", lease_id: receipt.id, detail: "must-stay-private" })))
      .mockRejectedValueOnce(new ApiError(403, "must-stay-private"))
      .mockResolvedValueOnce(receipt);
    const { user, view } = await open();
    const link = screen.getByRole("link", { name: /Automatic secret sources/i });
    expect(link).toHaveAttribute("href", "/secrets/engines");
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText(/Add source.*Open temporary credential.*My lease requests/)).toBeVisible();
    expect(screen.getByText(/real credential.*15 minutes/)).toBeVisible();
    expect(controls.issue).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Issue dynamic lease" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("lease-abc");
    expect(document.body.textContent).not.toContain("must-stay-private");
    const [request, key] = controls.issue.mock.calls[0];
    expect(request).toEqual({ provider: "postgres", role: "readonly", ttl_seconds: 900 });
    expect(key).toMatch(/\S/);
    view.rerender(<Trial show={false} />);
    view.rerender(<Trial />);
    expect(screen.getByLabelText("Lease provider")).toBeDisabled();
    expect(screen.getByLabelText("Lease role")).toBeDisabled();
    expect(controls.issue).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole("button", { name: "Retry the exact request" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("lease-abc");
    expect(document.body.textContent).not.toContain("must-stay-private");
    await user.click(screen.getByRole("button", { name: "Retry the exact request" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/lease-abc.*check.*revoke/i);
    expect(controls.issue.mock.calls).toEqual([
      [request, key],
      [request, key],
      [request, key],
    ]);
    expect(screen.queryByRole("button", { name: /Issue dynamic lease|Retry the exact request/ })).toBeNull();
    expect(document.body.textContent).not.toContain("must-stay-private");
  });

  it.each([
    { provider: "other" },
    { role: "wrong" },
    { state: "pending" },
    { id: "lease-other" },
    { id: "" },
    { expires_at: "bad" },
    { requested_by: "another-user" },
  ])("rejects an unrelated or incomplete receipt after a saved request %j", async (change) => {
    controls.issue
      .mockRejectedValueOnce(new ApiError(504, JSON.stringify({ code: "lease_request_pending", lease_id: receipt.id })))
      .mockResolvedValueOnce({ ...receipt, ...change });
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: "Issue dynamic lease" }));
    await user.click(await screen.findByRole("button", { name: "Retry the exact request" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("lease-abc");
    expect(screen.queryByRole("status")).toBeNull();
    expect(document.body.textContent).not.toContain("must-stay-private");
  });

  it("allows correction after an initial refusal but preserves the next attempt after a lost reply", async () => {
    controls.issue.mockRejectedValueOnce(new ApiError(422, "must-stay-private")).mockRejectedValueOnce(new TypeError("offline"));
    const { user } = await open();
    await user.click(screen.getByRole("button", { name: "Issue dynamic lease" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/source ID/i);
    const source = screen.getByLabelText("Lease provider");
    await user.clear(source);
    await user.type(source, "orders-reader");
    await user.click(screen.getByRole("button", { name: "Issue dynamic lease" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Access might still be granted/);
    expect(controls.issue.mock.calls[1][0].provider).toBe("orders-reader");
    expect(controls.issue.mock.calls[1][1]).not.toBe(controls.issue.mock.calls[0][1]);
    expect(source).toBeDisabled();
    expect(document.body.textContent).not.toContain("must-stay-private");
  });

  it.each([
    { permissions: ["decoys:read"], link: false, preview: false, runnable: true, unavailable: false },
    { permissions: ["secrets:read"], link: true, preview: false, runnable: true, unavailable: false },
    { permissions: ["*"], link: true, preview: false, runnable: false, unavailable: false },
    { permissions: ["*"], link: true, preview: false, runnable: true, unavailable: true },
    { permissions: ["*"], link: false, preview: true, runnable: true, unavailable: false },
  ])("keeps setup distinct from the right to issue %j", async ({ permissions, link, preview, runnable, unavailable }) => {
    controls.preview = preview;
    controls.runnable = runnable;
    controls.unavailable = unavailable;
    await open(permissions);
    expect(!!screen.queryByRole("link")).toBe(link);
    expect(screen.queryByRole("button", { name: /Issue dynamic lease|Retry the exact request/ })).toBeNull();
    expect(controls.issue).not.toHaveBeenCalled();
  });
});
