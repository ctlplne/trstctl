import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import { PKISecretWorkflow } from "@/pages/secrets/PKISecretWorkflow";
import type { Me } from "@/lib/api";

const { session, preview, issue, invalidate } = vi.hoisted(() => ({
  session: { user: null as Me | null },
  preview: vi.fn(),
  issue: vi.fn(),
  invalidate: vi.fn(),
}));
vi.mock("@/auth/AuthProvider", async (original) => ({ ...(await original<typeof import("@/auth/AuthProvider")>()), useAuth: () => session }));
vi.mock("@/lib/query", async (original) => ({ ...(await original<typeof import("@/lib/query")>()), invalidateAppQueryKeys: invalidate }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, previewPKISecret: preview, issuePKISecret: issue } };
});

const id = "5134d3ab-c80d-40f5-8988-8903f3701667";
const grants = ["secrets:write", "certs:issue"];
const ownerRead = ["nhi:read", "owners:read"];
const plan = {
  ready: true,
  custody_mode: "requester_csr",
  common_name: "service.test",
  dns_names: ["service.test"],
  effective_ttl_seconds: 900,
  required_permission: "secrets:write",
  prerequisites: [],
  blockers: [],
  execute_writes: [],
  execute_external_effects: [],
  recovery_steps: [],
  verification_steps: [],
  cli_argv: [],
  request_fingerprint: "review-binding",
};
const receipt = { serial: "4351", certificate_id: id, common_name: "service.test", certificate: "synthetic-public-leaf" };
beforeEach(() => {
  session.user = { tenant_id: "tenant-a", subject: "requester", permissions: ["*"] };
  preview.mockReset().mockResolvedValue(plan);
  issue.mockReset().mockResolvedValue(receipt);
  invalidate.mockClear();
});
function ui() {
  return (
    <MemoryRouter>
      <PKISecretWorkflow loadBlocked={false} />
    </MemoryRouter>
  );
}
async function review(legacy = false) {
  const user = userEvent.setup();
  if (legacy) {
    preview.mockResolvedValueOnce({ ...plan, custody_mode: "deprecated_server_keygen" });
    await user.selectOptions(screen.getByLabelText("Key custody"), "legacy");
    await user.type(screen.getByLabelText("Common name"), "service.test");
  } else fireEvent.change(screen.getByLabelText("Certificate signing request (PKCS#10)"), { target: { value: "public-request" } });
  await user.click(screen.getByRole("button", { name: "Review without issuing" }));
  return user;
}
async function complete(legacy = false) {
  const user = await review(legacy);
  await user.click(await screen.findByRole("button", { name: "Issue reviewed certificate" }));
  return within(await screen.findByRole("region", { name: "Issued PKI certificate" }));
}
it("hands a writer the exact canonical certificate after issuance and invalidates stale ownership attribution", async () => {
  render(ui());
  const panel = await complete();
  const action = panel.getByRole("link", { name: "Check or assign a person in Owners" });
  expect(action).toHaveAttribute("href", "/owners?certificate=" + id);
  expect(panel.getByText(id)).toBeVisible();
  expect(panel.getByText(/Issuing a certificate does not assign a person/)).toBeVisible();
  expect(panel.getByRole("link", { name: /Review or revoke/ })).toHaveAttribute("href", "/certificates?tab=crlct&certificate_id=" + id);
  expect(invalidate).toHaveBeenCalledWith(expect.arrayContaining([["ownership-attribution"]]));
  expect(screen.getByRole("button", { name: "Previous" })).toBeDisabled();
  fireEvent.submit(screen.getByRole("form", { name: "Issue PKI secret" }));
  expect(issue).toHaveBeenCalledExactlyOnceWith({ csr_pem: "public-request", ttl_seconds: 900, preview_fingerprint: "review-binding" });
  fireEvent.click(screen.getByRole("button", { name: "Issue another certificate" }));
  expect(screen.queryByText(id)).toBeNull();
  expect(screen.queryByRole("link", { name: /in Owners/ })).toBeNull();
});
it("lets a directory and inventory reader review the exact owner and ask a writer to assign a person", async () => {
  session.user!.permissions = [...grants, ...ownerRead];
  render(ui());
  const panel = await complete();
  expect(panel.getByRole("link", { name: "Review the person in Owners" })).toHaveAttribute("href", "/owners?certificate=" + id);
  expect(panel.getByText(/ask an operator with owners:write/i)).toBeVisible();
  expect(panel.queryByRole("link", { name: /assign|revoke/i })).toBeNull();
});
it.each([[], ["owners:read"], ["nhi:read"], ["owners:read", "owners:write"]].map((grants) => ({ grants })))(
  "keeps only a safe handoff with partial directory grants $grants",
  async ({ grants: extra }) => {
    session.user!.permissions = [...grants, ...extra];
    render(ui());
    const panel = await complete();
    expect(panel.queryByRole("link")).toBeNull();
    expect(panel.getByText(/Share only the certificate ID and serial/i)).toBeVisible();
    expect(panel.getByText(id)).toBeVisible();
  },
);
it.each([undefined, "", id + "?owner=wrong", "00000000-0000-0000-0000-000000000000", "synthetic-public-leaf"])(
  "never guesses a certificate URL for a missing or malformed inventory ID %s",
  async (invalid) => {
    issue.mockResolvedValue({ ...receipt, certificate_id: invalid });
    render(ui());
    const panel = await complete();
    expect(panel.queryByRole("link")).toBeNull();
    expect(panel.getByText(/No usable certificate ID was returned/)).toBeVisible();
  },
);
it("keeps a one-time legacy key solely in the reveal panel until dismissal", async () => {
  issue.mockResolvedValue({ ...receipt, private_key: "synthetic-once-only" });
  render(ui());
  const panel = await complete(true);
  expect(panel.getByText(/synthetic-once-only/)).toBeVisible();
  expect(panel.queryByRole("link")).toBeNull();
  expect(panel.getByText(/save the one-time bundle/i)).toBeVisible();
  fireEvent.click(panel.getByRole("button", { name: "Dismiss" }));
  expect(panel.queryByText(/synthetic-once-only/)).toBeNull();
  expect(panel.getByRole("link", { name: /assign a person/ })).toHaveAttribute("href", "/owners?certificate=" + id);
  expect(invalidate.mock.calls.flat(Infinity)).not.toContain("synthetic-once-only");
});
it.each(["tenant", "actor", "grant", "current role"] as const)("clears an issued receipt and key after a %s change", async (change) => {
  issue.mockResolvedValue({ ...receipt, private_key: "synthetic-once-only" });
  const { rerender } = render(ui());
  const panel = await complete(true);
  expect(panel.getByText(/synthetic-once-only/)).toBeVisible();
  if (change === "tenant") session.user!.tenant_id = "tenant-b";
  if (change === "actor") session.user!.subject = "replacement";
  if (change === "grant") session.user!.permissions = grants;
  if (change === "current role") session.user!.roles = ["new-role"];
  rerender(ui());
  expect(screen.queryByText(/synthetic-once-only/)).toBeNull();
  expect(screen.queryByRole("region", { name: "Issued PKI certificate" })).toBeNull();
  expect(screen.queryByText(id)).toBeNull();
});
it("isolates a late issuance reply even when an operator returns to the original tenant", async () => {
  let finish!: (value: typeof receipt) => void;
  issue.mockReturnValueOnce(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  const { rerender } = render(ui());
  const user = await review();
  await user.click(await screen.findByRole("button", { name: "Issue reviewed certificate" }));
  expect(issue).toHaveBeenCalledTimes(1);
  session.user!.tenant_id = "tenant-b";
  rerender(ui());
  session.user!.tenant_id = "tenant-a";
  rerender(ui());
  await act(async () => finish(receipt));
  expect(invalidate).not.toHaveBeenCalled();
  expect(screen.queryByText(id)).toBeNull();
  expect(screen.queryByText(/synthetic-public-leaf/)).toBeNull();
  expect(screen.getByLabelText("Certificate signing request (PKCS#10)")).toHaveValue("");
});
it.each([["secrets:write"], ["certs:issue"], []].map((permissions) => ({ permissions })))(
  "explains both permissions without an unauthorized preview for $permissions",
  ({ permissions }) => {
    session.user!.permissions = permissions;
    render(ui());
    expect(screen.getByText(/secrets:write and certs:issue/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Review without issuing" })).toBeNull();
    expect(preview).not.toHaveBeenCalled();
  },
);
it.each([{ permissions: undefined }, { permissions: grants }, { permissions: [...grants, "approval:review"] }])(
  "shows each preview grant and both mandatory grants for $permissions",
  async ({ permissions }) => {
    preview.mockResolvedValueOnce({ ...plan, required_permissions: permissions });
    render(ui());
    await review();
    const required = screen.getByText("Required permissions").nextElementSibling!;
    expect(required.textContent).toBe((permissions ?? grants).join(", "));
  },
);

it("drops a delayed preview and holds the selected request stable while it is checked", async () => {
  let finish!: (value: typeof plan) => void;
  preview.mockReturnValueOnce(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  const { rerender } = render(ui());
  await review();
  expect(screen.getByLabelText("Certificate signing request (PKCS#10)")).toBeDisabled();
  expect(screen.getByLabelText("Key custody")).toBeDisabled();
  session.user!.subject = "another-issuer";
  rerender(ui());
  await act(async () => finish(plan));
  expect(screen.queryByText("review-binding")).toBeNull();
  expect(screen.queryByRole("button", { name: "Issue reviewed certificate" })).toBeNull();
  expect(screen.getByLabelText("Certificate signing request (PKCS#10)")).toHaveValue("");
  expect(issue).not.toHaveBeenCalled();
});
it("withdraws a receipt after losing issuer access and never restores its links", async () => {
  const { rerender } = render(ui());
  await complete();
  expect(screen.getByRole("link", { name: /assign a person/ })).toBeVisible();
  session.user!.permissions = ["secrets:write"];
  rerender(ui());
  expect(screen.queryByText(id)).toBeNull();
  session.user!.permissions = ["*"];
  rerender(ui());
  expect(screen.queryByText(id)).toBeNull();
  expect(screen.queryByRole("link", { name: /assign a person/ })).toBeNull();
});
it("withholds the Audit shortcut and revocation claim for a limited issuer", async () => {
  session.user!.permissions = [...grants, "certs:read"];
  render(ui());
  const user = userEvent.setup();
  await user.selectOptions(screen.getByLabelText("Key custody"), "legacy");
  expect(screen.queryByRole("link", { name: /Review every legacy use in Audit/ })).toBeNull();
  await user.selectOptions(screen.getByLabelText("Key custody"), "csr");
  const panel = await complete();
  expect(panel.getByRole("link", { name: "Review this exact certificate" })).toHaveAttribute("href", "/certificates?tab=crlct&certificate_id=" + id);
  expect(panel.queryByRole("link", { name: /revoke/i })).toBeNull();
});
