import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import { AppQueryProvider } from "@/lib/query";
import type { TenantSetupChecklist } from "@/lib/api";
import { SetupIssuerChoice } from "@/pages/wizard/SetupIssuerChoice";
import { SetupRootCeremony } from "@/pages/wizard/SetupRootCeremony";

const { api } = vi.hoisted(() => ({
  api: {
    previewCACeremony: vi.fn(),
    createCACeremony: vi.fn(),
    caCeremony: vi.fn(),
    approveCACeremony: vi.fn(),
    createRootCA: vi.fn(),
    caAuthorities: vi.fn(),
    singleOperator: vi.fn(),
  },
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));

const admin = { subject: "operator", tenant_id: "tenant-a" };
const opened = {
  id: "ceremony-a",
  tenant_id: admin.tenant_id,
  purpose: "root:" + "a".repeat(64),
  opener: admin.subject,
  approvals: 0,
  threshold: 1,
  status: "pending",
};
const preview = {
  ready: true,
  operation: "create_root",
  root_review_key: "c".repeat(64),
  request_fingerprint: "b".repeat(64),
  approval_threshold: 1,
  normalized_spec: { common_name: "Trust Root CA" },
  preview_writes: [],
  preview_external_effects: [],
  changes: [],
  risks: [],
  verification_steps: [],
  sensitive_inputs: [],
};
const root = {
  id: "root-a",
  tenant_id: admin.tenant_id,
  kind: "root",
  status: "active",
  signer_handle: "root-handle",
  certificate_pem: "-----BEGIN CERTIFICATE-----\npublic\n-----END CERTIFICATE-----",
};
const selected = vi.fn();
function mount() {
  return render(
    <MemoryRouter>
      <AppQueryProvider>
        <SetupRootCeremony user={admin} onSelect={selected} />
      </AppQueryProvider>
    </MemoryRouter>,
  );
}
async function reviewAndOpen() {
  await waitFor(() => expect(screen.getByRole("button", { name: "Review built-in root CA" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Review built-in root CA" }));
  const dialog = await screen.findByRole("dialog", { name: "Review CA ceremony" });
  fireEvent.click(within(dialog).getByRole("button", { name: "Start reviewed ceremony" }));
  await screen.findByText(opened.id);
}
beforeEach(() => {
  vi.resetAllMocks();
  api.previewCACeremony.mockResolvedValue(preview);
  api.createCACeremony.mockResolvedValue(opened);
  api.caCeremony.mockResolvedValue(opened);
  api.singleOperator.mockResolvedValue({ enabled: true, available: true });
  api.createRootCA.mockResolvedValue(root);
  api.caAuthorities.mockResolvedValue({ items: [root] });
  selected.mockResolvedValue(undefined);
});
it("shows an effect-free review, requires explicit sole approval, and selects the exact active root after readback", async () => {
  mount();
  expect(api.createCACeremony).not.toHaveBeenCalled();
  await reviewAndOpen();
  // The console asks for the server's floor and starts exactly the reviewed
  // count: one approval, which the only operator's marked approval meets.
  expect(api.previewCACeremony).toHaveBeenCalledWith(expect.objectContaining({ operation: "create_root", threshold: 0 }));
  expect(api.createCACeremony).toHaveBeenCalledWith(expect.objectContaining({ threshold: 1 }), expect.any(String));
  expect(screen.getByRole("button", { name: "Create approved root CA" })).toBeDisabled();
  api.approveCACeremony.mockResolvedValue({ ...opened, approvals: 1 });
  fireEvent.click(await screen.findByRole("button", { name: /approve as the only operator/i }));
  expect(api.approveCACeremony).not.toHaveBeenCalled();
  api.caCeremony.mockResolvedValue({ ...opened, approvals: 1 });
  const confirmation = screen.getByRole("group");
  fireEvent.click(within(confirmation).getAllByRole("button").at(-1)!);
  await waitFor(() => expect(screen.getByRole("button", { name: "Create approved root CA" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Create approved root CA" }));
  await waitFor(() => expect(selected).toHaveBeenCalledExactlyOnceWith(root.id));
  expect(api.createRootCA).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ ceremony_id: opened.id }), expect.any(String));
});
it("rechecks a canceled ceremony before creating a root and refuses a preview reporting writes", async () => {
  mount();
  await waitFor(() => expect(screen.getByRole("button", { name: "Review built-in root CA" })).toBeEnabled());
  api.previewCACeremony.mockResolvedValueOnce({ ...preview, preview_writes: ["unexpected"] });
  fireEvent.click(screen.getByRole("button", { name: "Review built-in root CA" }));
  await screen.findByRole("alert");
  expect(api.createCACeremony).not.toHaveBeenCalled();
  api.caCeremony.mockResolvedValue({ ...opened, approvals: 2 });
  await reviewAndOpen();
  const create = screen.getByRole("button", { name: "Create approved root CA" });
  await waitFor(() => expect(create).toBeEnabled());
  api.caCeremony.mockResolvedValue({ ...opened, approvals: 2, status: "cancelled" });
  fireEvent.click(create);
  await screen.findByRole("alert");
  expect(api.createRootCA).not.toHaveBeenCalled();
  expect(selected).not.toHaveBeenCalled();
});
it.each(["completed", "pending"] as const)("recovers an uncertain creation in a new browser when the ceremony is %s", async (status) => {
  api.caCeremony.mockResolvedValue({ ...opened, approvals: 2 });
  const first = mount();
  await reviewAndOpen();
  const create = screen.getByRole("button", { name: "Create approved root CA" });
  await waitFor(() => expect(create).toBeEnabled());
  api.createRootCA.mockRejectedValueOnce(new Error("connection closed"));
  fireEvent.click(create);
  await screen.findByText("connection closed");
  const original = api.createRootCA.mock.calls[0];
  first.unmount();
  api.previewCACeremony.mockResolvedValue({
    ...preview,
    existing_root_ceremony: { id: opened.id, purpose: opened.purpose, authority_id: status === "completed" ? root.id : undefined },
  });
  api.caCeremony.mockResolvedValue({ ...opened, approvals: 2, status });
  mount();
  expect(api.createRootCA).toHaveBeenCalledTimes(1);
  const recover = await screen.findByRole("button", { name: status === "completed" ? "Recover root creation result" : "Create approved root CA" });
  await waitFor(() => expect(recover).toBeEnabled());
  fireEvent.click(recover);
  await waitFor(() => expect(selected).toHaveBeenCalledExactlyOnceWith(root.id));
  expect(api.createRootCA.mock.calls).toEqual(status === "completed" ? [original] : [original, original]);
  expect(api.approveCACeremony).not.toHaveBeenCalled();
  expect(api.createCACeremony).toHaveBeenCalledTimes(1);
});

it("requires the new root in this tenant's inventory and retries selection without creating another key", async () => {
  api.caCeremony.mockResolvedValue({ ...opened, approvals: 2 });
  api.caAuthorities.mockResolvedValueOnce({ items: [{ ...root, tenant_id: "other-tenant" }] });
  mount();
  await reviewAndOpen();
  const create = screen.getByRole("button", { name: "Create approved root CA" });
  await waitFor(() => expect(create).toBeEnabled());
  fireEvent.click(create);
  await screen.findByRole("alert");
  expect(selected).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Use the recorded root CA" }));
  await waitFor(() => expect(selected).toHaveBeenCalledExactlyOnceWith(root.id));
  expect(api.createRootCA).toHaveBeenCalledTimes(1);
});
it("does not offer approval with other people to somebody who works alone, and calls a complete ceremony approved", async () => {
  mount();
  await reviewAndOpen();
  await waitFor(() => expect(api.singleOperator).toHaveBeenCalled());
  await waitFor(() => expect(screen.queryByRole("link", { name: /approve with other people/i })).not.toBeInTheDocument());
  expect(screen.getByText(/Ceremony pending/)).toBeInTheDocument();
  api.caCeremony.mockResolvedValue({ ...opened, approvals: 1 });
  fireEvent.click(screen.getByRole("button", { name: "Refresh ceremony approvals" }));
  expect(await screen.findByText(/Ceremony approved\. Approval count 1 of 1/)).toBeInTheDocument();
});
it("keeps root creation available when one recorded custodian meets a higher threshold in single-operator mode", async () => {
  api.previewCACeremony.mockResolvedValue({ ...preview, approval_threshold: 2 });
  api.createCACeremony.mockResolvedValue({ ...opened, threshold: 2 });
  api.caCeremony.mockResolvedValue({ ...opened, threshold: 2, approvals: 2, recorded_approvals: 1, sole_operator: true });
  mount();
  await reviewAndOpen();
  expect(await screen.findByText(/Ceremony approved.*1 custodian approved.*single-operator.*threshold 2/i)).toBeVisible();
  expect(screen.queryByText(/Approval count 2 of 2/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Create approved root CA" })).toBeEnabled();
});
it("leaves approvals to independent custodians when single-operator mode is unavailable", async () => {
  api.singleOperator.mockResolvedValue({ enabled: true, available: false });
  mount();
  await reviewAndOpen();
  // The two-person way: the server's floor of one approver besides the opener.
  expect(api.previewCACeremony).toHaveBeenCalledWith(expect.objectContaining({ threshold: 0 }));
  expect(api.createCACeremony).toHaveBeenCalledWith(expect.objectContaining({ threshold: 1 }), expect.any(String));
  await waitFor(() => expect(api.singleOperator).toHaveBeenCalled());
  expect(screen.queryByRole("button", { name: /approve as the only operator/i })).not.toBeInTheDocument();
  expect(screen.getByRole("link", { name: /approve with other people/i })).toHaveAttribute("href", "/ca-hierarchy?tab=lifecycle");
  expect(screen.getByRole("button", { name: "Create approved root CA" })).toBeDisabled();
  expect(api.approveCACeremony).not.toHaveBeenCalled();
});

it("requires a matching completed ceremony before selecting a recovered authority", async () => {
  api.previewCACeremony.mockResolvedValue({ ...preview, existing_root_ceremony: { id: opened.id, purpose: opened.purpose, authority_id: root.id } });
  mount();
  await screen.findByText(opened.id);
  await waitFor(() => expect(api.singleOperator).toHaveBeenCalled());
  expect(screen.getByRole("button", { name: "Create approved root CA" })).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Recover root creation result" })).not.toBeInTheDocument();
  expect(selected).not.toHaveBeenCalled();
});

it("starts the count a regulated server asks for and refuses a ceremony with another count", async () => {
  api.previewCACeremony.mockResolvedValue({ ...preview, approval_threshold: 2 });
  api.createCACeremony.mockResolvedValue({ ...opened, threshold: 2 });
  api.caCeremony.mockResolvedValue({ ...opened, threshold: 2 });
  mount();
  await reviewAndOpen();
  expect(api.createCACeremony).toHaveBeenCalledWith(expect.objectContaining({ threshold: 2 }), expect.any(String));
  expect(screen.getByRole("button", { name: "Create approved root CA" })).toBeDisabled();
});

it("shows a ceremony that is already open when the guide loads, and only the choice when there is none", async () => {
  const editing = vi.fn();
  const mountChoice = () =>
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <SetupIssuerChoice user={admin} checklist={{} as TenantSetupChecklist} canConfigure onSaved={vi.fn()} onEditing={editing} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
  const first = mountChoice();
  await waitFor(() => expect(api.previewCACeremony).toHaveBeenCalledWith(expect.objectContaining({ find_existing_root: true })));
  expect(screen.getByRole("button", { name: "Create a built-in CA" })).toBeEnabled();
  expect(screen.queryByText(opened.id)).toBeNull();
  expect(editing).not.toHaveBeenCalled();
  first.unmount();

  api.previewCACeremony.mockResolvedValue({ ...preview, existing_root_ceremony: { id: opened.id, purpose: opened.purpose } });
  mountChoice();
  await screen.findByText(opened.id);
  expect(editing).toHaveBeenCalledWith(true);
  expect(api.createCACeremony).not.toHaveBeenCalled();
});
