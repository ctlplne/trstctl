import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import { CertificateRenewalReview } from "@/pages/certificates/CertificateRenewalReview";
import { ApiError } from "@/lib/apiTransport";
import type { Certificate, Identity } from "@/lib/api";

const mock = vi.hoisted(() => ({ previewSelectedRenewal: vi.fn(), applySelectedRenewal: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: mock }));
const account = { tenant_id: "tenant-a", subject: "operator" };
const identity = { id: "identity-a", kind: "x509_certificate", status: "deployed" } as Identity;
const leaf = { id: "leaf-a", subject: "orders.example.test", status: "active", fingerprint: "sha-a", identity_ids: [identity.id] } as Certificate;
const plan = {
  ready: true,
  identity_id: identity.id,
  request_fingerprint: "review-a",
  expected_version: 9,
  warnings: [],
  selected_renewal: {
    certificate_id: leaf.id,
    fingerprint: leaf.fingerprint,
    issuer_id: "Corporate CA",
    target_id: "orders-listener",
    approval_required: true,
  },
};
const click = () => fireEvent.click(screen.getByRole("button", { name: "Submit reviewed renewals" }));
const show = (certificates: Certificate[]) =>
  render(
    <MemoryRouter>
      <CertificateRenewalReview
        ids={certificates.map((c) => c.id)}
        certificates={certificates}
        identities={[identity]}
        account={account}
        onClose={() => {}}
        onAccepted={() => {}}
      />
    </MemoryRouter>,
  );
beforeEach(() => {
  mock.previewSelectedRenewal.mockReset();
  mock.applySelectedRenewal.mockReset();
});
it("shows the exact issuer, leaf and target, refuses unmanaged rows and submits only after review", async () => {
  mock.previewSelectedRenewal.mockResolvedValue(plan);
  mock.applySelectedRenewal.mockResolvedValue({ ...identity, status: "renewing" });
  show([leaf, { ...leaf, id: "other", subject: "unmanaged.example.test", identity_ids: [] }]);
  await screen.findByText(leaf.fingerprint);
  expect(screen.getByRole("dialog")).toHaveAccessibleDescription(/does not change/i);
  expect(screen.getByRole("dialog")).toHaveClass("relative", "bg-card");
  expect(screen.getByText(/Corporate CA.*orders-listener/)).toBeTruthy();
  expect(screen.getByText(/Select an active certificate/)).toBeTruthy();
  expect(mock.previewSelectedRenewal).toHaveBeenCalledTimes(1);
  expect(mock.applySelectedRenewal).not.toHaveBeenCalled();
  click();
  await screen.findByRole("link", { name: /Renewal accepted/ });
  expect(mock.applySelectedRenewal).toHaveBeenCalledExactlyOnceWith(plan, account, expect.any(AbortSignal), undefined);
  expect(screen.getByRole("button", { name: "Submit reviewed renewals" })).toBeDisabled();
});
it("shows the assigned responder and keeps issuance separate from installation without a destination", async () => {
  const selected = { ...plan.selected_renewal, owner_id: "workload", certificate_owner_id: "orders-on-call", target_id: undefined };
  mock.previewSelectedRenewal.mockResolvedValue({ ...plan, selected_renewal: selected });
  mock.applySelectedRenewal.mockResolvedValue({ ...identity, status: "renewing" });
  show([{ ...leaf, owner_id: "orders-on-call" }]);
  await screen.findByText(/Certificate owner orders-on-call/);
  expect(screen.getByText(/arrange installation with the key holder/)).toBeVisible();
  click();
  await screen.findByRole("link", { name: /check whether a new certificate was issued/ });
  expect(screen.queryByText(/delivery receipt/)).toBeNull();
});

it("requires a fresh inventory review if a responder changed before preview", async () => {
  mock.previewSelectedRenewal.mockResolvedValue({
    ...plan,
    selected_renewal: { ...plan.selected_renewal, owner_id: "workload", certificate_owner_id: "new-responder" },
  });
  show([{ ...leaf, owner_id: "old-responder" }]);
  expect(await screen.findByRole("alert")).toHaveTextContent("changed");
  expect(screen.getByRole("button", { name: "Submit reviewed renewals" })).toBeDisabled();
  expect(mock.applySelectedRenewal).not.toHaveBeenCalled();
});

it("keeps the same reviewed command across independent approval and records its receipt", async () => {
  mock.previewSelectedRenewal.mockResolvedValue(plan);
  mock.applySelectedRenewal
    .mockRejectedValueOnce(
      new ApiError(
        403,
        JSON.stringify({
          code: "identity_approval_required",
          approval_request_id: "7c81bd64-ab42-4779-8c3d-a6ed2743cdee",
          approval_status: "pending",
          identity_id: identity.id,
        }),
      ),
    )
    .mockResolvedValueOnce(identity);
  show([leaf]);
  await screen.findByText(leaf.fingerprint);
  click();
  await screen.findByRole("link", { name: /Open approval request 7c81bd64-ab42-4779-8c3d-a6ed2743cdee/ });
  click();
  await screen.findByRole("link", { name: /Renewal accepted/ });
  expect(mock.applySelectedRenewal.mock.calls).toEqual([
    [plan, account, expect.any(AbortSignal), undefined],
    [plan, account, expect.any(AbortSignal), undefined],
  ]);
});
it("refuses to submit a preview that points at a different certificate", async () => {
  mock.previewSelectedRenewal.mockResolvedValue({ ...plan, selected_renewal: { ...plan.selected_renewal, fingerprint: "other" } });
  show([leaf]);
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("changed"));
  expect(screen.getByRole("button", { name: "Submit reviewed renewals" })).toHaveAccessibleDescription(/changed/);
  expect(screen.getByRole("button", { name: "Submit reviewed renewals" })).toBeDisabled();
  expect(mock.applySelectedRenewal).not.toHaveBeenCalled();
});
it("states before submission that the host will replace the requester's key", async () => {
  const explanation =
    "The host agent creates a new key on payments-nginx. This replaces the key the requester created, as recorded in the installation check. The current pair stays as the rollback copy until the new certificate is served.";
  mock.previewSelectedRenewal.mockResolvedValue({
    ...plan,
    key_plan: { next_key: "host_generated", replaces_requester_key: true, explanation },
  });
  show([leaf]);
  expect(await screen.findByText(explanation)).toBeVisible();
  expect(screen.getByText("Next key:")).toBeVisible();
  expect(mock.applySelectedRenewal).not.toHaveBeenCalled();
});
