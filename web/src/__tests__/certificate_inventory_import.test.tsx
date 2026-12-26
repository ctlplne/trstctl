import { cleanup, act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { CertificateImport } from "@/pages/certificates/CertificateImport";
import { ApiError } from "@/lib/api";
import type { Me } from "@/lib/api";

const mocks = vi.hoisted(() => ({
  owners: vi.fn(),
  recoverCertificateFromPEM: vi.fn(),
  previewSwitchingImport: vi.fn(),
  applySwitchingImport: vi.fn(),
  listSwitchingImports: vi.fn(),
  getSwitchingImport: vi.fn(),
  switchingImportRows: vi.fn(),
  listSwitchingWaves: vi.fn(),
  previewSwitchingWave: vi.fn(),
  cutOverSwitchingWave: vi.fn(),
  rollbackSwitchingWave: vi.fn(),
  resumeSwitchingWave: vi.fn(),
  profiles: vi.fn(),
  caAuthorities: vi.fn(),
  externalCAs: vi.fn(),
  connectorTargets: vi.fn(),
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: mocks }));
const operator = { subject: "buyer", tenant_id: "tenant", permissions: ["certs:read", "certs:write", "owners:write"] } as Me;
const preview = {
  digest: "reviewed",
  rows: 3,
  counts: { mapped_with_gaps: 1, duplicate: 1, unparseable: 1 },
  items: [
    { row: 3, outcome: "duplicate", duplicate_of: 2 },
    { row: 4, outcome: "unparseable", reason: "missing fingerprint", unmapped_count: 2, unmapped_columns: ["Approval Team", "Deployment Route"] },
  ],
  known: 0,
  owners: [],
  folders: [],
  applications: [],
  gap_counts: {},
  items_truncated: false,
};
const id = "5b443047-78f6-4c5f-bf83-15ddb23cad24";
const completed = { id, name: "December inventory", status: "completed", rows_applied: 1, rows_recorded: 3, rows_total: 3 };
function view(user = operator, location = "/certificates?import=new") {
  return (
    <MemoryRouter initialEntries={[location]}>
      <AppQueryProvider>
        <CertificateImport user={user} />
      </AppQueryProvider>
    </MemoryRouter>
  );
}
const exportText = "Thumbprint,Owner\nexample,buyer";
function chooseFile(content = exportText) {
  const file = new File([content], "inventory.csv", { type: "text/csv" });
  Object.defineProperty(file, "text", { value: async () => content });
  fireEvent.change(screen.getByLabelText("Certificate export"), { target: { files: [file] } });
  fireEvent.change(screen.getByLabelText("Import name"), { target: { value: "December inventory" } });
}
beforeEach(() => {
  vi.resetAllMocks();
  sessionStorage.clear();
  mocks.listSwitchingWaves.mockResolvedValue({ items: [] });
  mocks.listSwitchingImports.mockResolvedValue({ items: [] });
  mocks.previewSwitchingImport.mockResolvedValue(preview);
  mocks.getSwitchingImport.mockResolvedValue(completed);
  mocks.switchingImportRows.mockResolvedValue({ items: [], next_after: "" });
});
it("previews the mapped file without writing and reuses the reviewed request after a lost response", async () => {
  mocks.applySwitchingImport.mockRejectedValueOnce(new Error("offline")).mockResolvedValue(completed);
  render(view());
  chooseFile();
  fireEvent.click(screen.getByText("Map column headings"));
  fireEvent.change(screen.getByLabelText("SHA-256 fingerprint"), { target: { value: "Thumbprint" } });
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByText("missing fingerprint")).toBeVisible();
  expect(screen.getByText(/Unmapped fields on this row \(2\).*Approval Team, Deployment Route/)).toBeVisible();
  expect(mocks.applySwitchingImport).not.toHaveBeenCalled();
  expect(mocks.previewSwitchingImport.mock.calls[0][0]).toEqual({ name: completed.name, export: exportText, column_map: { Thumbprint: "fingerprint_sha256" } });
  fireEvent.click(screen.getByRole("button", { name: "Apply reviewed import" }));
  await screen.findByRole("alert");
  fireEvent.click(screen.getByRole("button", { name: "Apply reviewed import" }));
  expect(await screen.findByText("Import complete")).toBeVisible();
  const [first, retry] = mocks.applySwitchingImport.mock.calls;
  expect(first[0]).toEqual({ ...mocks.previewSwitchingImport.mock.calls[0][0], preview_digest: preview.digest });
  expect(first[1]).toBeTruthy();
  expect(retry.slice(0, 2)).toEqual(first.slice(0, 2));
});
it("sends an unanswered import again as it was after a reload", async () => {
  mocks.applySwitchingImport.mockRejectedValueOnce(new Error("offline")).mockResolvedValue(completed);
  const review = async () => {
    chooseFile();
    fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
    fireEvent.click(await screen.findByRole("button", { name: "Apply reviewed import" }));
  };
  render(view());
  await review();
  await screen.findByRole("alert");
  cleanup();
  // The first request did arrive, so the second preview reads a changed inventory.
  mocks.previewSwitchingImport.mockResolvedValue({ ...preview, digest: "after" });
  render(view());
  await review();
  expect(await screen.findByText("Import complete")).toBeVisible();
  const [first, again] = mocks.applySwitchingImport.mock.calls;
  expect(again.slice(0, 2)).toEqual(first.slice(0, 2));
});
it("requires owner creation permission only when the preview would create an owner", async () => {
  mocks.previewSwitchingImport.mockResolvedValue({ ...preview, owners: [{ email: "buyer@example.test", create: true, rows: 1 }] });
  render(view({ ...operator, permissions: ["certs:read", "certs:write"] }));
  chooseFile();
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByRole("button", { name: "Apply reviewed import" })).toBeDisabled();
  expect(screen.getByText(/owners:write/)).toBeVisible();
  expect(mocks.applySwitchingImport).not.toHaveBeenCalled();
});

it("shows which source statuses kept a certificate out of the import", async () => {
  const reason = "The source reports this certificate as revoked. It cannot enter active inventory from this export.";
  mocks.previewSwitchingImport.mockResolvedValue({ ...preview, counts: { withheld: 1 }, items: [{ row: 2, outcome: "withheld", reason }] });
  render(view());
  chooseFile("Cert disposition,fingerprint_sha256\nrevoked,example");
  fireEvent.change(screen.getByLabelText("Source certificate status"), { target: { value: "Cert disposition" } });
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByText(reason)).toBeVisible();
  expect(screen.getByText(/Row 2.*Withheld from active inventory/i)).toBeVisible();
  expect(mocks.previewSwitchingImport.mock.calls[0][0].column_map).toEqual({ "Cert disposition": "certificate_status" });
  expect(mocks.applySwitchingImport).not.toHaveBeenCalled();
});
it("maps the previous manager's approval column and displays the source rule on preview", async () => {
  mocks.previewSwitchingImport.mockResolvedValue({
    ...preview,
    items: [
      {
        row: 2,
        outcome: "mapped",
        cutover_approval_required: true,
        source_route: { policy: "Payroll TLS", ca_account: "Payroll account", deployment_target: "Payroll virtual server" },
      },
    ],
  });
  render(view());
  chooseFile("Thumbprint,Approval before transfer,PKI policy,Issuer tenant,Load balancer\nexample,yes,Payroll TLS,Payroll account,Payroll virtual server");
  fireEvent.click(screen.getByText("Map column headings"));
  fireEvent.change(screen.getByLabelText("Approval required to transfer renewal"), { target: { value: "Approval before transfer" } });
  fireEvent.change(screen.getByLabelText("Source policy name"), { target: { value: "PKI policy" } });
  fireEvent.change(screen.getByLabelText("Source CA account name"), { target: { value: "Issuer tenant" } });
  fireEvent.change(screen.getByLabelText("Source deployment target name"), { target: { value: "Load balancer" } });
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByText("Source requires approval before transfer")).toBeVisible();
  expect(mocks.previewSwitchingImport.mock.calls[0][0].column_map).toEqual({
    "Approval before transfer": "cutover_approval_required",
    "PKI policy": "source_policy",
    "Issuer tenant": "source_ca_account",
    "Load balancer": "source_deployment_target",
  });
  for (const name of ["Payroll TLS", "Payroll account", "Payroll virtual server"]) expect(screen.getByText(name)).toBeVisible();
  expect(mocks.applySwitchingImport).not.toHaveBeenCalled();
});
it("makes the operator preview again after a stale digest", async () => {
  mocks.applySwitchingImport.mockRejectedValue(new ApiError(409, '{"detail":"preview again"}'));
  render(view());
  chooseFile();
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  fireEvent.click(await screen.findByRole("button", { name: "Apply reviewed import" }));
  expect(await screen.findByRole("button", { name: "Preview import" })).toBeEnabled();
  expect(screen.queryByRole("button", { name: "Apply reviewed import" })).toBeNull();
});
it("keeps a recognized private key off the network", async () => {
  render(view());
  chooseFile("-----BEGIN PRIVATE KEY-----");
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/private key/i);
  expect(mocks.previewSwitchingImport).not.toHaveBeenCalled();
});
it.each([
  ['{"count":1,"results":[{"type":"SSL_CERTIFICATE_TYPE_VIRTUALSERVICE","enckey_base64":"sample"}]}', /private key/i],
  ['{"count":1,"results":[{"dynamic_params":[{"is_sensitive":true,"value":"sample"}]}]}', /omit certificate management parameters/i],
  ['{"count":1,"results":[{"key":"sample","key":""}]}', /repeats a JSON field/i],
])("keeps nonpublic or ambiguous appliance exports local", async (content, message) => {
  render(view());
  chooseFile(String(content));
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(message);
  expect(mocks.previewSwitchingImport).not.toHaveBeenCalled();
});
it("drops a late preview after the signed-in operator changes", async () => {
  let finish!: (value: typeof preview) => void;
  mocks.previewSwitchingImport.mockReturnValue(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  const ui = render(view());
  chooseFile();
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  await waitFor(() => expect(mocks.previewSwitchingImport).toHaveBeenCalled());
  ui.rerender(view({ ...operator, tenant_id: "another" }));
  await act(async () => finish(preview));
  expect(screen.queryByRole("button", { name: "Apply reviewed import" })).toBeNull();
  expect(mocks.applySwitchingImport).not.toHaveBeenCalled();
});

it("lets a read-only operator reopen a receipt and page through rows", async () => {
  mocks.listSwitchingImports.mockResolvedValue({ items: [completed] });
  mocks.switchingImportRows.mockImplementation((_id: string, after: string) =>
    Promise.resolve({
      items: [{ row_number: after ? 26 : 1, outcome: "unparseable", reason: after ? "final row" : "first row", gaps: [] }],
      next_after: after ? "" : "25",
    }),
  );
  render(view({ ...operator, permissions: ["certs:read"] }));
  expect(screen.queryByLabelText("Certificate export")).toBeNull();
  fireEvent.click(await screen.findByRole("button", { name: completed.name }));
  expect(await screen.findByText("first row")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Next rows" }));
  expect(await screen.findByText("final row")).toBeVisible();
  expect(mocks.switchingImportRows.mock.calls[1].slice(0, 2)).toEqual([id, "25"]);
  fireEvent.click(screen.getByRole("button", { name: "Previous rows" }));
  expect(await screen.findByText("first row")).toBeVisible();
  expect(mocks.applySwitchingImport).not.toHaveBeenCalled();
});
it("keeps a direct receipt link closed without certificate read permission", () => {
  render(view({ ...operator, permissions: [] }, "/certificates?import=" + id));
  expect(screen.getByRole("alert")).toHaveTextContent(/access is required/);
  expect(mocks.getSwitchingImport).not.toHaveBeenCalled();
  expect(mocks.switchingImportRows).not.toHaveBeenCalled();
});

const manager = {
  ...operator,
  permissions: [...(operator.permissions ?? []), "certs:issue", "connectors:read", "connectors:write", "issuers:read", "profiles:read"],
};
const handoffView = () => view(manager, "/certificates?import=" + id);
const reviewedRow = {
  row_number: 1,
  common_name: "app.example",
  owner_id: "owner-finance",
  target: { id: "dest", name: "TLS service", connector: "nginx" },
  dns_names: ["app.example", "billing.example"],
  key_origin: "host_agent",
  imported_fingerprint_sha256: "old-fp",
  issuance: { profile_name: "short-lived", profile_version: 2, effective_ttl_seconds: 129600 },
  approval_required: true,
  cutover_approval_required: true,
  source_route: { policy: "Treasury policy", ca_account: "Treasury account", deployment_target: "Treasury endpoint" },
};
const handoffPreview = {
  name: "Finance handoff",
  digest: "sha256:reviewed",
  issuer: { source: "external", id: "chosen", name: "Partner CA" },
  rows: [reviewedRow],
  excluded: [],
  stop_renewing: ["old-fp"],
};
const wave = {
  id: "wave-id",
  name: handoffPreview.name,
  created_by: manager.subject,
  status: "cut_over",
  preview_digest: handoffPreview.digest,
  issuer: handoffPreview.issuer,
  rows: [
    {
      row_number: 1,
      identity_status: "issued",
      identity_id: "leaf",
      target_id: "dest",
      live: true,
      imported_fingerprint_sha256: "old-fp",
      trstctl_fingerprints_sha256: ["new-fp"],
    },
  ],
};
function setupHandoff() {
  mocks.switchingImportRows.mockResolvedValue({ items: [{ row_number: 1, outcome: "mapped", common_name: "app.example", gaps: [] }], next_after: "" });
  mocks.connectorTargets.mockResolvedValue({ items: [{ id: "dest", name: "TLS service", enabled: true, connector: "nginx" }] });
  mocks.profiles.mockResolvedValue([{ name: "short-lived", id: "prof", active: true }]);
  mocks.caAuthorities.mockResolvedValue({ items: [] });
  mocks.externalCAs.mockResolvedValue([{ id: "chosen", name: "Partner CA", status: "available" }]);
  mocks.previewSwitchingWave.mockResolvedValue(handoffPreview);
}
async function openHandoffReview() {
  fireEvent.click(await screen.findByRole("button", { name: "Hand off certificate renewal" }));
  fireEvent.change(screen.getByLabelText("Handoff name"), { target: { value: "Finance handoff" } });
  await screen.findByRole("option", { name: /TLS service/ });
  fireEvent.change(screen.getByLabelText("Imported certificate"), { target: { value: "1" } });
  fireEvent.change(screen.getByLabelText("Deployment target"), { target: { value: "dest" } });
  fireEvent.change(screen.getByLabelText("Certificate policy"), { target: { value: "short-lived" } });
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  await screen.findByRole("option", { name: /Partner CA/ });
  fireEvent.change(screen.getByLabelText("Issuing authority"), { target: { value: "external:chosen" } });
  fireEvent.click(screen.getByRole("button", { name: "Preview renewal handoff" }));
  return screen.findByRole("button", { name: "Apply reviewed handoff" });
}

it("keeps the reviewed owner, issuer, target and approval on the same command after reload and verifies the rollback receipt", async () => {
  setupHandoff();
  const reservation = {
    ...wave,
    can_resume: true,
    rows: [{ ...wave.rows[0], identity_status: "requested", reviewed_profile_name: "short-lived", trstctl_fingerprints_sha256: [] }],
  };
  mocks.cutOverSwitchingWave.mockImplementation(async () => {
    mocks.listSwitchingWaves.mockResolvedValue({ items: [reservation] });
    throw new ApiError(403, JSON.stringify({ code: "identity_approval_required", approval_status: "pending", detail: "Await independent approval." }));
  });
  mocks.resumeSwitchingWave.mockRejectedValueOnce(new Error("Temporary connection failure")).mockImplementation(async () => {
    mocks.listSwitchingWaves.mockResolvedValue({ items: [wave] });
    return wave;
  });
  const tab = render(handoffView());
  const apply = await openHandoffReview();
  expect(screen.getByText("app.example, billing.example")).toBeVisible();
  expect(screen.getByText("owner-finance")).toBeVisible();
  for (const name of ["Treasury policy", "Treasury account", "Treasury endpoint"]) expect(screen.getByText(name)).toBeVisible();
  expect(screen.getByText("On the destination host")).toBeVisible();
  expect(screen.getByText("129600")).toBeVisible();
  expect(screen.getByText("Independent approval required")).toBeVisible();
  expect(screen.getByText("Source requires approval before transfer")).toBeVisible();
  expect(mocks.cutOverSwitchingWave).not.toHaveBeenCalled();
  fireEvent.click(apply);
  expect(await screen.findByRole("link", { name: "Open pending approvals" })).toHaveAttribute("href", "/approvals?status=pending");
  const command = mocks.cutOverSwitchingWave.mock.calls[0]!;
  expect(command.slice(0, 4)).toEqual([
    id,
    {
      name: "Finance handoff",
      issuer: { source: "external", id: "chosen" },
      assignments: [{ row_number: 1, target_id: "dest", profile_name: "short-lived" }],
      preview_digest: "sha256:reviewed",
    },
    expect.any(String),
    manager,
  ]);
  expect(sessionStorage.length).toBe(0);
  tab.unmount();
  const another = render(view({ ...manager, subject: "colleague" }, "/certificates?import=" + id));
  expect(await screen.findByRole("button", { name: "Hand off certificate renewal" })).toBeVisible();
  expect(screen.queryByRole("button", { name: "Retry reviewed handoff" })).toBeNull();
  another.unmount();
  render(handoffView());
  fireEvent.click(await screen.findByRole("button", { name: "Retry reviewed handoff" }));
  expect(await screen.findByText("Temporary connection failure")).toBeVisible();
  fireEvent.click(await screen.findByRole("button", { name: "Retry reviewed handoff" }));
  expect(await screen.findByText("new-fp")).toBeVisible();
  expect(mocks.cutOverSwitchingWave).toHaveBeenCalledTimes(1);
  expect(mocks.resumeSwitchingWave.mock.calls[0]!.slice(0, 4)).toEqual(["wave-id", { preview_digest: command[1].preview_digest }, expect.any(String), manager]);
  expect(mocks.resumeSwitchingWave.mock.calls[1]!.slice(0, 4)).toEqual(mocks.resumeSwitchingWave.mock.calls[0]!.slice(0, 4));
  expect(screen.queryByText("Endpoint observed serving the trstctl replacement")).toBeNull();
  const undone = { ...wave, status: "rolled_back", rollback_reason: "Return to existing issuer" };
  mocks.rollbackSwitchingWave.mockImplementation(async () => {
    mocks.listSwitchingWaves.mockResolvedValue({ items: [undone] });
    return undone;
  });
  fireEvent.click(screen.getByRole("button", { name: "Return renewal to the previous system" }));
  fireEvent.change(screen.getByLabelText("Reason for returning renewal"), { target: { value: "Return to existing issuer" } });
  fireEvent.click(screen.getByRole("button", { name: "Confirm return of renewal" }));
  expect(await screen.findByText("trstctl renewal paused for this handoff")).toBeVisible();
  expect(screen.getByText("Deployment withdrawal count unavailable for this rollback.")).toBeVisible();
  expect(screen.getByText("Resume renewal in the previous system. Connect to each destination and verify its certificate independently.")).toBeVisible();
  expect(screen.queryByText("Renewal returned to the previous system")).not.toBeInTheDocument();
  expect(mocks.rollbackSwitchingWave).toHaveBeenCalledWith(
    "wave-id",
    { reason: "Return to existing issuer" },
    expect.any(String),
    manager,
    expect.any(AbortSignal),
  );
});

it("keeps an excluded row with its existing system and prevents applying an empty handoff", async () => {
  setupHandoff();
  mocks.previewSwitchingWave.mockResolvedValue({
    ...handoffPreview,
    rows: [],
    stop_renewing: [],
    excluded: [{ row_number: 1, reason: "This CA requires whole days." }],
  });
  render(handoffView());
  expect(await openHandoffReview()).toBeDisabled();
  expect(screen.getByText(/This CA requires whole days/)).toBeVisible();
  expect(mocks.cutOverSwitchingWave).not.toHaveBeenCalled();
});

it("requires matching target evidence from after cutover before calling a replacement served", async () => {
  setupHandoff();
  const cutover = { ...wave, created_at: "2026-12-11T10:00:00Z", rows: [{ ...wave.rows[0]!, watch_status: "serves_trstctl" }] };
  mocks.listSwitchingWaves.mockResolvedValue({ items: [cutover] });
  const observation = {
    row_number: 1,
    outcome: "mapped",
    common_name: "app.example",
    gaps: [],
    watch_endpoint: "app.example:443",
    served_fingerprint_sha256: "new-fp",
    watched_at: "2026-12-11T09:00:00Z",
  };
  mocks.switchingImportRows.mockResolvedValue({ items: [observation], next_after: "" });
  render(view({ ...operator, permissions: ["certs:read"] }, "/certificates?import=" + id));
  expect(await screen.findByText(observation.watched_at)).toBeVisible();
  expect(screen.queryByText("Endpoint observed serving the trstctl replacement")).toBeNull();
  expect(screen.queryByRole("button", { name: "Return renewal to the previous system" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Hand off certificate renewal" })).toBeNull();
  const later = { ...observation, watched_at: "2026-12-11T11:00:00Z", served_fingerprint_sha256: "different-fp" };
  mocks.switchingImportRows.mockResolvedValue({ items: [later], next_after: "" });
  fireEvent.click(screen.getByRole("button", { name: "Refresh handoff receipts" }));
  expect(await screen.findByText("different-fp")).toBeVisible();
  expect(screen.queryByText("Endpoint observed serving the trstctl replacement")).toBeNull();
  mocks.switchingImportRows.mockResolvedValue({ items: [{ ...later, served_fingerprint_sha256: "new-fp" }], next_after: "" });
  fireEvent.click(screen.getByRole("button", { name: "Refresh handoff receipts" }));
  expect(await screen.findByText("Endpoint observed serving the trstctl replacement")).toBeVisible();
});

it("returns to review after a changed policy and never silently submits a different issuer", async () => {
  setupHandoff();
  mocks.cutOverSwitchingWave.mockRejectedValue(new ApiError(409, JSON.stringify({ detail: "The reviewed policy changed. Preview again." })));
  render(handoffView());
  fireEvent.click(await openHandoffReview());
  expect(await screen.findByText("The reviewed policy changed. Preview again.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Retry reviewed handoff" })).toBeNull();
  expect(screen.getByRole("button", { name: "Hand off certificate renewal" })).toBeEnabled();
  expect(mocks.cutOverSwitchingWave).toHaveBeenCalledTimes(1);
});

it("stages a discovered CA order for its chosen owner without asking for an export file", async () => {
  const buyer = { ...operator, permissions: [...(operator.permissions ?? []), "discovery:read", "owners:read"] };
  const fp = "b".repeat(64);
  mocks.owners.mockResolvedValue([{ id: "billing-owner", name: "Billing operations" }]);
  mocks.previewSwitchingImport.mockResolvedValue({
    ...preview,
    rows: 1,
    known: 1,
    items: [{ row: 1, outcome: "mapped", has_pem: true, common_name: "orders.example.test", fingerprint_sha256: fp }],
  });
  render(view(buyer, `/certificates?import=account&run=read-id&order=10&order_fingerprint=${fp}`));
  expect(await screen.findByText(fp)).toBeVisible();
  expect(screen.queryByLabelText("Certificate export")).not.toBeInTheDocument();
  const choice = await screen.findByRole("option", { name: /Billing operations/ });
  fireEvent.change(screen.getByLabelText("Owner"), { target: { value: choice.getAttribute("value") } });
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByText(/Stage order 10 for Billing operations/)).toBeVisible();
  expect(mocks.previewSwitchingImport.mock.calls[0][0]).toEqual({
    name: "Renewal handoff for order 10",
    account_order: { run_id: "read-id", order_id: "10", fingerprint: fp, owner_id: "billing-owner" },
  });
  expect(mocks.applySwitchingImport).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Apply reviewed import" }));
  await waitFor(() =>
    expect(mocks.applySwitchingImport.mock.calls[0][0]).toEqual({ ...mocks.previewSwitchingImport.mock.calls[0][0], preview_digest: preview.digest }),
  );
});
it("keeps a discovery reader without owner access out of the account transfer", async () => {
  render(view(operator, "/certificates?import=account&run=source&order=10&order_fingerprint=leaf"));
  expect(await screen.findByRole("alert")).toHaveTextContent("permission to read discovery and owners");
  expect(mocks.owners).not.toHaveBeenCalled();
  expect(mocks.previewSwitchingImport).not.toHaveBeenCalled();
});

it("shows the expired certificate and its source without suggesting renewal transfer", async () => {
  const item = {
    outcome: "expired",
    common_name: "expired.example.test",
    source_route: { inventory_only: true, policy: "former-policy" },
    reason: "expired 2021-01-01T00:00:00Z. Inventory only.",
  };
  mocks.previewSwitchingImport.mockResolvedValue({ ...preview, counts: { expired: 1 }, rows: 1, items: [{ ...item, row: 2 }] });
  const receipt = { ...completed, rows_recorded: 1, rows_total: 1 };
  mocks.applySwitchingImport.mockResolvedValue(receipt);
  mocks.getSwitchingImport.mockResolvedValue(receipt);
  mocks.switchingImportRows.mockResolvedValue({ items: [{ ...item, row_number: 2 }], next_after: "" });
  render(view());
  chooseFile();
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByText(item.reason)).toBeVisible();
  expect(screen.getByText("former-policy")).toBeVisible();
  expect(screen.queryByText(/To take over renewal/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Apply reviewed import" }));
  expect(await screen.findByText("Import complete")).toBeVisible();
  expect(await screen.findByText(item.reason)).toBeVisible();
  expect(screen.getByText("former-policy")).toBeVisible();
  expect(screen.queryByText(/To take over renewal/)).not.toBeInTheDocument();
  expect(screen.getByText(/Expired certificates are for inventory only/)).toBeVisible();
});

it.each([
  { withdrawn: 2, expected: "Queued deployments withdrawn or recalled · 2" },
  { withdrawn: 0, expected: "Queued deployments withdrawn or recalled · 0" },
  { withdrawn: undefined, expected: "Deployment withdrawal count unavailable for this rollback." },
  { withdrawn: null, expected: "Deployment withdrawal count unavailable for this rollback." },
  { withdrawn: -1, expected: "Deployment withdrawal count unavailable for this rollback." },
  { withdrawn: 1.5, expected: "Deployment withdrawal count unavailable for this rollback." },
  { withdrawn: "0", expected: "Deployment withdrawal count unavailable for this rollback." },
])("separates queued deployment count $withdrawn from endpoint recovery in historical receipts", async ({ withdrawn, expected }) => {
  setupHandoff();
  const rolled = { ...wave, status: "rolled_back", withdrawn, rollback_reason: "Revert previous routing" };
  mocks.listSwitchingWaves.mockResolvedValue({ items: [rolled] });
  render(view({ ...operator, permissions: ["certs:read"] }, "/certificates?import=" + id));
  expect(await screen.findByText("trstctl renewal paused for this handoff")).toBeVisible();
  expect(screen.getByText(expected)).toBeVisible();
  expect(screen.getByText("Resume renewal in the previous system. Connect to each destination and verify its certificate independently.")).toBeVisible();
  expect(screen.getByText(rolled.rollback_reason)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Return renewal to the previous system" })).toBeNull();
  expect(mocks.rollbackSwitchingWave).not.toHaveBeenCalled();
});
it("never renders historic rollback facts for a handoff still assigned to trstctl", async () => {
  setupHandoff();
  mocks.listSwitchingWaves.mockResolvedValue({ items: [{ ...wave, withdrawn: 0 }] });
  render(handoffView());
  expect(await screen.findByText("Renewal assigned")).toBeVisible();
  expect(screen.queryByText(/withdrawn or recalled|withdrawal count unavailable|Resume renewal in the previous system/)).toBeNull();
});

it("adds a certificate the inventory lacks from its public file, and refuses a private key", async () => {
  mocks.recoverCertificateFromPEM.mockResolvedValue({
    certificate_id: "cert-1",
    serial: "4a2b",
    fingerprint: "ff",
    original_event_id: "evt-1",
    evidence: "operator_public_leaf",
    already_recovered: false,
  });
  render(view());
  fireEvent.click(await screen.findByText("A certificate is missing from the inventory"));
  const pem = "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----";
  fireEvent.change(await screen.findByLabelText("Public certificate"), { target: { value: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----" } });
  fireEvent.click(screen.getByRole("button", { name: "Add to inventory" }));
  expect(await screen.findByText(/Never send a private key/)).toBeVisible();
  expect(mocks.recoverCertificateFromPEM).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText("Public certificate"), { target: { value: pem } });
  fireEvent.change(screen.getByLabelText("Where it was issued"), { target: { value: "pki_secret" } });
  fireEvent.click(screen.getByRole("button", { name: "Add to inventory" }));
  expect(await screen.findByTestId("recovery-result")).toHaveTextContent("Added. The certificate with serial 4a2b is now in the inventory.");
  expect(mocks.recoverCertificateFromPEM).toHaveBeenCalledWith("pki_secret", pem, expect.any(String));
});

it("says what is missing instead of offering the recovery to a reader", async () => {
  render(view({ ...operator, permissions: ["certs:read"] }));
  fireEvent.click(await screen.findByText("A certificate is missing from the inventory"));
  expect(await screen.findByText(/You need permission to change certificates to add one/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Add to inventory" })).toBeDisabled();
});
