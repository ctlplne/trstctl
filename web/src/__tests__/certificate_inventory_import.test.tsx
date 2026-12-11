import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { CertificateImport } from "@/pages/certificates/CertificateImport";
import { ApiError } from "@/lib/api";
import type { Me } from "@/lib/api";

const mocks = vi.hoisted(() => ({
  previewSwitchingImport: vi.fn(),
  applySwitchingImport: vi.fn(),
  listSwitchingImports: vi.fn(),
  getSwitchingImport: vi.fn(),
  switchingImportRows: vi.fn(),
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: mocks }));
const operator = { subject: "buyer", tenant_id: "tenant", permissions: ["certs:read", "certs:write", "owners:write"] } as Me;
const preview = {
  digest: "reviewed",
  rows: 3,
  counts: { mapped_with_gaps: 1, duplicate: 1, unparseable: 1 },
  items: [
    { row: 3, outcome: "duplicate", duplicate_of: 2 },
    { row: 4, outcome: "unparseable", reason: "missing fingerprint" },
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
it("requires owner creation permission only when the preview would create an owner", async () => {
  mocks.previewSwitchingImport.mockResolvedValue({ ...preview, owners: [{ email: "buyer@example.test", create: true, rows: 1 }] });
  render(view({ ...operator, permissions: ["certs:read", "certs:write"] }));
  chooseFile();
  fireEvent.click(screen.getByRole("button", { name: "Preview import" }));
  expect(await screen.findByRole("button", { name: "Apply reviewed import" })).toBeDisabled();
  expect(screen.getByText(/owners:write/)).toBeVisible();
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
