import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { CertificateSelectionExport } from "@/pages/certificates/CertificateSelectionExport";

const request = vi.hoisted(() => vi.fn());
vi.mock("@/lib/api", () => ({ api: { exportSelectedCertificates: request } }));

const account = { tenant_id: "tenant-a", subject: "operator" };
const file = {
  format: "test",
  records: [{ certificate_id: "a", fingerprint_sha256: "leaf-a" }],
  certificates: [{ fingerprint_sha256: "leaf-a", inventory_only: true }],
};
let click: ReturnType<typeof vi.spyOn>;
let create: ReturnType<typeof vi.spyOn>;
let revoke: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  request.mockReset();
  click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  // jsdom has no browser object URL registry.
  vi.stubGlobal(
    "URL",
    class extends URL {
      static createObjectURL = () => "blob:inventory";
      static revokeObjectURL = () => {};
    },
  );
  create = vi.spyOn(URL, "createObjectURL");
  revoke = vi.spyOn(URL, "revokeObjectURL");
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("downloads the reviewed certificates with an inventory-only count", async () => {
  request.mockResolvedValue(file);
  render(<CertificateSelectionExport ids={["a"]} account={account} />);
  fireEvent.click(screen.getByRole("button", { name: "Export selected" }));
  expect(await screen.findByRole("status")).toHaveTextContent("1 require renewal settings");
  expect(request).toHaveBeenCalledWith(["a"], account, expect.any(AbortSignal));
  expect(create).toHaveBeenCalledWith(expect.any(Blob));
  expect(click).toHaveBeenCalledTimes(1);
  expect(revoke).toHaveBeenCalledWith("blob:inventory");
});

it("refuses an incomplete or changed response before creating a download", async () => {
  request.mockResolvedValue({ ...file, records: [{ certificate_id: "b", fingerprint_sha256: "leaf-a" }] });
  render(<CertificateSelectionExport ids={["a"]} account={account} />);
  fireEvent.click(screen.getByRole("button", { name: "Export selected" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("did not match your selection");
  expect(create).not.toHaveBeenCalled();
});

it("cancels the old selection when the inventory switches accounts", async () => {
  let finish: (data: typeof file) => void = () => {
    throw new Error("no pending request");
  };
  request.mockImplementation(
    () =>
      new Promise<typeof file>((resolve) => {
        finish = resolve;
      }),
  );
  const view = render(<CertificateSelectionExport key="a" ids={["a"]} account={account} />);
  fireEvent.click(screen.getByRole("button", { name: "Export selected" }));
  await waitFor(() => expect(request).toHaveBeenCalledTimes(1));
  view.rerender(<CertificateSelectionExport key="b" ids={["a"]} account={{ ...account, subject: "another operator" }} />);
  expect(request.mock.calls[0][2].aborted).toBe(true);
  await act(async () => {
    finish(file);
  });
  expect(create).not.toHaveBeenCalled();
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
});
