import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError } from "@/lib/apiTransport";
import { SupportAddendumAction } from "@/components/SupportAddendumAction";

const { auth, mocks } = vi.hoisted(() => ({
  auth: {
    user: { subject: "admin", tenant_id: "t1", permissions: ["audit:read", "audit:write", "certs:read"] } as {
      subject: string;
      tenant_id: string;
      permissions: string[];
    } | null,
  },
  mocks: { enrollmentSupportAddendum: vi.fn() },
}));

vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
vi.mock("@/lib/reportsApi", async (original) => ({ ...(await original<typeof import("@/lib/reportsApi")>()), ...mocks }));

function captureDownloads() {
  const blobs: Blob[] = [];
  const files: Array<{ name: string; type: string; blob: Blob }> = [];
  vi.stubGlobal("URL", { ...URL, createObjectURL: vi.fn((blob: Blob) => `blob:${blobs.push(blob)}`), revokeObjectURL: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    const blob = blobs[Number(this.href.replace("blob:", "")) - 1];
    files.push({ name: this.download, type: blob.type, blob });
  });
  return files;
}
const readBlob = (blob: Blob) =>
  new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = reject;
    reader.onload = () => resolve(String(reader.result));
    reader.readAsText(blob);
  });

beforeEach(() => {
  auth.user = { subject: "admin", tenant_id: "t1", permissions: ["audit:read", "audit:write", "certs:read"] };
  mocks.enrollmentSupportAddendum.mockReset();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("support addendum", () => {
  it("saves the aggregate addendum as JSON", async () => {
    const addendum = { schema_version: 1, rows: [{ protocol: "acme", cause: "dns_challenge_failed", actionable: true, count: 3 }], unknown_count: 0 };
    mocks.enrollmentSupportAddendum.mockResolvedValue(addendum);
    const files = captureDownloads();
    const user = userEvent.setup();
    render(<SupportAddendumAction />);
    await user.click(screen.getByRole("button", { name: "Download support addendum" }));
    await waitFor(() => expect(files).toHaveLength(1));
    expect(files[0].name).toBe("trstctl-enrollment-support-addendum.json");
    expect(files[0].type).toBe("application/json");
    expect(JSON.parse(await readBlob(files[0].blob))).toEqual(addendum);
    expect(await screen.findByRole("status")).toHaveTextContent("Saved trstctl-enrollment-support-addendum.json.");
  });

  it("needs certs:read and says when the installation does not serve it", async () => {
    auth.user = { subject: "viewer", tenant_id: "t1", permissions: ["audit:read"] };
    const { container, unmount } = render(<SupportAddendumAction />);
    expect(container).toBeEmptyDOMElement();
    unmount();
    auth.user = { subject: "admin", tenant_id: "t1", permissions: ["certs:read"] };
    mocks.enrollmentSupportAddendum.mockRejectedValue(new ApiError(404, "{}"));
    const user = userEvent.setup();
    render(<SupportAddendumAction />);
    await user.click(screen.getByRole("button", { name: "Download support addendum" }));
    expect(await screen.findByText("This installation does not serve the support addendum")).toBeInTheDocument();
  });

  it("shows a failed download as an error", async () => {
    mocks.enrollmentSupportAddendum.mockRejectedValue(new ApiError(500, JSON.stringify({ detail: "boom" })));
    const user = userEvent.setup();
    render(<SupportAddendumAction />);
    await user.click(screen.getByRole("button", { name: "Download support addendum" }));
    expect(await screen.findByText("The addendum could not be downloaded")).toBeInTheDocument();
  });
});
