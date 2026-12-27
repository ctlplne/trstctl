import { asServed } from "@/test/asServed";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { CBOMCycloneDXExport } from "./CBOMCycloneDXExport";

const { apiMock } = vi.hoisted(() => ({ apiMock: { exportCBOMCycloneDX: vi.fn() } }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const readBlob = (blob: Blob) =>
  new Promise<string>((resolve) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.readAsText(blob);
  });

// Q3: the console saves the CycloneDX BOM a scanner ingests, or the signed
// export for offline verification.
describe("CycloneDX CBOM export", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMock.exportCBOMCycloneDX.mockResolvedValue(
      asServed({
        spec_version: "1.6",
        components: 3,
        bom: {
          bomFormat: "CycloneDX",
          specVersion: "1.6",
          components: [],
          signature: { algorithm: "RS256", keyId: "audit-export", publicKey: { kty: "RSA", n: "AQAB", e: "AQAB" }, value: "c2ln" },
        },
        bom_sha256: "sha256:ab",
        signed_bom: "header.payload.signature",
        public_jwks: { keys: [] },
      }),
    );
  });

  it("requires both the response and the signed document to match the selected version", async () => {
    const user = userEvent.setup();
    const save = vi.fn(() => "blob:cbom");
    Object.assign(URL, { createObjectURL: save, revokeObjectURL: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<CBOMCycloneDXExport />);
    const version = screen.getByLabelText("CycloneDX version");
    expect(version).toHaveValue("1.6");
    await user.selectOptions(version, "1.7");
    const button = screen.getByRole("button", { name: "Download signed export" });
    const response = {
      spec_version: "1.7",
      bom: { bomFormat: "CycloneDX", specVersion: "1.7", components: [] },
      components: 0,
      signed_bom: "header.payload.signature",
    };
    for (const wrong of [
      { ...response, spec_version: "1.6" },
      { ...response, bom: { ...response.bom, specVersion: "1.6" } },
    ]) {
      apiMock.exportCBOMCycloneDX.mockResolvedValueOnce(asServed(wrong));
      await user.click(button);
      expect(apiMock.exportCBOMCycloneDX).toHaveBeenCalledWith("1.7");
      expect(await screen.findByRole("status")).toHaveTextContent(/does not match/);
      expect(save).not.toHaveBeenCalled();
    }
    apiMock.exportCBOMCycloneDX.mockResolvedValueOnce(asServed(response));
    await user.click(button);
    expect(await screen.findByRole("status")).toHaveTextContent(/Saved a CBOM/);
    expect(save).toHaveBeenCalledTimes(1);
    await user.selectOptions(version, "1.6");
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("saves the BOM and the signed export", async () => {
    const user = userEvent.setup();
    const saved: Blob[] = [];
    const create = vi.fn((blob: Blob) => {
      saved.push(blob);
      return "blob:cbom";
    });
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<CBOMCycloneDXExport />);
    await user.click(screen.getByRole("button", { name: "Download CycloneDX CBOM" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Saved a CBOM with 3 components. The BOM carries its own RS256 signature from key audit-export.",
    );
    // Q3-L1: the saved BOM keeps its own signature, so it verifies on its own.
    expect(JSON.parse(await readBlob(saved[0]))).toMatchObject({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      signature: { algorithm: "RS256", keyId: "audit-export", value: "c2ln" },
    });
    await user.click(screen.getByRole("button", { name: "Download signed export" }));
    expect(JSON.parse(await readBlob(saved[1]))).toMatchObject({ signed_bom: "header.payload.signature" });
    expect(apiMock.exportCBOMCycloneDX).toHaveBeenCalledTimes(2);
    expect(click).toHaveBeenCalledTimes(2);
  });

  it("names no embedded signature when the BOM carries none", async () => {
    const user = userEvent.setup();
    Object.assign(URL, { createObjectURL: vi.fn(() => "blob:cbom"), revokeObjectURL: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    apiMock.exportCBOMCycloneDX.mockResolvedValueOnce(
      asServed({
        spec_version: "1.6",
        components: 1,
        bom: { bomFormat: "CycloneDX", specVersion: "1.6", components: [] },
        bom_sha256: "sha256:ab",
        signed_bom: "header.payload.signature",
        public_jwks: { keys: [] },
      }),
    );
    render(<CBOMCycloneDXExport />);
    await user.click(screen.getByRole("button", { name: "Download CycloneDX CBOM" }));
    const status = await screen.findByRole("status");
    expect(status).toHaveTextContent("Saved a CBOM with 1 components.");
    expect(status).not.toHaveTextContent("signature");
  });
});
