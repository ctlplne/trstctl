import { act, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "@/lib/api";
import { EnrollmentReceipt } from "@/pages/protocols/EnrollmentReceipt";

const { lookup, principal } = vi.hoisted(() => ({
  lookup: vi.fn(),
  principal: { tenant_id: "", subject: "", signed_in_at: "", permissions: [] as string[] },
}));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: { getCertificateByFingerprint: lookup } }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: principal }) }));

const tenant = "56800404-e8a1-48ab-b195-7de72098d958";
const owner = "8b1a3904-5509-4cad-8474-dc3388c41b87";
const person = "13872886-e3c5-452e-b8ca-c2897998ea25";
const id = "0a18de09-6887-45f7-aaf9-1ec6fe0ead33";
const sha = "cf86".repeat(16);
const formatted = "sha256 Fingerprint=" + Array.from({ length: 16 }, () => "CF:86").join(":");
const leaf = {
  tenant_id: tenant,
  id,
  source: "protocol:est",
  fingerprint: sha,
  subject: "CN=phone-7.example.test",
  issuer: "CN=Devices",
  serial: "7820734",
  status: "active",
  lifecycle_status: "active",
  expected_ephemeral_expiry: false,
  certificate_pem: "excluded public chain",
};
const form = (method: "EST" | "CMP" = "EST") => (
  <MemoryRouter>
    <EnrollmentReceipt method={method} />
  </MemoryRouter>
);
const type = (value: string) => fireEvent.change(screen.getByRole("textbox"), { target: { value } });
const paste = (value: string) => fireEvent.paste(screen.getByRole("textbox"), { clipboardData: { getData: () => value } });
const check = () => screen.getByRole("button", { name: "Find certificate" });
const open = () => screen.findByRole("link", { name: "Open this certificate in inventory" });
function find(digest = sha) {
  type(digest);
  fireEvent.click(check());
}
function defer() {
  let finish!: (value: unknown) => void;
  lookup.mockReturnValueOnce(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  return async (value: unknown) => {
    await act(async () => {
      finish(value);
    });
  };
}

describe("Matching issued device certificates after setup", () => {
  beforeEach(() => {
    lookup.mockReset().mockResolvedValue(leaf);
    Object.assign(principal, {
      subject: "operator",
      tenant_id: tenant,
      signed_in_at: "2026-01-01T00:00:00Z",
      permissions: ["certs:read", "owners:read", "nhi:read", "owners:write"],
    });
  });
  it("accepts exactly one OpenSSL fingerprint, resolves the signed leaf and gives an exact ownership handoff", async () => {
    const user = userEvent.setup();
    render(form());
    expect(check()).toBeDisabled();
    expect(screen.getByLabelText("EST certificate SHA-256 fingerprint")).toBeVisible();
    paste(formatted + "\n");
    expect(screen.getByRole("textbox")).toHaveValue(sha);
    expect(lookup).not.toHaveBeenCalled();
    await user.click(check());
    expect(lookup).toHaveBeenCalledExactlyOnceWith(sha);
    expect(await open()).toHaveAttribute("href", "/certificates?fingerprint=" + sha);
    expect(screen.getByRole("link", { name: "Check or assign a person in Owners" })).toHaveAttribute("href", "/owners?certificate=" + id);
    for (const field of [id, sha, leaf.subject, leaf.serial, leaf.issuer]) expect(screen.getByText(field)).toBeVisible();
    expect(screen.getByText(/No direct owner is recorded/)).toBeVisible();
    expect(screen.getByText(/cannot verify enrollment or installation/)).toBeVisible();
    expect(screen.queryByText(leaf.certificate_pem)).toBeNull();
    type("");
    expect(screen.queryByRole("link")).toBeNull();
  });
  it("checks the CMP source and restricts an owner reader to review", async () => {
    principal.permissions = ["certs:read", "owners:read", "nhi:read"];
    lookup.mockResolvedValue({ ...leaf, owner_id: owner, source: "protocol:cmp" });
    render(form("CMP"));
    expect(screen.getByText(/openssl x509 -in device.pem/)).toBeVisible();
    find(sha.toUpperCase());
    await open();
    expect(lookup).toHaveBeenCalledExactlyOnceWith(sha);
    expect(screen.getByText(/lists CMP as its source/)).toBeVisible();
    expect(screen.getByText(owner)).toBeVisible();
    expect(screen.getByText(/Confirm the responsible person/)).toBeVisible();
    expect(screen.getByRole("link", { name: "Review the person in Owners" })).toHaveAttribute("href", "/owners?certificate=" + id);
    expect(screen.queryByRole("link", { name: "Check or assign a person in Owners" })).toBeNull();
  });
  it.each(["owners:read", "nhi:read"])("withholds owner details without %s", async (missing) => {
    principal.permissions = principal.permissions.filter((x) => x !== missing);
    lookup.mockResolvedValue({ ...leaf, owner_id: owner });
    render(form());
    find();
    await open();
    expect(screen.queryByText(owner)).toBeNull();
    expect(screen.queryByRole("link", { name: /in Owners/ })).toBeNull();
    expect(screen.getByText(/Share the certificate ID/)).toBeVisible();
    expect(lookup).toHaveBeenCalledOnce();
  });
  it("requires a confirmed workspace, subject and certificate read grant before a lookup", () => {
    principal.permissions = ["certs:issue", "owners:write"];
    const view = render(form());
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.getByText(/Ask someone with certificate read access/)).toBeVisible();
    principal.permissions = ["*"];
    principal.tenant_id = "";
    view.rerender(form());
    expect(screen.queryByRole("textbox")).toBeNull();
    principal.tenant_id = tenant;
    principal.subject = "";
    view.rerender(form());
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(lookup).not.toHaveBeenCalled();
  });
  it("discards unrelated clipboard material, mixed separators and ambiguous digests without transmitting anything", () => {
    render(form());
    for (const raw of [
      "unexpected pasted material",
      "SHA1 Fingerprint=" + sha,
      sha + "ff",
      formatted + "\n" + formatted,
      "ab:cd" + sha.slice(4),
      "serial=43\n" + formatted,
      "SHA256 Fingerprint=\n" + sha,
      "CF:86:",
    ]) {
      paste(raw);
      expect(screen.getByRole("textbox")).toHaveValue("");
      expect(check()).toBeDisabled();
      expect(screen.getByRole("alert")).toHaveTextContent("Use one SHA-256 fingerprint");
    }
    expect(lookup).not.toHaveBeenCalled();
  });
  it.each([
    { tenant_id: owner },
    { id: "" },
    { id: "00000000-0000-0000-0000-000000000000" },
    { fingerprint: "a".repeat(64) },
    { issuer: "" },
    { serial: "" },
    { owner_id: "unsafe" },
    { status: "unknown" },
  ])("never offers links for an inconsistent match %o", async (changes) => {
    lookup.mockResolvedValue({ ...leaf, ...changes });
    render(form());
    find();
    expect(await screen.findByRole("alert")).toHaveTextContent("inconsistent record");
    expect(screen.queryByText(leaf.subject)).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
  });
  it.each(["protocol:cmp", "manual", undefined])("does not infer an EST origin from the name or fingerprint alone for %s", async (source) => {
    lookup.mockResolvedValue({ ...leaf, source });
    render(form());
    find();
    expect(await screen.findByRole("alert")).toHaveTextContent("does not show EST");
    expect(screen.queryByRole("link")).toBeNull();
  });
  it.each(["revoked", "superseded"])("never routes a %s record into owner assignment", async (status) => {
    lookup.mockResolvedValue({ ...leaf, status, lifecycle_status: "active" });
    render(form());
    find();
    await open();
    expect(screen.getByText(/Check for revocation or a replacement/)).toBeVisible();
    expect(screen.queryByRole("link", { name: /in Owners/ })).toBeNull();
  });
  it("keeps an expired active dependency actionable while clearly distinguishing a deliberately short lifetime", async () => {
    lookup.mockResolvedValueOnce({ ...leaf, status: "expired" }).mockResolvedValueOnce({ ...leaf, expected_ephemeral_expiry: true });
    render(form());
    find();
    await open();
    expect(screen.getByText(/outside its validity period/)).toBeVisible();
    expect(screen.getByRole("link", { name: /assign a person/ })).toHaveAttribute("href", "/owners?certificate=" + id);
    fireEvent.click(check());
    expect(await screen.findByText(/expected short lifetime/)).toBeVisible();
    expect(screen.queryByRole("link", { name: /assign a person/ })).toBeNull();
  });
  it.each([
    [404, "No match"],
    [403, "Ask someone"],
    [503, "Could not check inventory"],
  ] as const)("explains a %s response and allows a manual recheck", async (code, text) => {
    lookup.mockRejectedValueOnce(new ApiError(code, "private upstream detail"));
    render(form());
    find();
    expect(await screen.findByRole("alert")).toHaveTextContent(text);
    expect(screen.queryByText(/private upstream detail/)).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
    fireEvent.click(check());
    await open();
    expect(lookup).toHaveBeenCalledTimes(2);
  });
  it("shows pending revocation even when inventory still carries active status", async () => {
    lookup.mockResolvedValue({ ...leaf, revocation_pending: true });
    render(form());
    find();
    await open();
    expect(screen.getByText("Revocation pending recovery")).toBeVisible();
    expect(screen.queryByRole("link", { name: /in Owners/ })).toBeNull();
    expect(screen.queryByText(/No direct owner is recorded/)).toBeNull();
  });
  it("looks up a certificate with only alternative names by the exact fingerprint", async () => {
    lookup.mockResolvedValue({ ...leaf, subject: "", sans: ["phone.example.test"] });
    render(form());
    find();
    expect(await open()).toHaveAttribute("href", "/certificates?fingerprint=" + sha);
    expect(screen.getByText(/Empty subject/)).toBeVisible();
  });
  it("keeps the second device result after a delayed reply from a first request", async () => {
    const done = defer();
    const digest = "a".repeat(64);
    lookup.mockResolvedValueOnce({ ...leaf, id: person, fingerprint: digest, owner_id: owner, subject: "CN=phone-8.example.test" });
    render(form());
    find();
    find(digest);
    await open();
    await done(leaf);
    expect(screen.getByRole("link", { name: /assign a person/ })).toHaveAttribute("href", "/owners?certificate=" + person);
    expect(screen.queryByText(leaf.subject)).toBeNull();
    expect(screen.getByText(owner)).toBeVisible();
  });
  it.each(["actor", "workspace", "permissions", "sign-in", "method"])("drops pending reads on a change of %s", async (scope) => {
    const done = defer();
    const view = render(form());
    find();
    if (scope === "actor") principal.subject = "other";
    if (scope === "workspace") principal.tenant_id = owner;
    if (scope === "permissions") principal.permissions = ["certs:read"];
    if (scope === "sign-in") principal.signed_in_at = "2026-01-01T01:00:00Z";
    view.rerender(form(scope === "method" ? "CMP" : "EST"));
    await done(leaf);
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.getByRole("textbox")).toHaveValue("");
    expect(screen.queryByText(leaf.subject)).toBeNull();
  });
});
