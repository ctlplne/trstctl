import { asServed } from "@/test/asServed";
import { describe, it, expect, vi, afterEach } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RbacProvider } from "@/components/rbac";
import { AssuranceRecordPanel } from "@/components/certs";
import type { CertificateAssuranceRecord } from "@/lib/api";

const { apiMock } = vi.hoisted(() => ({ apiMock: { certificateAssuranceRecord: vi.fn() } }));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const signed = {
  record: {
    format: "trstctl.credential-assurance-record/v1",
    tenant_id: "00000000-0000-4000-8000-000000000001",
    generated_at: "2026-10-26T12:00:00Z",
    credential: {
      certificate_id: "00000000-0000-4000-8000-0000000000c1",
      fingerprint: "fp",
      serial: "0a",
      subject: "CN=svc",
      sans: [],
      issuer: "CN=CA",
      status: "active",
      identity_ids: [],
    },
    discovery: [],
    issuance: { evidence_id: "event:e1", basis: "recorded", issued_by_trstctl: true, source: "issued", ca: "CN=CA" },
    deployments: [],
    verifications: [],
    renewals: { successors: [], runs: [] },
    audit: [],
    independently_observed: ["discovery", "deployment", "verification"],
    recorded_only: ["owner", "issuance", "renewal"],
    absent: ["revocation"],
    truncated: [],
  },
  signed_record: "a.b.c",
  record_sha256: "sha256:abcd",
  public_jwks: {},
  rendering: "# Credential assurance record",
} as unknown as CertificateAssuranceRecord;

afterEach(() => vi.restoreAllMocks());

describe("A179 certificate assurance record", () => {
  it("builds the signed record on request, names what was independently observed, and saves it", async () => {
    apiMock.certificateAssuranceRecord.mockResolvedValue(asServed(signed));
    const createObjectURL = vi.fn(() => "blob:record");
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    let saved = "";
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      saved = this.download;
    });
    render(<AssuranceRecordPanel certificateId="00000000-0000-4000-8000-0000000000c1" />);

    expect(apiMock.certificateAssuranceRecord).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Build the signed assurance record" }));
    expect(apiMock.certificateAssuranceRecord).toHaveBeenCalledWith("00000000-0000-4000-8000-0000000000c1");
    expect(await screen.findByText("Independently observed: discovery, deployment, verification")).toBeInTheDocument();
    expect(screen.getByText("Recorded by trstctl only: owner, issuance, renewal")).toBeInTheDocument();
    expect(screen.getByText("No evidence: revocation")).toBeInTheDocument();
    expect(screen.getByText(/record sha256:abcd/)).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Download the signed record" }));
    expect(saved).toBe("assurance-record-00000000-0000-4000-8000-0000000000c1.json");
    expect(createObjectURL).toHaveBeenCalledTimes(1);
  });

  it.each([true, false])("links the signed history only when audit access is granted (%s)", async (canAudit) => {
    const event = (sequence: number, type: string) => ({
      sequence,
      type,
      event_id: `event-${sequence}`,
      hash: `hash-${sequence}`,
      at: signed.record.generated_at,
    });
    apiMock.certificateAssuranceRecord.mockResolvedValue(
      asServed({
        ...signed,
        record: {
          ...signed.record,
          audit: [
            event(18, "identity.issued"),
            event(19, "certificate.recorded"),
            event(0, "identity.renewing"),
            event(24, "discovery.started"),
            event(26, "identity.renewing"),
          ],
        },
      }),
    );
    render(
      <MemoryRouter>
        <RbacProvider permissions={canAudit ? ["certs:read", "audit:read"] : ["certs:read"]}>
          <AssuranceRecordPanel certificateId={signed.record.credential.certificate_id} />
        </RbacProvider>
      </MemoryRouter>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Build the signed assurance record" }));
    await screen.findByRole("button", { name: "Download the signed record" });
    if (!canAudit) {
      expect(screen.queryByRole("link")).not.toBeInTheDocument();
      return;
    }
    expect(screen.getAllByRole("link")).toHaveLength(3);
    expect(screen.getByRole("link", { name: "Renewal request · event 26" })).toHaveAttribute("href", "/audit?as_of=26&limit=1");
    expect(screen.getByRole("link", { name: "Issuance request · event 18" })).toHaveAttribute("href", "/audit?as_of=18&limit=1");
    const record = screen.getByRole("link", { name: "Certificate recorded · event 19" });
    expect(record).toHaveAttribute("href", "/audit?as_of=19&limit=1");
    expect(record).toHaveAttribute("target", "_blank");
    expect(record).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("says so when the record cannot be built", async () => {
    apiMock.certificateAssuranceRecord.mockRejectedValue(new Error("503"));
    render(<AssuranceRecordPanel certificateId="c2" />);
    await userEvent.click(screen.getByRole("button", { name: "Build the signed assurance record" }));
    expect(await screen.findByText("The assurance record could not be built.")).toBeInTheDocument();
  });
});
