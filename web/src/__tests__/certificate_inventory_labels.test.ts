import { describe, expect, it } from "vitest";
import type { Certificate, Owner } from "@/lib/api";
import { certificateProtocol, effectiveOwnershipLabel } from "@/pages/certificates/certificateInventory";

function owner(extra: Partial<Owner>): Owner {
  return {
    id: "o1",
    tenant_id: "t1",
    kind: "team",
    name: "Payments",
    email: "",
    created_at: "2026-12-01T00:00:00Z",
    escalation_chain: [],
    ownership_complete: false,
    ownership_attested: false,
    ownership_current: false,
    ...extra,
  } as Owner;
}

describe("certificate inventory labels", () => {
  it("names what an assigned owner still lacks", () => {
    expect(effectiveOwnershipLabel(owner({}))).toBe("Owner has no application or environment yet");
    expect(effectiveOwnershipLabel(owner({ application_id: "payments" }))).toBe("Owner has no environment yet");
    expect(effectiveOwnershipLabel(owner({ environment: "prod" }))).toBe("Owner has no application yet");
  });

  it("reads the enrollment path the server recorded", () => {
    expect(certificateProtocol({ enrollment_protocol: "est" } as unknown as Certificate)).toBe("est");
    expect(certificateProtocol({} as Certificate)).toBe("");
  });
});
