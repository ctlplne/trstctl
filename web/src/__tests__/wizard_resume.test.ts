import { describe, expect, it } from "vitest";
import { resumeStepID } from "@/pages/Wizard";

const base = {
  agent_seen: false,
  ca_configured: false,
  first_workload_certificate: false,
  guide_complete: false,
  identity_provider_configured: false,
  key_backup_confirmed: false,
  organization_name: "",
  organization_named: false,
  second_administrator: false,
};

describe("the setup guide resumes where the recorded setup stopped", () => {
  it("starts with the organization until it is named", () => {
    expect(resumeStepID(base)).toBe("organization");
  });
  it("returns to the issuer step until a CA choice and the key backup are both recorded", () => {
    const named = { ...base, organization_named: true, organization_name: "Example Payments" };
    expect(resumeStepID(named)).toBe("issuer");
    expect(resumeStepID({ ...named, setup_issuer_source: "private" as const, setup_issuer_id: "941bc2f0-ca00-42d8-b869-11e604bfda7e" })).toBe("issuer");
    expect(resumeStepID({ ...named, setup_issuer_source: "private" as const, setup_issuer_id: " ", key_backup_confirmed: true })).toBe("issuer");
  });
  it("continues after the recorded choices instead of replaying them", () => {
    const ready = {
      ...base,
      organization_named: true,
      organization_name: "Example Payments",
      setup_issuer_source: "private" as const,
      setup_issuer_id: "941bc2f0-ca00-42d8-b869-11e604bfda7e",
      key_backup_confirmed: true,
    };
    expect(resumeStepID(ready)).toBe("protocols");
    expect(resumeStepID({ ...ready, setup_issuer_source: "deferred" as const, setup_issuer_id: "" })).toBe("protocols");
    expect(resumeStepID({ ...ready, first_workload_certificate: true })).toBe("integrations");
    expect(resumeStepID({ ...ready, first_workload_certificate: true, agent_seen: true })).toBe("complete");
  });
});
