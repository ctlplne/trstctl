import { describe, expect, it } from "vitest";
import { renewalWaitText } from "@/components/certs/renewalWaits";
import { meaningfulAttention } from "@/lib/notificationAttention";
import { replacedCertificate } from "@/pages/certificates/certificateInventory";
import type { Certificate, Notification } from "@/lib/api";

const notice = { id: "1", kind: "certificate.expiry", destination: "notification.expiry", severity: "critical", status: "sent" } as Notification;

describe("a closed site and a waiting renewal", () => {
  it("keeps a warning about a closed site out of what needs attention", () => {
    expect(meaningfulAttention([notice])).toHaveLength(1);
    expect(meaningfulAttention([{ ...notice, site_closed: true }])).toHaveLength(0);
  });

  it("names the agent a renewal waits for, and since when", () => {
    const t = (key: string, values?: Record<string, string | number>) => `${key} ${values?.agent} ${values?.date ?? ""}`.trim();
    const wait = { identity_id: "i", name: "site", agent_id: "a", agent_name: "web3", detail: "d" };
    expect(renewalWaitText(t, (value) => `at ${value}`, { ...wait, since: "2027-01-01T00:00:00Z" })).toBe("renewalWaits.since web3 at 2027-01-01T00:00:00Z");
    expect(renewalWaitText(t, String, wait)).toBe("renewalWaits.never web3");
  });

  it("treats a certificate with a successor as replaced", () => {
    expect(replacedCertificate({ status: "superseded" } as Certificate)).toBe(true);
    expect(replacedCertificate({ status: "active" } as Certificate)).toBe(false);
  });
});
