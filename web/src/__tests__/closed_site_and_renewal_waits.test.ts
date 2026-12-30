import { describe, expect, it } from "vitest";
import { renewalWaitText } from "@/components/certs/renewalWaits";
import { deliveryProblem, meaningfulAttention, retryingDelivery, stoppedNotice } from "@/lib/notificationAttention";
import { replacedCertificate } from "@/pages/certificates/certificateInventory";
import { deliveryStatus } from "@/lib/statusVocab";
import type { Certificate, Notification } from "@/lib/api";

const notice = { id: "1", kind: "certificate.expiry", destination: "notification.expiry", severity: "critical", status: "sent" } as Notification;

describe("a closed site and a waiting renewal", () => {
  it("labels a closed warning in the identity's alert history", () => {
    expect(deliveryStatus.closed).toMatchObject({ label: "Closed", tone: "neutral" });
  });

  it("removes retry advice before the worker records the cancellation", () => {
    const pending: Notification = { ...notice, status: "pending", last_error: "notification_receiver_not_configured" };
    expect(retryingDelivery(pending)).toBe(true);
    const closed = { ...pending, site_closed: true };
    expect(stoppedNotice(closed)).toBe("notifications.siteClosed");
    expect(deliveryProblem(closed)).toBe(false);
    expect(retryingDelivery(closed)).toBe(false);
    expect(stoppedNotice({ ...notice, site_closed: true })).toBeUndefined();
  });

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
