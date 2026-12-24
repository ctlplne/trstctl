import { describe, expect, it } from "vitest";
import { meaningfulAttention } from "@/lib/notificationAttention";
import type { Notification } from "@/lib/api";

const warning = (id: string, over: Partial<Notification> = {}): Notification =>
  ({
    id,
    tenant_id: "t1",
    destination: "notification.expiry",
    kind: "certificate.expiry",
    certificate_id: `cert-${id}`,
    severity: "critical",
    status: "sent",
    attempts: 1,
    created_at: "2030-01-01T00:00:00Z",
    ...over,
  }) as Notification;

describe("alerts that need attention", () => {
  it("counts a warning about a certificate that is still current", () => {
    expect(meaningfulAttention([warning("1"), warning("2")]).map((n) => n.id)).toEqual(["1", "2"]);
  });

  it("does not count a warning once a newer certificate replaced its certificate, whatever its delivery state", () => {
    const notices = [
      warning("1", { certificate_renewed: true }),
      warning("2", { certificate_renewed: true, status: "dead", last_error: "notification_receiver_not_configured" }),
      warning("3"),
    ];
    expect(meaningfulAttention(notices).map((n) => n.id)).toEqual(["3"]);
  });
  it("does not count a failed renewal that a later renewal recovered", () => {
    const failure = (id: string, over: Partial<Notification> = {}) =>
      warning(id, { destination: "notification.renewal_failure", kind: "identity.renewal_failed", severity: "warning", certificate_id: undefined, ...over });
    expect(meaningfulAttention([failure("1", { recovered: true }), failure("2")]).map((n) => n.id)).toEqual(["2"]);
  });
});
