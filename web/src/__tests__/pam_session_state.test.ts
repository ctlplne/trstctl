import { expect, it } from "vitest";
import { browserGrantState, sessionSummary } from "@/lib/pamSession";

const session = {
  id: "grant",
  subject: "requester",
  requested_by: "operator",
  target_type: "kubernetes",
  target_id: "cluster",
  role: "viewer",
  status: "active",
  started_at: "2026-12-19T10:00:00Z",
  expires_at: "2026-12-19T10:10:00Z",
};
it("keeps all credential delivery methods out of a stored session summary", () => {
  const result = {
    ...session,
    ssh: { principal: "test", certificate: "fixture", key_id: "fixture", valid_before: "later", serial: 1 },
    postgres: { username: "test", dsn: "fixture" },
    gateway: { agent_id: "agent", address: "example", spiffe_id: "test", ticket: "fixture" },
  };
  expect(sessionSummary(result)).toEqual(session);
  expect(result.gateway.ticket).toEqual("fixture");
});
it("distinguishes the gateway's observed stop from broker state and loss of contact", () => {
  expect(browserGrantState(session)).toBe("active");
  expect(browserGrantState({ ...session, ended_at: session.expires_at })).toBe("unknown");
  expect(browserGrantState({ ...session, revocation_requested_at: session.started_at })).toBe("revoking");
  expect(browserGrantState({ ...session, status: "revocation_failed", revocation_requested_at: session.started_at })).toBe("failed");
  expect(browserGrantState({ ...session, status: "revoked", gateway_lost: true })).toBe("lost");
  expect(browserGrantState({ ...session, status: "expired" })).toBe("expired");
  for (const ended of ["recalled", "deadline"] as const)
    expect(browserGrantState({ ...session, gateway_end: { ended, ended_at: session.expires_at } })).toBe(ended);
});
