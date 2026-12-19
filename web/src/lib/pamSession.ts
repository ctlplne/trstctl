import type { PAMSession } from "@/lib/api";

// An activation reply may carry a credential once. The sessions table,
// detail dialog and polling cache must retain only the read model.
export function sessionSummary(session: PAMSession): PAMSession {
  const summary = { ...session };
  delete summary.postgres;
  delete summary.ssh;
  delete summary.gateway;
  return summary;
}

export function browserGrantState(session: PAMSession) {
  if (session.gateway_end?.ended === "deadline") return "deadline";
  if (session.gateway_end?.ended === "recalled") return "recalled";
  if (session.gateway_lost) return "lost";
  if (session.status === "revocation_failed") return "failed";
  if (session.status === "revoked") return "revoked";
  if (session.status === "expired") return "expired";
  if (session.status === "revoking" || session.revocation_requested_at) return "revoking";
  if (session.status !== "active" || session.ended_at) return "unknown";
  return "active";
}
