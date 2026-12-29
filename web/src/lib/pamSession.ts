import type { PAMSession, PAMTargetList } from "@/lib/api";

// A259: the session types the browser opens itself; every other type is reached through its gateway with the CLI tunnel.
export const PAM_BROWSER_TYPES = new Set<string>(["postgres", "ssh", "kubernetes", "mysql", "mongodb", "redis"]);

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

// The target's gateway generates the SSH key for both CLI and browser sessions.
// Never infer that binding from a name, a disabled row or another target type.
export function hasSSHGateway(catalog: PAMTargetList | null | undefined, id: string, personal: boolean) {
  return catalog?.items.some(
    (target) =>
      target.target_type === "ssh" &&
      target.enabled &&
      (!personal || target.allow_personal_sessions) &&
      target.id === id.trim() &&
      !!target.gateway_agent_id?.trim() &&
      !!target.gateway_address?.trim(),
  );
}
