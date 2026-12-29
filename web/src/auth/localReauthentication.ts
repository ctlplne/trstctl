import type { Me } from "@/lib/api";
import { csrfHeaders } from "@/lib/apiTransport";
import { bootstrapApi } from "@/lib/bootstrapApi";

export function localReauthenticationHeaders(prior?: Me): Record<string, string> {
  return prior ? { ...csrfHeaders("POST"), "X-Trstctl-Reauthenticate": "1" } : {};
}

// A successful login response alone cannot prove which session this browser
// received. The original operation still enforces its own freshness window.
export async function confirmLocalSession(prior?: Me): Promise<boolean> {
  const current = await bootstrapApi.me();
  if (!prior) return true;
  return (
    current.local_reauthentication === true &&
    current.subject === prior.subject &&
    current.tenant_id === prior.tenant_id &&
    Date.parse(current.signed_in_at ?? "") > (prior.signed_in_at ? Date.parse(prior.signed_in_at) : 0)
  );
}
