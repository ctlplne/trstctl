import { api, type ExternalCA } from "@/lib/api";
import { isAccessDenied } from "@/lib/apiTransport";
import { useCapabilityExecution } from "@/lib/capabilities";
import { useApiQuery } from "@/lib/query";

type State = "loading" | "denied" | "unknown" | "setup" | "failed" | "ready";
const empty: ExternalCA[] = [];

// A disabled query can still hold a previous result. Expose an issuer only
// while the current capability view permits the read and the read succeeded.
export function useExternalCAChoices(scope: readonly string[], { tenant, enabled = true }: { tenant?: string; enabled?: boolean } = {}) {
  const access = useCapabilityExecution("F4", "listExternalCAs");
  const query = useApiQuery(
    ["external-ca-choices", ...scope],
    ({ signal }) => api.externalCAs({ signal, ...(tenant ? { headers: { "X-Tenant-ID": tenant } } : {}) }),
    { enabled: enabled && access.runnable, retry: false, gcTime: 0 },
  );
  function status(): State {
    if (!enabled) return "denied";
    if (access.checking) return "loading";
    if (access.state === "denied") return "denied";
    if (access.unavailable?.code === "dependency_not_configured") return "setup";
    if (!access.runnable) return "unknown";
    if (isAccessDenied(query.errorValue)) return "denied";
    if (query.errorValue) return "failed";
    if (query.loading) return "loading";
    return "ready";
  }
  const state = status();
  return { state, items: state === "ready" ? (query.data ?? empty) : empty, retry: query.refetch, fetching: query.fetching };
}
