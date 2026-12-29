import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

/** The failed installations as the server counts them: the one definition that every
 * page's numbers use. */
export function useFailedInstallations() {
  const read = useApiQuery(["home-attention"], () => api.homeAttention(), { live: { intervalMs: 30_000 }, retry: false });
  return read.data?.installations_refused ?? [];
}
