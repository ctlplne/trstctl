import { api, type CertificateHealthDashboard, type Me } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

// Home and Certificates should use the same scoped, tenant-wide snapshot.
// The inventory page alone can miss older records and intentionally short-lived credentials.
export function useCertificateHealth(user: Me | null) {
  return useApiQuery<CertificateHealthDashboard | null>(
    ["certificate-health", user?.tenant_id ?? null, user?.subject ?? null, (user?.permissions ?? []).join("|")],
    async ({ signal }) => (await api.certificateHealth(signal)) ?? null,
    { live: { intervalMs: 30_000 }, enabled: typeof api.certificateHealth === "function" },
  );
}
