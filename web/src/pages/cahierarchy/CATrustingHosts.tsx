import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { hasPermission } from "@/lib/access";
import { useApiQuery } from "@/lib/query";

/** Which hosts trust this CA, with the file, as agents last read their trust stores. */
export function CATrustingHosts({ authorityID }: { authorityID: string }) {
  const { user, preview } = useAuth();
  const { t, formatDateTime } = useTranslation();
  const allowed = !preview && hasPermission(user, "graph:read");
  const trust = useApiQuery(["ca-trusting-hosts", authorityID], () => api.graphTrustStores(authorityID), { enabled: allowed, retry: false });
  if (!allowed || !trust.data) return trust.error ? <p className="text-muted-foreground">{trust.error}</p> : null;
  const { anchors = [], removed_anchors: removed = [] } = trust.data;
  return (
    <section aria-labelledby="ca-trusting-hosts" className="grid gap-1">
      <h3 id="ca-trusting-hosts" className="font-semibold">
        {t("caHierarchy.trust.title")}
      </h3>
      {anchors.length === 0 ? <p className="text-muted-foreground">{t("caHierarchy.trust.none")}</p> : null}
      <ul className="grid gap-1">
        {anchors.map((anchor) => (
          <li key={`${anchor.host}:${anchor.path}`} className="break-all">
            {t("caHierarchy.trust.anchor", { host: anchor.host, path: anchor.path, at: formatDateTime(anchor.last_seen_at) })}
          </li>
        ))}
        {removed.map((anchor) => (
          <li key={`gone:${anchor.host}:${anchor.path}`} className="break-all text-muted-foreground">
            {t("caHierarchy.trust.removed", { host: anchor.host, path: anchor.path, at: formatDateTime(anchor.last_seen_at) })}
          </li>
        ))}
      </ul>
    </section>
  );
}
