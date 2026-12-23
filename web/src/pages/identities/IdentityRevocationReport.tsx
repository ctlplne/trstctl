import { Link } from "react-router-dom";
import { StatusBadge } from "@/components/StatusBadge";
import { ErrorState } from "@/components/StatePrimitives";
import { Button, buttonVariants } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useTranslation } from "@/i18n/I18nProvider";
import { certificateSerial } from "@/lib/certificatePresentation";
import { api, type Identity, type IdentityRevocationReport as Report } from "@/lib/api";
import { replacementBindingHref } from "@/lib/endpointBindingDefaults";
import { useApiQuery } from "@/lib/query";

const nowCopy = {
  replaced: "identities.revocation.now.replaced",
  removed: "identities.revocation.now.removed",
  still_deployed: "identities.revocation.now.still_deployed",
  failed: "identities.revocation.now.failed",
} as const;

type Facet = Report["certificates"][number]["ca_status"];

/** The revocation report (A245): where a revocation has taken hold, kept
 * apart — the CA, the destinations that held the certificate, new connections
 * and the sessions already open. */
export function IdentityRevocationReport({ identity }: { identity: Identity }) {
  const { t, formatDateTime } = useTranslation();
  const result = useApiQuery(["identity-revocation-report", identity.id], () => api.identityRevocationReport(identity.id), {
    retry: false,
    live: { intervalMs: 15_000 },
  });
  // A revoked identity is not renewed again, so nothing replaces what a destination holds.
  const holding =
    identity.status === "revoked"
      ? (result.data?.certificates ?? []).flatMap((cert) => (cert.destinations ?? []).filter((d) => d.now === "still_deployed").map((d) => d.target))
      : [];
  const facet = (label: string, value: Facet) => (
    <div>
      <dt className="font-medium text-muted-foreground">{label}</dt>
      <dd>
        <StatusBadge vocabulary="revocation" value={value.state} /> <span className="text-muted-foreground">{value.detail}</span>
      </dd>
    </div>
  );
  return (
    <section className="mt-4 border-t border-border pt-4" aria-labelledby="identity-revocation-heading">
      <h3 id="identity-revocation-heading" className="font-semibold">
        {t("identities.revocation.title")}
      </h3>
      <p className="mt-1 text-xs text-muted-foreground">{t("identities.revocation.help")}</p>
      {holding.length > 0 && (
        <div role="status" className="mt-3 grid gap-2 rounded-control border border-status-warning/30 bg-status-warning/5 p-3">
          <p className="font-semibold text-status-warning">{t("identities.revocation.inService.title", { target: holding.join(", ") })}</p>
          <p>{t("identities.revocation.inService.body")}</p>
          <Link to={replacementBindingHref(identity)} className={`${buttonVariants({ variant: "outline", size: "sm" })} justify-self-start`}>
            {t("identities.revocation.inService.action")}
          </Link>
        </div>
      )}
      {result.error ? (
        <div className="mt-3 grid gap-2">
          <ErrorState title={t("identities.revocation.failed")}>{result.error}</ErrorState>
          <Button onClick={result.refetch}>{t("identities.revocation.retry")}</Button>
        </div>
      ) : !result.data ? (
        <div className="mt-3 grid grid-cols-2 gap-3" aria-busy="true">
          <Skeleton className="h-12" />
          <Skeleton className="h-12" />
        </div>
      ) : (result.data.certificates ?? []).length === 0 ? (
        <p className="mt-3 text-muted-foreground">{t("identities.revocation.empty")}</p>
      ) : (
        (result.data.certificates ?? []).map((cert) => (
          <div key={cert.certificate_id} className="mt-3 grid gap-2">
            <p className="font-medium">
              {t("identities.revocation.certificate", { serial: certificateSerial(cert.serial), at: formatDateTime(cert.revoked_at) })}
            </p>
            <dl className="grid gap-3 sm:grid-cols-2">
              {facet(t("identities.revocation.facet.ca"), cert.ca_status)}
              {facet(t("identities.revocation.facet.deployed"), cert.deployed_material)}
              {facet(t("identities.revocation.facet.newConnections"), cert.new_connections)}
              {facet(t("identities.revocation.facet.sessions"), cert.existing_sessions)}
            </dl>
            {(cert.destinations ?? []).length > 0 && (
              <ul className="grid gap-1 text-xs text-muted-foreground">
                {(cert.destinations ?? []).map((d) => (
                  <li key={d.target}>{t("identities.revocation.destination", { target: d.target, now: t(nowCopy[d.now]) })}</li>
                ))}
              </ul>
            )}
            {(cert.endpoints ?? []).length > 0 && (
              <ul className="grid gap-1 text-xs text-muted-foreground">
                {(cert.endpoints ?? []).map((e) => (
                  <li key={`${e.endpoint_id}-${e.vantage}`}>
                    {t("identities.revocation.endpoint", { endpoint: e.endpoint_id, vantage: e.vantage, detail: e.detail })}
                  </li>
                ))}
              </ul>
            )}
          </div>
        ))
      )}
    </section>
  );
}
