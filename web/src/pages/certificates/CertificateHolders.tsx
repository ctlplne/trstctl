import { Link } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";
import type { Certificate } from "@/lib/api";
import { stepWords } from "@/lib/orderedRolloutView";
import { OrderedRolloutsFor } from "@/pages/ordered/OrderedRolloutsFor";

/** Where a certificate is held, every destination that a copy of its private key
 * went to, and the ordered rollout that renews it with its runs. */
export function CertificateHolders({ certificate }: { certificate: Certificate }) {
  const { t, formatDateTime } = useTranslation();
  const { holders = [], key_copies: copies = [], rollout_runs: runs = [] } = certificate;
  return (
    <>
      <OrderedRolloutsFor identityIds={certificate.identity_ids} />
      {holders.length + copies.length + runs.length > 0 ? (
        <div>
          <dt className="font-medium text-muted-foreground">{t("certificates.holders.title")}</dt>
          {holders.map((holder) => (
            <dd key={`${holder.destination_id}:${holder.unit_id}`} className="wrap-anywhere">
              <Link className="font-medium text-brand-accent underline" to={`/connectors?target=${holder.destination_id}`}>
                {holder.destination || holder.destination_id}
              </Link>
              {holder.unit && holder.unit !== holder.destination ? <> · {holder.unit}</> : null} ·{" "}
              {t(holder.state === "beside" ? "certificates.holders.beside" : "certificates.holders.active")} ·{" "}
              {t("certificates.holders.since", { at: formatDateTime(holder.since) })}
            </dd>
          ))}
          {copies.map((copy) => (
            <dd key={`${copy.run_id}:${copy.destination_id}`} className="wrap-anywhere">
              {t("certificates.holders.keyCopy", { destination: copy.destination || copy.destination_id, at: formatDateTime(copy.made_at) })}
            </dd>
          ))}
          {runs.map((run) => (
            <dd key={run.run_id} className="wrap-anywhere">
              <Link className="text-brand-accent underline" to={`/ordered-rollouts/${run.rollout_id}`}>
                {t("certificates.holders.run", {
                  at: formatDateTime(run.started_at),
                  step: stepWords[run.step] ? t(stepWords[run.step]) : run.step,
                  rollout: run.rollout ?? run.rollout_id,
                })}
              </Link>
            </dd>
          ))}
        </div>
      ) : null}
    </>
  );
}
