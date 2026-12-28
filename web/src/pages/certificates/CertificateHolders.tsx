import { useTranslation } from "@/i18n/I18nProvider";
import type { Certificate } from "@/lib/api";

/** Where a certificate is held, and every destination that a copy of its private key went to. */
export function CertificateHolders({ holders, copies }: { holders?: Certificate["holders"]; copies?: Certificate["key_copies"] }) {
  const { t, formatDateTime } = useTranslation();
  if (!holders?.length && !copies?.length) return null;
  return (
    <div>
      <dt className="font-medium text-muted-foreground">{t("certificates.holders.title")}</dt>
      {holders?.map((holder) => (
        <dd key={`${holder.destination_id}:${holder.unit_id}`}>
          <span className="font-medium">{holder.destination || holder.destination_id}</span>
          {holder.unit && holder.unit !== holder.destination ? <> · {holder.unit}</> : null} ·{" "}
          {t(holder.state === "beside" ? "certificates.holders.beside" : "certificates.holders.active")} ·{" "}
          {t("certificates.holders.since", { at: formatDateTime(holder.since) })}
        </dd>
      ))}
      {copies?.map((copy) => (
        <dd key={`${copy.run_id}:${copy.destination_id}`}>
          {t("certificates.holders.keyCopy", { destination: copy.destination || copy.destination_id, at: formatDateTime(copy.made_at) })}
        </dd>
      ))}
    </div>
  );
}
