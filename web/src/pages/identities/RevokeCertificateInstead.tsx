import { Link } from "react-router-dom";
import { Button, buttonVariants } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

/** First step of revoking an identity whose site keeps running: ask what the person wants.
 * Revoking only the certificate replaces it and the site keeps running. Ending the identity
 * stops its renewals, so the site needs another certificate; the plan follows that choice. */
export function RevokeCertificateInstead({ certificateId, ended, onEnd }: { certificateId?: string; ended?: boolean; onEnd?: () => void }) {
  const { t } = useTranslation();
  if (!certificateId) return null;
  if (ended) {
    return (
      <p className="rounded-control border border-status-warning/30 bg-status-warning/5 p-3 text-sm text-status-warning">
        {t("identities.revocation.ends.chosen")}
      </p>
    );
  }
  return (
    <div className="grid gap-3 rounded-control border border-status-warning/30 bg-status-warning/5 p-3 text-sm">
      <p className="font-semibold text-status-warning">{t("identities.revocation.ends.title")}</p>
      <p>{t("identities.revocation.ends.body")}</p>
      <div className="flex flex-wrap gap-2">
        <Link to={`/certificates?tab=crlct&certificate_id=${encodeURIComponent(certificateId)}`} className={buttonVariants({ variant: "outline", size: "sm" })}>
          {t("identities.revocation.ends.action")}
        </Link>
        {onEnd ? (
          <Button type="button" size="sm" variant="outline" onClick={onEnd}>
            {t("identities.revocation.ends.endIdentity")}
          </Button>
        ) : null}
      </div>
    </div>
  );
}
