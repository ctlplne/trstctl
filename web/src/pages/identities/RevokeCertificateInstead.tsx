import { Link } from "react-router-dom";
import { buttonVariants } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

/** Beside the review of revoking an identity in service. Revoking the identity ends its
 * renewals, so the service keeps the revoked certificate; who only wants to withdraw the
 * certificate revokes that, and trstctl replaces it. */
export function RevokeCertificateInstead({ certificateId }: { certificateId?: string }) {
  const { t } = useTranslation();
  if (!certificateId) return null;
  return (
    <div className="grid gap-2 rounded-control border border-status-warning/30 bg-status-warning/5 p-3 text-sm">
      <p className="font-semibold text-status-warning">{t("identities.revocation.ends.title")}</p>
      <p>{t("identities.revocation.ends.body")}</p>
      <Link
        to={`/certificates?tab=crlct&certificate_id=${encodeURIComponent(certificateId)}`}
        className={`${buttonVariants({ variant: "outline", size: "sm" })} justify-self-start`}
      >
        {t("identities.revocation.ends.action")}
      </Link>
    </div>
  );
}
