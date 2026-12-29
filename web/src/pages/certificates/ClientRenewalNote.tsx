import type { Certificate } from "@/lib/api";
import { Link } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";

/** How a certificate that an enrollment protocol issued renews, and which certificates come before and
 * after it. The server decides whether its client is late; this only says so. */
export function ClientRenewalNote({ certificate }: { certificate: Certificate }) {
  const { t } = useTranslation();
  const protocol = (certificate.enrollment_protocol ?? "").toUpperCase();
  const issued =
    certificate.issued_by_trstctl && protocol
      ? t(certificate.profile_name ? "certificates.clientRenewal.issuedProfile" : "certificates.clientRenewal.issued", {
          protocol,
          profile: certificate.profile_name ?? "",
        })
      : "";
  if (!issued && !certificate.client_renewal && !certificate.replaces_id && !certificate.replaced_by_id) return null;
  return (
    <div className="mb-2 grid gap-1 text-sm">
      {issued ? <p>{issued}</p> : null}
      {certificate.client_renewal ? (
        <p>
          {t("certificates.clientRenewal.renews", { client: certificate.client_renewal })}
          {certificate.needs_action ? <> {t("certificates.clientRenewal.late")}</> : null}
        </p>
      ) : null}
      {certificate.replaces_id ? (
        <Link className="font-medium text-brand-accent hover:underline" to={`/certificates?certificate=${encodeURIComponent(certificate.replaces_id)}`}>
          {t("certificates.chain.replaces")}
        </Link>
      ) : null}
      {certificate.replaced_by_id ? (
        <Link className="font-medium text-brand-accent hover:underline" to={`/certificates?certificate=${encodeURIComponent(certificate.replaced_by_id)}`}>
          {t("certificates.chain.replacedBy")}
        </Link>
      ) : null}
    </div>
  );
}
