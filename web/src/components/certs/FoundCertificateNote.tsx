import { Link } from "react-router-dom";
import type { Certificate } from "@/lib/api";
import { certificateDisplayName } from "@/lib/certificatePresentation";
import { certificateDNSNames, installReplacementHref, replaceFoundCertificateHref } from "@/lib/foundCertificate";
import { formatDate } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";

/** What a person is about to replace, and the other way to do it. trstctl found this
 * certificate and does not manage it, so replacing it starts its management. */
export function FoundCertificateNote({ certificate, way }: { certificate: Certificate; way: "request" | "agent" }) {
  const { t } = useTranslation();
  const names = certificateDNSNames(certificate);
  return (
    <section aria-label={t("certificates.replace.heading")} className="grid gap-2 rounded-panel border border-border bg-muted/40 p-3 text-body">
      <h2 className="font-semibold">{t("certificates.replace.heading")}</h2>
      <p className="wrap-anywhere">
        {t("certificates.replace.facts", {
          name: names[0] ?? certificateDisplayName(certificate),
          issuer: certificate.issuer || "—",
          expires: certificate.not_after ? formatDate(certificate.not_after) : "—",
          place: certificate.deployment_location || "—",
        })}
      </p>
      {names.length > 1 ? (
        <p className="wrap-anywhere">
          {t(way === "agent" ? "certificates.replace.oneName" : "certificates.replace.allNames", { name: names[0]!, names: names.join(", ") })}
        </p>
      ) : null}
      <p className="text-caption text-muted-foreground">
        {t(way === "agent" ? "certificates.replace.agentHelp" : "certificates.replace.requestHelp")}{" "}
        <Link
          className="font-medium text-brand-accent hover:underline"
          to={way === "agent" ? replaceFoundCertificateHref(certificate) : installReplacementHref(certificate)}
        >
          {t(way === "agent" ? "certificates.replace.byRequest" : "certificates.replace.byAgent")}
        </Link>
      </p>
    </section>
  );
}
