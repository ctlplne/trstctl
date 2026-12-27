import { Checkbox } from "@/components/ui/checkbox";
import { useTranslation } from "@/i18n/I18nProvider";
import type { EndpointDestinationCertificate } from "@/lib/api-types.gen";

/** What the host's scan saw in the destination's files, and the one question that only a
 * person can answer: is that certificate theirs? */
export function DestinationCertificateQuestion({
  certificate,
  checked,
  disabled,
  onChange,
}: {
  certificate: EndpointDestinationCertificate;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}) {
  const { t } = useTranslation();
  const issuer = certificate.self_signed
    ? t("installQuestion.selfSigned")
    : certificate.authority_known
      ? t("installQuestion.knownIssuer", { issuer: certificate.issuer ?? "" })
      : t("installQuestion.unknownIssuer", { issuer: certificate.issuer ?? "" });
  return (
    <div className="grid gap-2 rounded-control border border-status-warning/40 p-3 text-sm">
      <p>{t("installQuestion.seen", { host: certificate.host, path: certificate.path })}</p>
      <ul className="grid list-disc gap-1 ps-5 text-muted-foreground">
        {certificate.names?.length ? <li>{t("installQuestion.names", { names: certificate.names.join(", ") })}</li> : null}
        <li>{issuer}</li>
        <li className="wrap-anywhere">{t("installQuestion.fingerprint", { fingerprint: certificate.certificate_sha256 })}</li>
        <li>{t(certificate.host_can_prove_key ? "installQuestion.hostProves" : "installQuestion.hostCannotProve")}</li>
      </ul>
      <label className="flex items-start gap-2 font-medium">
        <Checkbox className="mt-0.5" checked={checked} disabled={disabled} onChange={(event) => onChange(event.currentTarget.checked)} />
        <span>{t("installQuestion.yours")}</span>
      </label>
      <p className="text-muted-foreground">{t("installQuestion.ifNot")}</p>
    </div>
  );
}
