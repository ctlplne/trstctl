import { useTranslation } from "@/i18n/I18nProvider";
import type { Certificate } from "@/lib/api";
import type { MessageKey } from "@/i18n/messages";

type Deployment = NonNullable<Certificate["deployments"]>[number];

const nowCopy: Record<Deployment["now"], MessageKey | null> = {
  still_deployed: null,
  replaced: "certificates.deployments.replaced",
  removed: "certificates.deployments.removed",
  failed: "certificates.deployments.failed",
  files_changed: "certificates.deployments.filesChanged",
};

/** Where trstctl put a certificate, and whether that place was seen presenting it. */
export function CertificateDeployments({ deployments }: { deployments?: Deployment[] }) {
  const { t, formatDateTime } = useTranslation();
  return (deployments ?? []).map((deployment) => {
    const since = nowCopy[deployment.now];
    return (
      <dd key={`${deployment.connector}:${deployment.target}`}>
        <span className="font-medium">{deployment.target}</span>{" "}
        {t(deployment.verified ? "certificates.deployments.verified" : "certificates.deployments.delivered", { at: formatDateTime(deployment.at) })}
        {since ? <> {t(since)}</> : null}
      </dd>
    );
  });
}
