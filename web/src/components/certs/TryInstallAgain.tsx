import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { DestinationCertificateQuestion } from "@/components/certs/DestinationCertificateQuestion";
import { Can } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { IdentityInstallRefusal } from "@/lib/installRefusal";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useQueryClient } from "@/lib/query";

/** What happens now with a failed installation, with the way on: the time of the next
 * attempt, or Try again, which first asks about a certificate that the scan saw. */
export function TryInstallAgain({ identityId, refusal }: { identityId: string; refusal: IdentityInstallRefusal }) {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const queries = useQueryClient();
  const [yours, setYours] = useState(false);
  const [state, setState] = useState<{ busy: boolean; done?: boolean; error?: string }>({ busy: false });
  if (!refusal.ended) {
    return (
      <p className="text-muted-foreground">
        {refusal.next_attempt_at ? t("installRetry.next", { time: formatDateTime(refusal.next_attempt_at) }) : t("installRetry.running")}
      </p>
    );
  }
  if (refusal.renewal) {
    return (
      <Link className="font-semibold text-brand-accent underline" to={`/identities?identity=${encodeURIComponent(identityId)}`}>
        {t("installRetry.renewal")}
      </Link>
    );
  }
  const certificate = refusal.destination_certificate;
  async function retry() {
    setState({ busy: true });
    try {
      await api.retryFirstIssuance(
        identityId,
        { reason: t("installRetry.reason"), ...(certificate && yours ? { confirmed_certificate_sha256: certificate.certificate_sha256 } : {}) },
        newIdempotencyKey(),
        { tenant_id: user?.tenant_id ?? "", subject: user?.subject ?? "" },
      );
      setState({ busy: false, done: true });
      await queries.invalidateQueries();
    } catch (error) {
      setState({ busy: false, error: error instanceof Error ? error.message : String(error) });
    }
  }
  return (
    <Can permission="certs:issue">
      <div className="grid justify-items-start gap-2">
        {certificate ? <DestinationCertificateQuestion certificate={certificate} checked={yours} disabled={state.busy} onChange={setYours} /> : null}
        <Button
          type="button"
          size="sm"
          disabled={state.busy || state.done || Boolean(certificate && !certificate.confirmed && !yours)}
          onClick={() => void retry()}
        >
          {t("identities.issuance.tryAgain")}
        </Button>
        {state.done && <span role="status">{t("installRetry.done")}</span>}
        {state.error && <span role="alert">{t("identities.issuance.tryAgain.failed", { reason: state.error })}</span>}
      </div>
    </Can>
  );
}
