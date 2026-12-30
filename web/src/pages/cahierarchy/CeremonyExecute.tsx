import { useState } from "react";
import { ceremonyApprovalText } from "@/lib/rootCeremony";
import { CeremonyReviewFacts } from "@/components/CeremonyReviewFacts";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type CACeremonyStartRequest, type CAKeyCeremony } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { MessageKey } from "@/i18n/messages";
import { useFocusOnChange } from "@/lib/useFocusOnChange";

type Carry = { button: MessageKey; run: () => Promise<unknown> };

/** What carries out an approved ceremony, made from the request that was approved. It is null for
 * a ceremony that needs something made outside the console, such as an offline signature. */
function carry(id: string, request: CACeremonyStartRequest): Carry | null {
  const { authority_id: authority = "", parent_id: parent = "", spec } = request;
  switch (request.operation) {
    case "create_root":
      return spec ? { button: "ceremonyRun.createRoot", run: () => api.createRootCA({ ceremony_id: id, spec }, `ceremony-run-${id}`) } : null;
    case "create_intermediate":
      return spec ? { button: "ceremonyRun.createIntermediate", run: () => api.createIntermediateCA({ ceremony_id: id, parent_id: parent, spec }) } : null;
    case "issue_intermediate_csr":
      return spec && request.csr_pem
        ? { button: "ceremonyRun.signRequest", run: () => api.signIntermediateCSR(parent, { ceremony_id: id, csr_pem: request.csr_pem!, spec }) }
        : null;
    case "cross_sign_ca":
      return request.target_certificate_pem
        ? {
            button: "ceremonyRun.crossSign",
            run: () => api.crossSignCAAuthority(authority, { ceremony_id: id, certificate_pem: request.target_certificate_pem! }),
          }
        : null;
    case "rekey_ca":
      return {
        button: "ceremonyRun.newKey",
        run: () => api.rekeyCAAuthority(authority, { ceremony_id: id, reason: request.reason, ttl_seconds: spec?.ttl_seconds }),
      };
    case "revoke_ca":
      return {
        button: "ceremonyRun.retire",
        run: () => api.revokeCAAuthority(authority, { ceremony_id: id, reason: request.reason as "superseded" }),
      };
    default:
      return null;
  }
}

/** The button of an approved ceremony: it shows what was approved and does it, without anything
 * being typed again. */
export function CeremonyExecute({ ceremony, onDone, withFacts = true }: { ceremony: CAKeyCeremony; onDone?: () => void; withFacts?: boolean }) {
  const { t } = useTranslation();
  const allowed = useCan("issuers:write");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");
  const result = useFocusOnChange<HTMLParagraphElement>(done);
  const request = ceremony.review?.approved_request;
  const action = request ? carry(ceremony.id, request) : null;
  const approved = ceremony.status === "pending" && ceremony.approvals >= ceremony.threshold;
  if (done) {
    return (
      <p ref={result} tabIndex={-1} role="status" className="text-sm font-medium">
        {t("ceremonyRun.done")}
      </p>
    );
  }
  if (!approved || !action || !allowed) return null;

  async function run() {
    setBusy(true);
    setError("");
    try {
      await action!.run();
      setDone(true);
      onDone?.();
    } catch (err) {
      setError(apiProblemMessage(err, t("ceremonyRun.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label={t("ceremonyRun.heading")} className="grid gap-2 rounded-control border border-border p-3">
      <h4 className="text-sm font-semibold">{t("ceremonyRun.heading")}</h4>
      {withFacts ? (
        <>
          <p>{ceremonyApprovalText(t, ceremony)}</p>
          <CeremonyReviewFacts ceremony={ceremony} />
        </>
      ) : null}
      <Button type="button" className="w-fit" loading={busy} onClick={() => void run()}>
        {t(action.button)}
      </Button>
      {error ? (
        <p role="alert" className="text-sm text-risk-critical">
          {error}
        </p>
      ) : null}
    </section>
  );
}
