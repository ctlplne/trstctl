import { useState } from "react";

import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, apiErrorMessage, ApiError, type PolicyTry } from "@/lib/api";

/** Says which requests of the last 30 days the candidate rule would have decided otherwise. */
export function PolicyTryPast({ module }: { module: string }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PolicyTry | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.tryPolicyOnPastRequests({ module }));
    } catch (cause) {
      setError(cause instanceof ApiError ? apiErrorMessage(cause.status, cause.body) : t("governance.try.failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-2 text-sm">
      <Button type="button" variant="outline" className="justify-self-start" disabled={busy || !module.trim()} onClick={() => void run()}>
        {t("governance.try.action")}
      </Button>
      {error ? <p role="alert">{error}</p> : null}
      {result ? (
        <div role="status" className="grid gap-1">
          <p>{t("governance.try.result", { evaluated: result.evaluated, refused: result.now_refused, allowed: result.now_allowed })}</p>
          {result.incomplete || result.not_evaluated ? (
            <p>{t("governance.try.incomplete", { incomplete: result.incomplete, notEvaluated: result.not_evaluated })}</p>
          ) : null}
          {result.details_withheld ? <p>{t("governance.try.withheld")}</p> : null}
          <ul className="list-disc ps-5">
            {result.changed.map((item, index) => (
              <li key={`${item.at}:${item.subject}:${index}`} className="wrap-anywhere">
                {t(item.would_allow ? "governance.try.allowed" : "governance.try.refused", {
                  names: item.names.join(", ") || item.subject || item.action,
                  reason: item.reason ?? "",
                  missing: item.missing.join(", ") || t("governance.try.nothing"),
                })}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
