// SPDX-License-Identifier: LicenseRef-trstctl-EE
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { providerApi, type ProviderLeaveResult } from "../../lib/providerApi";

/** One action that closes every way in for an operator who left, over all customers. */
export function ProviderLeaver() {
  const { t } = useTranslation();
  const [operator, setOperator] = useState("");
  const [reason, setReason] = useState("");
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<ProviderLeaveResult | null>(null);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!confirming) {
      setConfirming(true);
      return;
    }
    setBusy(true);
    setError("");
    try {
      setResult(await providerApi.operatorLeave(operator.trim(), reason.trim()));
      setConfirming(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("providerWork.failed"));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="provider-leaver-heading" className="mt-6 grid gap-2 rounded-control border border-border p-3 text-sm">
      <h3 id="provider-leaver-heading" className="font-semibold">
        {t("providerLeaver.heading")}
      </h3>
      <p className="text-caption text-muted-foreground">{t("providerLeaver.what")}</p>
      <form className="grid gap-2" onSubmit={(event) => void submit(event)}>
        <label className="grid gap-1">
          <span className="text-caption font-medium">{t("providerLeaver.operator")}</span>
          <Input
            value={operator}
            onChange={(event) => {
              setOperator(event.target.value);
              setConfirming(false);
            }}
          />
        </label>
        <label className="grid gap-1">
          <span className="text-caption font-medium">{t("providerLeaver.reason")}</span>
          <Input value={reason} onChange={(event) => setReason(event.target.value)} />
        </label>
        <Button type="submit" variant="destructive" disabled={busy || !operator.trim() || !reason.trim()}>
          {t(confirming ? "providerLeaver.confirm" : "providerLeaver.action")}
        </Button>
      </form>
      {error ? <p role="alert">{error}</p> : null}
      {result ? (
        <ul role="status" className="grid gap-1">
          {result.customers.map((customer) => (
            <li key={customer.customer_id}>
              {t("providerLeaver.row", {
                customer: customer.customer_name,
                grants: customer.grants_revoked.length,
                sessions: customer.work_sessions_ended,
                revoked: customer.tokens_revoked.length,
              })}
              {customer.host_tokens_kept.length > 0 ? (
                <> {t("providerLeaver.kept", { tokens: customer.host_tokens_kept.map((token) => token.subject).join(", ") })}</>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
