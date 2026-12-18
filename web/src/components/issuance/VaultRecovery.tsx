import { useState } from "react";
import { Button } from "@/components/ui/button";
import { translateNow } from "@/i18n/I18nProvider";
import { api, type IssuanceRequest } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { FirstIssuanceRetryForm } from "@/pages/wizard/FirstIssuanceRetryForm";

// Read on demand. A queue can contain many failures and opening the page
// must neither read every certificate nor grant any issuer operation.
export function VaultRecovery({
  item,
  identity,
  actor,
  canSign,
  onAccepted,
}: {
  item: IssuanceRequest;
  identity: string;
  actor: string;
  canSign: boolean;
  onAccepted: (signing: boolean) => void;
}) {
  const client = useQueryClient();
  const requestKey = "issuance-request-issue:" + item.id;
  const key = ["vault-recovery", item.tenant_id, actor, identity, requestKey, item.vault_audit_reference] as const;
  const result = useApiQuery(key, () => api.identityIssuanceResult(identity, requestKey), { enabled: false, retry: false, gcTime: 0 });
  const [opened, setOpened] = useState(false);
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [retained, retain] = useState<{ reason: string; attempts: number; key: string; refusal?: string } | null>(null);
  const current = result.data;
  const delivery = current?.delivery;
  const matched = current && current.identity_id === identity && current.request_key === requestKey;
  const refusal = current?.retry?.vault_refusal_sha256;
  const sameAttempt = retained?.attempts === delivery?.attempts;
  const validIntent =
    refusal === undefined ||
    (typeof refusal === "string" &&
      /^[a-f0-9]{64}$/.test(refusal) &&
      (item.issuance_failure_code === "external_ca_vault_request_refused" || item.issuance_failure_code === "external_ca_vault_access_denied"));
  const failed =
    matched &&
    validIntent &&
    (!sameAttempt || retained?.refusal === refusal) &&
    current.state === "failed" &&
    current.issuance_failure_code === item.issuance_failure_code &&
    delivery?.status === "failed" &&
    Number.isSafeInteger(delivery.attempts) &&
    delivery.attempts > 0 &&
    typeof current.retry?.allowed === "boolean" &&
    typeof current.retry.reason === "string" &&
    current.retry.reason.trim().length > 0;
  const pending = matched && (current.state === "pending" || current.state === "issued");
  async function retry(reason: string, consent?: string) {
    if (consent !== refusal || (refusal !== undefined && !canSign)) return;
    if (!failed || !current?.retry?.allowed || !delivery || busy || result.fetching || result.error) return;
    const last = retained;
    if (last && last.attempts > delivery.attempts) return;
    const next = last?.attempts === delivery.attempts ? last : { key: newIdempotencyKey(), attempts: delivery.attempts, reason, refusal };
    if (next.reason !== reason) return;
    retain(next);
    setBusy(true);
    setUncertain(false);
    try {
      const receipt = await api.retryFirstIssuance(
        identity,
        { request_key: requestKey, reason, ...(next.refusal ? { vault_refusal_sha256: next.refusal } : {}) },
        next.key,
        { tenant_id: item.tenant_id, subject: actor },
      );
      if (
        receipt.identity_id !== identity ||
        receipt.request_key !== requestKey ||
        receipt.attempts !== next.attempts ||
        receipt.state !== "pending" ||
        receipt.attempt_grant !== 1 ||
        !receipt.retry_event_id
      ) {
        setUncertain(true);
        return;
      }
      client.setQueryData(key, { identity_id: identity, request_key: requestKey, state: "pending" });
      void client.invalidateQueries({ queryKey: key });
      onAccepted(!!next.refusal);
    } catch {
      setUncertain(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="grid gap-2">
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="h-auto min-h-8 max-w-full justify-self-start py-1 whitespace-normal wrap-anywhere"
        disabled={busy || result.fetching}
        onClick={() => {
          setOpened(true);
          result.refetch();
        }}
      >
        {translateNow("request.vault.checkRecovery", { subject: item.subject })}
      </Button>
      {opened && !result.fetching && (result.error || (!failed && !pending)) ? <p role="alert">{translateNow("request.vault.recoveryUnavailable")}</p> : null}
      {opened && !result.error && !result.fetching && pending ? <p role="status">{translateNow("request.vault.recoveryRefresh")}</p> : null}
      {opened && !result.error && !result.fetching && failed && current && delivery ? (
        <FirstIssuanceRetryForm
          key={JSON.stringify([delivery.attempts, refusal])}
          vaultSigning={canSign ? "authorized" : "restricted"}
          result={current}
          savedReason={retained?.attempts === delivery.attempts ? retained.reason : undefined}
          busy={busy}
          onRetry={retry}
        />
      ) : null}
      {uncertain && failed ? <p role="alert">{translateNow("wizard.firstLeaf.recoveryUncertain")}</p> : null}
    </div>
  );
}
