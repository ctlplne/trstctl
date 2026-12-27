import { useState, type FormEvent } from "react";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import type { BreakglassOfflineCertificateList } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { mutate, req } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";
import { who } from "@/lib/people";

/** The first command of the custodians, on the recovery machine. */
const listCommand = (serial: string) =>
  `trstctl-signer --offline-prepare-kit offline-kit.json --offline-prepare-crl ${serial} --offline-prepare-requester NAME --offline-prepare-reason REASON --offline-output list-request.json`;

/** Emergency certificates that the disconnected signer issued, after they were reconciled. */
export function BreakglassOfflineHistory() {
  const { t, formatDateTime } = useTranslation();
  const canRevoke = useCan("certs:revoke");
  const list = useApiQuery(["breakglass-offline-certificates"], () => req<BreakglassOfflineCertificateList>("/api/v1/breakglass/offline-certificates"), {
    retry: false,
  });
  const items = list.data?.items ?? [];
  if (items.length === 0) return null;
  return (
    <details open className="rounded-panel border border-border bg-card">
      <summary className="cursor-pointer px-4 py-3 font-medium">{t("breakglass.offline.title")}</summary>
      <ul className="grid gap-3 border-t border-border p-4 text-sm">
        {items.map((item) => (
          <li key={item.request_id} className="rounded-control border border-border p-3">
            <p className="wrap-break-word font-medium">{item.subject}</p>
            <p className="text-muted-foreground">
              {t("breakglass.offline.issued", { time: formatDateTime(item.issued_at), end: formatDateTime(item.not_after) })}
            </p>
            <p className="wrap-break-word">{t("breakglass.offline.reason", { reason: item.reason })}</p>
            <p className="wrap-break-word">
              {t(item.requester_named ? "breakglass.offline.askedNamed" : "breakglass.offline.askedNotProven", {
                name: who(item.requester, item.requester_person) || t("breakglass.offline.nobody"),
              })}
            </p>
            <p className="wrap-break-word">{t("breakglass.offline.approved", { names: item.approvals.join(", ") })}</p>
            {item.revocation_requested_at ? (
              <div className="grid gap-1">
                <p className="text-status-warning">
                  {t("breakglass.offline.toRevoke", {
                    name: who(item.revocation_requested_by ?? "", item.revocation_requested_by_person) || t("breakglass.offline.nobody"),
                    time: formatDateTime(item.revocation_requested_at),
                    reason: item.revocation_note ?? "",
                  })}
                </p>
                <p>{t("breakglass.offline.custodians", { serial: item.serial || t("breakglass.offline.unknownSerial") })}</p>
                <code className="font-mono text-xs wrap-anywhere">{listCommand(item.serial || "SERIAL")}</code>
              </div>
            ) : (
              canRevoke && <MarkToRevoke requestID={item.request_id} onMarked={list.refetch} />
            )}
          </li>
        ))}
      </ul>
    </details>
  );
}

function MarkToRevoke({ requestID, onMarked }: { requestID: string; onMarked: () => void }) {
  const { t } = useTranslation();
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function mark(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await mutate("POST", `/api/v1/breakglass/offline-certificates/${encodeURIComponent(requestID)}/revocation`, { reason: reason.trim() });
      onMarked();
    } catch (failure) {
      setError(apiProblemMessage(failure, t("breakglass.offline.markFailed")));
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="flex flex-wrap items-end gap-2" onSubmit={(event) => void mark(event)}>
      <Field label={t("breakglass.offline.markReason")}>
        {(control) => <Input {...control} required maxLength={500} value={reason} onChange={(event) => setReason(event.target.value)} />}
      </Field>
      <Button type="submit" variant="outline" disabled={busy || !reason.trim()}>
        {t("breakglass.offline.mark")}
      </Button>
      {error && <ErrorState title={t("breakglass.offline.markFailed")}>{error}</ErrorState>}
    </form>
  );
}
