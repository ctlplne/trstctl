import { ScrollableTableRegion } from "@/components/ScrollableTableRegion";
import { useState } from "react";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CodeSigningKeyStatus } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { listCodeSigningKeys, setCodeSigningKeyState } from "@/lib/heldActionsApi";
import { useApiQuery } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";
import { CodeSigningKeyCreateForm, CodeSigningKeyExchangeForm } from "@/pages/codesigning/CodeSigningKeyAdmin";

/** The code-signing keys of the tenant with their state, where each is held, the
 * certificate that names it and when it last signed. A key can be made, exchanged,
 * switched off and on again here; where two people must approve key changes, the change waits
 * for the second person and the same button finishes it. */
export function CodeSigningKeys() {
  const { t, formatDateTime } = useTranslation();
  const canWrite = useCan("keys:write");
  // Stopping a key is open to whoever may use it, manage it or approve for it.
  const rights = [useCan("keys:sign"), useCan("keys:approve"), useCan("certs:issue")];
  const canStop = canWrite || rights.includes(true);
  const keys = useApiQuery(["code-signing", "keys"], ({ signal }) => listCodeSigningKeys(signal), { live: { intervalMs: 30_000 } });
  const [asking, setAsking] = useState<string | null>(null);
  const [exchanging, setExchanging] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const retry = useRetryKey();

  async function change(key: CodeSigningKeyStatus) {
    const disable = !switchedOff(key);
    const body = { reason: reason.trim() };
    setBusy(true);
    setError(null);
    try {
      await setCodeSigningKeyState(key.key_id, disable, body, retry.keyFor({ key: key.key_id, disable, ...body }));
      retry.finish();
      setAsking(null);
      setReason("");
      keys.refetch();
    } catch (failure) {
      setError(apiProblemMessage(failure, t("codesign.keys.failed")));
    } finally {
      setBusy(false);
    }
  }

  if (keys.loading) return <LoadingState>{t("codesign.keys.loading")}</LoadingState>;
  if (keys.error) return <ErrorState title={t("codesign.keys.failed")}>{keys.error}</ErrorState>;
  const items = keys.data?.items ?? [];
  const create = <CodeSigningKeyCreateForm canWrite={canWrite} onDone={() => keys.refetch()} />;
  if (items.length === 0)
    return (
      <div className="grid gap-3">
        <p className="text-sm text-muted-foreground">{t("codesign.keys.none")}</p>
        {create}
      </div>
    );
  return (
    <div className="grid gap-3">
      {create}
      {error ? <ErrorState title={t("codesign.keys.failed")}>{error}</ErrorState> : null}
      <ScrollableTableRegion label={t("codesign.keys.table")}>
        <table aria-label={t("codesign.keys.table")} className="ui-table min-w-full">
          <thead>
            <tr>
              <th scope="col">{t("codesign.keys.key")}</th>
              <th scope="col">{t("codesign.keys.state")}</th>
              <th scope="col">{t("codesign.keys.heldIn")}</th>
              <th scope="col">{t("codesign.keys.certificate")}</th>
              <th scope="col">{t("codesign.keys.lastUsed")}</th>
              <th scope="col">{t("codesign.keys.actions")}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((key) => {
              const off = switchedOff(key);
              return (
                <tr key={key.key_id}>
                  <td className="font-mono text-xs">
                    {key.key_id}
                    <div className="text-muted-foreground">{key.algorithm}</div>
                  </td>
                  <td>
                    <KeyState item={key} />
                  </td>
                  <td>{key.location === "signer" ? t("codesign.keys.signer") : key.location}</td>
                  <td className="text-sm">
                    {key.certificate_subject ? (
                      <>
                        <div>{key.certificate_subject}</div>
                        <div className="text-muted-foreground">{t("codesign.keys.issuedBy", { issuer: key.certificate_issuer ?? "" })}</div>
                        <div className="break-all font-mono text-xs text-muted-foreground">{key.certificate_fingerprint}</div>
                        <div className="text-muted-foreground">
                          {t("codesign.keys.ends", { when: key.certificate_not_after ? formatDateTime(key.certificate_not_after) : "" })}
                        </div>
                      </>
                    ) : (
                      <span className="text-muted-foreground">{t("codesign.keys.noCertificate")}</span>
                    )}
                  </td>
                  <td>{key.last_used_at ? formatDateTime(key.last_used_at) : t("codesign.keys.neverUsed")}</td>
                  <td>
                    {!(off ? canWrite : canStop) ? (
                      <span className="text-caption text-muted-foreground">
                        {off ? t("codesign.keys.needsPermission") : t("codesign.keys.needsStopPermission")}
                      </span>
                    ) : asking === key.key_id ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <Input
                          aria-label={t("codesign.keys.reasonLabel", { key: key.key_id })}
                          value={reason}
                          maxLength={500}
                          autoComplete="off"
                          placeholder={t("codesign.keys.reason")}
                          onChange={(event) => setReason(event.target.value)}
                        />
                        <Button type="button" size="sm" disabled={busy || reason.trim() === ""} loading={busy} onClick={() => void change(key)}>
                          {off ? t("codesign.keys.confirmOn") : t("codesign.keys.confirmOff")}
                        </Button>
                        <Button type="button" size="sm" variant="outline" onClick={() => setAsking(null)}>
                          {t("codesign.keys.cancel")}
                        </Button>
                        <p className="basis-full text-caption text-muted-foreground">{off ? t("codesign.keys.onHelp") : t("codesign.keys.offHelp")}</p>
                      </div>
                    ) : exchanging === key.key_id ? (
                      <CodeSigningKeyExchangeForm
                        item={key}
                        onCancel={() => setExchanging(null)}
                        onDone={() => {
                          setExchanging(null);
                          keys.refetch();
                        }}
                      />
                    ) : (
                      <div className="flex flex-wrap gap-2">
                        <Button type="button" size="sm" variant="outline" onClick={() => setAsking(key.key_id)}>
                          {off ? t("codesign.keys.switchOn") : t("codesign.keys.switchOff")}
                        </Button>
                        {key.state === "retired" || !canWrite ? null : (
                          <Button type="button" size="sm" variant="outline" onClick={() => setExchanging(key.key_id)}>
                            {t("codesign.keys.exchange")}
                          </Button>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollableTableRegion>
    </div>
  );
}

const switchedOff = (key: CodeSigningKeyStatus) => key.state === "disabled" || Boolean(key.disabled_at);

/** Whether the key signs, and if not why: what closed it, when, and what to use instead. */
function KeyState({ item }: { item: CodeSigningKeyStatus }) {
  const { t, formatDateTime } = useTranslation();
  const labels = {
    active: t("codesign.keys.on"),
    disabled: t("codesign.keys.off"),
    revoked: t("codesign.keys.revoked"),
    retired: t("codesign.keys.retired"),
    ended: t("codesign.keys.ended"),
    not_yet_valid: t("codesign.keys.notYetValid"),
  };
  const tone = item.state === "active" ? "success" : item.state === "revoked" || item.state === "ended" ? "critical" : "warning";
  const notes: string[] = [];
  if (item.certificate_revoked_at)
    notes.push(
      t("codesign.keys.revokedAt", {
        when: formatDateTime(item.certificate_revoked_at),
        why: item.certificate_revocation_reason || t("codesign.keys.noReason"),
      }),
    );
  if (item.compromised) notes.push(t("codesign.keys.compromised"));
  if (item.replaced_by) notes.push(t("codesign.keys.replacedBy", { key: item.replaced_by }));
  if (item.certificate_ends_soon && item.state === "active") notes.push(t("codesign.keys.endsSoon"));
  if (switchedOff(item) && item.disabled_reason) notes.push(item.disabled_reason);
  return (
    <>
      <StatusBadge value={item.state} label={labels[item.state]} tone={tone} />
      {notes.map((note) => (
        <div key={note} className="text-caption text-muted-foreground">
          {note}
        </div>
      ))}
    </>
  );
}
