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

/** The code-signing keys of the tenant with their state, where each is held, the
 * certificate that names it and when it last signed. A key can be switched off
 * and on again here; where two people must approve key changes, the change waits
 * for the second person and the same button finishes it. */
export function CodeSigningKeys() {
  const { t, formatDateTime } = useTranslation();
  const canWrite = useCan("keys:write");
  const keys = useApiQuery(["code-signing", "keys"], ({ signal }) => listCodeSigningKeys(signal), { live: { intervalMs: 30_000 } });
  const [asking, setAsking] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const retry = useRetryKey();

  async function change(key: CodeSigningKeyStatus) {
    const disable = key.state !== "disabled";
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
  if (items.length === 0) return <p className="text-sm text-muted-foreground">{t("codesign.keys.none")}</p>;
  return (
    <div className="grid gap-3">
      {error ? <ErrorState title={t("codesign.keys.failed")}>{error}</ErrorState> : null}
      <div className="min-w-0 overflow-x-auto rounded-panel border border-border">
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
              const off = key.state === "disabled";
              return (
                <tr key={key.key_id}>
                  <td className="font-mono text-xs">
                    {key.key_id}
                    <div className="text-muted-foreground">{key.algorithm}</div>
                  </td>
                  <td>
                    <StatusBadge
                      value={off ? "disabled" : "active"}
                      label={off ? t("codesign.keys.off") : t("codesign.keys.on")}
                      tone={off ? "warning" : "success"}
                    />
                    {off && key.disabled_reason ? <div className="text-caption text-muted-foreground">{key.disabled_reason}</div> : null}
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
                    {!canWrite ? (
                      <span className="text-caption text-muted-foreground">{t("codesign.keys.needsPermission")}</span>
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
                      </div>
                    ) : (
                      <Button type="button" size="sm" variant="outline" onClick={() => setAsking(key.key_id)}>
                        {off ? t("codesign.keys.switchOn") : t("codesign.keys.switchOff")}
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
