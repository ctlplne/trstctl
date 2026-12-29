import { useState } from "react";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { KeyVaultDisable } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { disableKeyVaultCertificate, listKeyVaultDisables } from "@/lib/heldActionsApi";
import { readOutcome } from "@/lib/readOutcome";
import type { StatusTone } from "@/lib/statusVocab";
import { useLoad } from "@/lib/useLoad";
import { useRetryKey } from "@/lib/useRetryKey";
import { who } from "@/lib/people";

export const keyVaultSource = "cloud-azure-keyvault";

/** The vault, certificate name and version a Key Vault certificate id names. */
export function parseKeyVaultResource(location: string | undefined): { vault: string; name: string; version: string } | null {
  try {
    const url = new URL(location ?? "");
    const parts = url.pathname.split("/").filter(Boolean);
    if (url.protocol !== "https:" || parts.length !== 3 || parts[0] !== "certificates") return null;
    return { vault: url.host, name: parts[1], version: parts[2] };
  } catch {
    return null;
  }
}

const statusName: Record<KeyVaultDisable["status"], MessageKey> = {
  queued: "keyVaultDisable.status.queued",
  disabled: "keyVaultDisable.status.disabled",
  failed: "keyVaultDisable.status.failed",
};
const statusTone: Record<KeyVaultDisable["status"], StatusTone> = { queued: "operate", disabled: "success", failed: "critical" };

/** Disables the Key Vault version a certificate was found as. It is not a
 * revocation: the certificate stays valid until it expires or its CA revokes it. */
export function KeyVaultDisablePanel({ certificateId, location }: { certificateId: string; location?: string }) {
  const { t, formatDateTime } = useTranslation();
  const canRead = useCan("certs:read");
  const canDisable = useCan("identities:write");
  const history = useLoad(canRead ? (signal) => listKeyVaultDisables(certificateId, signal) : null, [certificateId, canRead]);
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const key = useRetryKey();
  const resource = parseKeyVaultResource(location);
  const vault = resource?.vault ?? location ?? "";
  const version = resource?.version ?? "";
  const outcome = readOutcome(history.error, canRead);
  const items = history.data?.items ?? [];
  const waiting = items.some((item) => item.status === "queued");

  async function disable() {
    const body = { reason: reason.trim() };
    setBusy(true);
    setError(null);
    try {
      await disableKeyVaultCertificate(certificateId, body, key.keyFor({ certificateId, ...body }));
      key.finish();
      setOpen(false);
      setReason("");
      setNotice(t("keyVaultDisable.queuedNotice", { vault }));
      history.reload();
    } catch (err) {
      setError(apiProblemMessage(err, t("keyVaultDisable.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="key-vault-disable-heading" className="grid gap-2 rounded-control border border-border p-3 text-sm">
      <h3 id="key-vault-disable-heading" className="font-medium">
        {t("keyVaultDisable.heading")}
      </h3>
      <p className="text-muted-foreground">{t("keyVaultDisable.description", { vault })}</p>
      {notice ? <p role="status">{notice}</p> : null}
      <div className="flex flex-wrap items-center gap-2">
        {canDisable ? (
          <Button
            type="button"
            size="sm"
            variant="destructive-outline"
            aria-label={t("keyVaultDisable.open", { vault })}
            onClick={() => {
              setError(null);
              setNotice(null);
              setOpen(true);
            }}
          >
            {t("keyVaultDisable.action")}
          </Button>
        ) : (
          <span className="text-caption text-muted-foreground">{t("keyVaultDisable.needsPermission")}</span>
        )}
        {canRead ? (
          <Button type="button" size="sm" variant="outline" onClick={history.reload}>
            {t("keyVaultDisable.refresh")}
          </Button>
        ) : null}
      </div>
      {outcome === "denied" ? (
        <p className="text-muted-foreground">{t("keyVaultDisable.readDenied")}</p>
      ) : outcome === "unavailable" ? (
        <p className="text-muted-foreground">{t("keyVaultDisable.unavailable")}</p>
      ) : outcome === "failed" ? (
        <ErrorState title={t("keyVaultDisable.loadFailed")}>{apiProblemMessage(history.error, t("keyVaultDisable.loadFailed"))}</ErrorState>
      ) : history.loading ? (
        <p role="status" className="text-muted-foreground">
          {t("keyVaultDisable.loading")}
        </p>
      ) : items.length === 0 ? (
        <p className="text-muted-foreground">{t("keyVaultDisable.none")}</p>
      ) : (
        <table className="ui-table" aria-label={t("keyVaultDisable.historyLabel")}>
          <thead>
            <tr>
              <th scope="col">{t("keyVaultDisable.col.asked")}</th>
              <th scope="col">{t("keyVaultDisable.col.reason")}</th>
              <th scope="col">{t("keyVaultDisable.col.state")}</th>
              <th scope="col">{t("keyVaultDisable.col.readback")}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id}>
                <td>{t("keyVaultDisable.askedBy", { name: who(item.requested_by, item.requested_by_person), time: formatDateTime(item.requested_at) })}</td>
                <td>{item.reason}</td>
                <td>
                  <StatusBadge value={item.status} label={t(statusName[item.status])} tone={statusTone[item.status]} />
                </td>
                <td>
                  {item.status === "disabled"
                    ? t("keyVaultDisable.readbackDisabled", { time: formatDateTime(item.vault_updated_at ?? item.disabled_at ?? item.requested_at) })
                    : item.status === "failed"
                      ? (item.failure ?? t("keyVaultDisable.failedNoReason"))
                      : t("keyVaultDisable.waitsForVault")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {waiting ? <p className="text-caption text-muted-foreground">{t("keyVaultDisable.refreshHint")}</p> : null}

      <Dialog open={open} onClose={() => !busy && setOpen(false)} titleId="key-vault-disable-title" descriptionId="key-vault-disable-body">
        <h3 id="key-vault-disable-title" className="text-title">
          {t("keyVaultDisable.confirmTitle")}
        </h3>
        <div id="key-vault-disable-body" className="grid gap-2">
          <dl className="grid gap-1">
            <div>
              <dt className="text-caption font-medium text-muted-foreground">{t("keyVaultDisable.vault")}</dt>
              <dd className="break-all font-mono text-xs">{vault}</dd>
            </div>
            {resource ? (
              <>
                <div>
                  <dt className="text-caption font-medium text-muted-foreground">{t("keyVaultDisable.certName")}</dt>
                  <dd className="break-all font-mono text-xs">{resource.name}</dd>
                </div>
                <div>
                  <dt className="text-caption font-medium text-muted-foreground">{t("keyVaultDisable.version")}</dt>
                  <dd className="break-all font-mono text-xs">{resource.version}</dd>
                </div>
              </>
            ) : null}
          </dl>
          <p>{t("keyVaultDisable.stops", { vault })}</p>
          <p className="text-muted-foreground">{t("keyVaultDisable.notRevoked")}</p>
          <Field label={t("keyVaultDisable.reason")} description={t("keyVaultDisable.reasonHelp")} required>
            {(control) => <Input {...control} value={reason} maxLength={200} autoComplete="off" onChange={(event) => setReason(event.target.value)} />}
          </Field>
        </div>
        {error ? <ErrorState title={t("keyVaultDisable.failed")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="destructive" loading={busy} disabled={reason.trim() === ""} onClick={() => void disable()}>
            {version ? t("keyVaultDisable.confirm", { version, vault }) : t("keyVaultDisable.confirmPlain", { vault })}
          </Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => setOpen(false)}>
            {t("keyVaultDisable.cancel")}
          </Button>
        </div>
      </Dialog>
    </section>
  );
}
