import { useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api, type NHIStaleHandoffResult, type NHIStalePosture } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";

type NHIStaleFinding = NHIStalePosture["findings"][number];

/** The most records one hand-over can carry. */
export const maxStaleHandoff = 100;

/**
 * StaleHandoffDialog gives the selected unused identities to one new
 * accountable person. It says before sending who has them now, and afterwards
 * who had them and that the new owner was told.
 */
export function StaleHandoffDialog({
  findings,
  onClose,
  onDone,
}: {
  findings: NHIStaleFinding[];
  onClose: () => void;
  onDone: (result: NHIStaleHandoffResult) => void;
}) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const owners = useApiQuery(["owners"], () => api.owners());
  const [ownerID, setOwnerID] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // A retry of the same request keeps its key, so a lost answer cannot hand over twice.
  const attempt = useRef<{ body: string; key: string } | null>(null);
  const ownerList = owners.data ?? [];

  async function submit() {
    if (busy) return;
    if (!ownerID || !reason.trim()) {
      setError(t("risk.nhiHandoff.validation"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const input = { owner_id: ownerID, inventory_ids: findings.map((finding) => finding.inventory_id), reason: reason.trim() };
      const body = JSON.stringify(input);
      if (attempt.current?.body !== body) attempt.current = { body, key: newIdempotencyKey() };
      const result = await api.handOffStaleNHIs(input, attempt.current.key);
      for (const key of ["owners", "ownership-attribution", "unowned-identities"]) void queryClient.invalidateQueries({ queryKey: [key] });
      onDone(result);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onClose={() => {
        if (!busy) onClose();
      }}
      titleId="stale-handoff-title"
      panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(92vw,36rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto rounded-panel border border-border bg-card p-5 shadow-elevation3"
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div>
          <h2 id="stale-handoff-title" className="text-title font-semibold">
            {t("risk.nhiHandoff.title", { count: findings.length })}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("risk.nhiHandoff.body")}</p>
        </div>
        <ul aria-label={t("risk.nhiHandoff.before")} className="grid max-h-48 gap-1 overflow-y-auto rounded-control border border-border p-2 text-sm">
          {findings.map((finding) => (
            <li key={finding.inventory_id} className="flex flex-wrap justify-between gap-2">
              <span className="font-medium">{finding.display_name}</span>
              <span className="text-caption text-muted-foreground">{currentOwner(finding, ownerList, t)}</span>
            </li>
          ))}
        </ul>
        <label className="grid gap-1 text-body font-medium" htmlFor="stale-handoff-owner">
          {t("risk.nhiHandoff.owner")}
          <Select id="stale-handoff-owner" className="font-normal" value={ownerID} onChange={(event) => setOwnerID(event.target.value)} required>
            <option value="">{t("certImport.chooseOwner")}</option>
            {ownerList.map((owner) => (
              <option key={owner.id} value={owner.id}>
                {owner.name} · {owner.kind} · {owner.environment || t("owners.cockpit.scope.unrecorded")}
              </option>
            ))}
          </Select>
        </label>
        {owners.error && <p className="text-sm font-medium text-risk-critical">{owners.error}</p>}
        {!owners.loading && !owners.error && ownerList.length === 0 && (
          <p className="text-sm text-muted-foreground">{t("owners.cockpit.assignment.noOwners")}</p>
        )}
        <label className="grid gap-1 text-body font-medium" htmlFor="stale-handoff-reason">
          {t("risk.nhiHandoff.reason")}
          <Textarea
            id="stale-handoff-reason"
            className="min-h-20 font-normal"
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            maxLength={2000}
            required
          />
        </label>
        <p className="text-caption text-muted-foreground">{t("risk.nhiHandoff.willHappen")}</p>
        {error && (
          <p role="alert" className="text-sm font-medium text-risk-critical">
            {error}
          </p>
        )}
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="ghost" disabled={busy} onClick={onClose}>
            {t("source.cancel.19766ed6cc")}
          </Button>
          <Button type="submit" loading={busy} disabled={busy || ownerList.length === 0 || !user}>
            {t("risk.nhiHandoff.submit", { count: findings.length })}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function currentOwner(finding: NHIStaleFinding, owners: Array<{ id: string; name: string }>, t: ReturnType<typeof useTranslation>["t"]): string {
  const name = finding.owner_id ? owners.find((owner) => owner.id === finding.owner_id)?.name : undefined;
  if (name) return t("risk.nhiHandoff.currentOwner", { owner: name });
  return t("risk.nhiHandoff.currentStatus", { status: finding.owner_status });
}

/** What happened: who had each record before, who has it now, and that the new owner was told. */
export function StaleHandoffReceipt({ result, ownerName, onDismiss }: { result: NHIStaleHandoffResult; ownerName: string; onDismiss: () => void }) {
  const { t, formatDateTime } = useTranslation();
  return (
    <div role="status" className="mt-3 rounded-control border border-border p-3 text-sm" data-testid="stale-handoff-receipt">
      <p className="font-medium">{t("risk.nhiHandoff.done", { count: result.items.length, owner: ownerName })}</p>
      <p className="text-caption text-muted-foreground">
        {t(result.notice_queued ? "risk.nhiHandoff.noticeQueued" : "risk.nhiHandoff.noticeNotQueued", {
          owner: ownerName,
          at: formatDateTime(result.assigned_at),
        })}
      </p>
      <ul aria-label={t("risk.nhiHandoff.before")} className="mt-2 grid gap-1">
        {result.items.map((item) => (
          <li key={item.inventory_id}>
            <span className="font-medium">{item.display_name}</span>{" "}
            <span className="text-caption text-muted-foreground">
              {t("risk.nhiHandoff.was", { status: item.from_owner_status, owner: item.from_owner_id || "-" })}
            </span>
          </li>
        ))}
      </ul>
      <Button type="button" size="sm" variant="ghost" className="mt-2" onClick={onDismiss}>
        {t("risk.nhiHandoff.dismiss")}
      </Button>
    </div>
  );
}
