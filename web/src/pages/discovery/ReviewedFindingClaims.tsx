import { useIdentityNames } from "@/components/identityNames";
import { useEffect, useRef, useState } from "react";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type DiscoveryFinding, type Identity, type Me } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";

type ClaimRow = {
  finding: DiscoveryFinding;
  identity: string;
  key: string;
  done: boolean;
  error?: string;
};

/** Fifty findings with ten thousand identities each would be half a million options. With a
 * longer list than this, only the select in use holds all of them. */
const longList = 200;

export function canReviewClaim(finding: DiscoveryFinding) {
  return !finding.removed_at && !finding.managed_identity_id && ["unmanaged", "investigating"].includes(finding.triage_status ?? "unmanaged");
}

export function ReviewedFindingClaims({
  findings,
  identities,
  principal,
  onUpdated,
  onClose,
}: {
  findings: DiscoveryFinding[];
  identities: Identity[];
  principal: Pick<Me, "tenant_id" | "subject">;
  onUpdated: (finding: DiscoveryFinding) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [rows, setRows] = useState<ClaimRow[]>(() => findings.map((finding) => ({ finding, identity: "", key: newIdempotencyKey(), done: false })));
  const [inUse, setInUse] = useState("");
  const nameOf = useIdentityNames(identities);
  const [reason, setReason] = useState("");
  const [started, setStarted] = useState(false);
  const [busy, setBusy] = useState(false);
  const mounted = useRef(false);
  const inFlight = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const done = rows.filter((row) => row.done).length;
  async function submit() {
    if (inFlight.current || !reason.trim() || !rows.length || rows.some((row) => !row.identity)) return;
    inFlight.current = true;
    setBusy(true);
    setStarted(true);
    try {
      for (const row of rows) {
        if (!mounted.current) return;
        if (row.done) continue;
        try {
          const updated = await api.claimDiscoveryFinding(
            row.finding.id,
            {
              managed_identity_id: row.identity,
              expected_run_id: row.finding.run_id,
              reason: reason.trim(),
            },
            row.key,
            principal,
          );
          if (!mounted.current) return;
          if (updated.id !== row.finding.id || updated.triage_status !== "managed" || updated.managed_identity_id !== row.identity)
            throw new Error(t("discovery.claims.mismatch"));
          setRows((previous) => previous.map((item) => (item.key === row.key ? { ...item, done: true, error: undefined } : item)));
          await onUpdated(updated);
        } catch (error) {
          if (!mounted.current) return;
          setRows((previous) =>
            previous.map((item) => (item.key === row.key ? { ...item, error: error instanceof Error ? error.message : String(error) } : item)),
          );
        }
      }
    } finally {
      inFlight.current = false;
      if (mounted.current) setBusy(false);
    }
  }
  return (
    <Dialog
      open
      titleId="review-claims-title"
      onClose={() => {
        if (!busy) onClose();
      }}
      panelClassName="fixed left-1/2 top-1/2 grid max-h-[85vh] w-[min(92vw,42rem)] -translate-x-1/2 -translate-y-1/2 gap-3 overflow-y-auto rounded-panel border border-border bg-card p-5 shadow-elevation3"
    >
      <h2 id="review-claims-title" className="text-title font-semibold">
        {t("discovery.claims.review")}
      </h2>
      {rows.map((row) => (
        <div className="grid gap-1" key={row.key}>
          <label className="grid gap-1 text-body font-medium">
            {t("discovery.claims.identity", { ref: row.finding.ref })}
            <Select
              value={row.identity}
              disabled={started}
              onFocus={() => setInUse(row.key)}
              onPointerDown={() => setInUse(row.key)}
              onChange={(event) => {
                const id = event.target.value;
                setRows((previous) => previous.map((item) => (item.key === row.key ? { ...item, identity: id } : item)));
              }}
            >
              <option value="">{t("discovery.findings.identityChoose")}</option>
              {(identities.length <= longList || inUse === row.key ? identities : identities.filter((identity) => identity.id === row.identity)).map(
                (identity) => (
                  <option key={identity.id} value={identity.id}>
                    {nameOf(identity.id, identity.name)} · {identity.kind} · {identity.id}
                  </option>
                ),
              )}
            </Select>
          </label>
          {row.done && <span className="text-sm text-status-success">{t("discovery.claims.claimed")}</span>}
          {row.error && (
            <span role="alert" className="text-sm text-risk-critical">
              {row.error}
            </span>
          )}
        </div>
      ))}
      <label className="grid gap-1 text-body font-medium">
        {t("discovery.claims.reason")}
        <Textarea value={reason} disabled={started} maxLength={2000} onChange={(event) => setReason(event.target.value)} />
      </label>
      {started && <p role="status">{t("discovery.claims.progress", { done: String(done), count: String(rows.length) })}</p>}
      <div className="flex flex-wrap justify-end gap-2">
        <Button variant="outline" type="button" disabled={busy} onClick={onClose}>
          {t("discovery.claims.close")}
        </Button>
        {done !== rows.length && (
          <Button type="button" disabled={busy || !reason.trim() || rows.some((row) => !row.identity)} onClick={() => void submit()}>
            {t(started ? "discovery.claims.retry" : "discovery.claims.submit")}
          </Button>
        )}
      </div>
    </Dialog>
  );
}
