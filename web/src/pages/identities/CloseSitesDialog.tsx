import { useCallback, useEffect, useRef, useState } from "react";
import { Dialog } from "@/components/Dialog";
import { RevocationApprovalWait } from "@/components/RevocationApprovalWait";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type IdentityCloseItem, type IdentityCloseResult } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { RevocationCommand, revocationApproval, type RevocationApproval } from "@/lib/revocationApproval";

export type SiteToClose = { id: string; name: string };

const resultKeys = {
  closed: "closeSites.result.closed",
  would_close: "closeSites.result.wouldClose",
  already_closed: "closeSites.result.alreadyClosed",
  cannot_close: "closeSites.result.cannotClose",
  failed: "closeSites.result.failed",
} as const;

/** Takes one or several sites out of service. It asks the server what would happen, shows that for
 * every site, and runs the same request once the person agrees. A request that waits for a second
 * person keeps its key, so finishing it after the approval is the same command. */
export function CloseSitesDialog({ sites, onClose, onChanged }: { sites: SiteToClose[]; onClose: () => void; onChanged: () => void }) {
  const { t } = useTranslation();
  const ids = sites.map((site) => site.id);
  const signature = [...ids].sort().join(",");
  const [command] = useState(() => new RevocationCommand());
  const [preview, setPreview] = useState<IdentityCloseResult | null>(null);
  const [done, setDone] = useState<IdentityCloseResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [approval, setApproval] = useState<RevocationApproval | null>(null);
  const [approvalChanged, setApprovalChanged] = useState(false);
  const lastApprovalId = useRef<string | null>(null);
  const [busy, setBusy] = useState(false);
  const confirmRef = useRef<HTMLButtonElement>(null);

  const loadPreview = useCallback(async () => {
    setError(null);
    try {
      setPreview(await api.closeIdentities({ identity_ids: signature.split(","), preview: true }, newIdempotencyKey()));
    } catch (err) {
      setError(apiProblemMessage(err, t("closeSites.previewFailed")));
    }
  }, [signature, t]);

  useEffect(() => {
    void loadPreview();
  }, [loadPreview]);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.closeIdentities({ identity_ids: ids }, command.keyFor(signature));
      command.renew();
      setApproval(null);
      setApprovalChanged(false);
      lastApprovalId.current = null;
      setDone(result);
      onChanged();
    } catch (err) {
      const waiting = revocationApproval(err);
      const changedReview = waiting && lastApprovalId.current !== null && lastApprovalId.current !== waiting.requestId;
      if (waiting) lastApprovalId.current = waiting.requestId;
      setApprovalChanged((changed) => Boolean(waiting && !waiting.closed && (changed || changedReview)));
      setApproval(waiting);
      setError(waiting ? null : apiProblemMessage(err, t("closeSites.failed")));
    } finally {
      setBusy(false);
    }
  }

  const shown = done ?? preview;
  const closable = (preview?.items ?? []).filter((item) => item.result === "would_close").length;
  const title = sites.length === 1 ? t("closeSites.titleOne", { name: sites[0].name }) : t("closeSites.titleMany", { count: sites.length });

  return (
    <Dialog
      open
      role="alertdialog"
      onClose={onClose}
      titleId="close-sites-title"
      descriptionId="close-sites-desc"
      initialFocusRef={confirmRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100dvh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-destructive/40 bg-card p-4 text-sm shadow-elevation2"
    >
      <h2 id="close-sites-title" className="text-title font-semibold text-destructive">
        {title}
      </h2>
      <p id="close-sites-desc" className="mt-1 text-muted-foreground">
        {done ? t("closeSites.doneIntro") : t("closeSites.intro")}
      </p>
      {!shown && !error && (
        <p role="status" className="mt-3 text-muted-foreground">
          {t("closeSites.loading")}
        </p>
      )}
      {!done && preview?.approval_required && closable > 0 && (
        <p className="mt-3 rounded-control border border-status-warning/30 bg-status-warning/5 p-3 text-status-warning">{t("closeSites.approvalFirst")}</p>
      )}
      {shown && (
        <ul className="mt-3 grid gap-3">
          {shown.items.map((item) => (
            <SiteResult key={item.identity_id} item={item} reviewed={!done} />
          ))}
        </ul>
      )}
      {error && (
        <p role="alert" className="mt-3 font-medium text-risk-critical">
          {error}
        </p>
      )}
      {error && !preview && (
        <Button type="button" size="sm" variant="outline" className="mt-2" onClick={() => void loadPreview()}>
          {t("closeSites.retry")}
        </Button>
      )}
      {!done && (
        <>
          {approvalChanged && (
            <p role="status" className="mt-3 text-status-warning">
              {t("closeSites.approval.changed")}
            </p>
          )}
          <RevocationApprovalWait
            command="closeSites"
            approval={approval}
            onAskAgain={() => {
              command.renew();
              setApproval(null);
              setApprovalChanged(false);
              lastApprovalId.current = null;
            }}
          />
        </>
      )}
      <div className="mt-4 flex flex-wrap gap-2">
        {!done && (
          <Button ref={confirmRef} type="button" size="sm" variant="destructive" loading={busy} disabled={closable === 0} onClick={() => void run()}>
            {approval && !approval.closed ? t("closeSites.finish") : t("closeSites.confirm", { count: closable })}
          </Button>
        )}
        <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onClose}>
          {done ? t("closeSites.close") : t("closeSites.cancel")}
        </Button>
      </div>
    </Dialog>
  );
}

function SiteResult({ item, reviewed }: { item: IdentityCloseItem; reviewed: boolean }) {
  const { t } = useTranslation();
  const showSteps = item.steps.length > 0 && (reviewed || item.result === "closed" || item.result === "failed");
  return (
    <li className="grid gap-2 rounded-control border border-border bg-muted/20 p-3">
      <p className="font-semibold">
        {item.name} <span className="font-normal text-muted-foreground">{t(resultKeys[item.result])}</span>
      </p>
      {item.detail && (
        <p className={item.result === "failed" || item.result === "cannot_close" ? "text-risk-critical" : "text-muted-foreground"}>{item.detail}</p>
      )}
      {showSteps && (
        <div>
          <p className="text-caption font-semibold">{reviewed ? t("closeSites.stepsWill") : t("closeSites.stepsDone")}</p>
          <ul className="mt-1 list-disc space-y-1 ps-5 text-muted-foreground">
            {item.steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ul>
        </div>
      )}
      {item.yours.length > 0 && (
        <div>
          <p className="text-caption font-semibold">{t("closeSites.yours")}</p>
          <ul className="mt-1 list-disc space-y-1 ps-5 text-muted-foreground">
            {item.yours.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ul>
        </div>
      )}
    </li>
  );
}
