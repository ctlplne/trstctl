import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Certificate, type Identity, type IdentityTransitionPreview } from "@/lib/api";
import { canRestartLifecycleApproval, lifecycleApproval, type LifecycleApproval } from "@/lib/lifecycleCommand";
import { certificateCanRenew, certificateIdentity } from "@/lib/certificatePresentation";

type Account = { tenant_id: string; subject: string };
type Row = {
  id: string;
  name: string;
  identity?: Identity;
  plan?: IdentityTransitionPreview;
  problem?: string;
  approval?: LifecycleApproval;
  queued?: boolean;
  closedRequestId?: string;
};

export function CertificateRenewalReview({
  ids,
  certificates,
  identities,
  account,
  onClose,
  onAccepted,
}: {
  ids: string[];
  certificates: Certificate[];
  identities: Identity[];
  account: Account;
  onClose: () => void;
  onAccepted: (identity: Identity) => void;
}) {
  const { t } = useTranslation();
  const [rows, setRows] = useState<Row[]>([]);
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | null>(null);
  const initial = useRef({ ids, certificates, identities, account, t });
  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    const scope = initial.current;
    async function load() {
      const next: Row[] = [];
      for (const id of scope.ids) {
        if (controller.signal.aborted) return;
        const cert = scope.certificates.find((item) => item.id === id);
        const identity = cert && certificateIdentity(cert, scope.identities);
        const row: Row = { id, name: cert?.subject || id, identity };
        if (!cert || !identity || !certificateCanRenew(cert, identity)) {
          row.problem = scope.t("certificates.selectedRenewalIneligible");
        } else {
          try {
            const plan = await api.previewSelectedRenewal(identity.id, id, scope.account, controller.signal);
            if (
              !plan.ready ||
              plan.identity_id !== identity.id ||
              plan.selected_renewal?.certificate_id !== id ||
              plan.selected_renewal.fingerprint !== cert.fingerprint
            ) {
              row.problem = plan.warnings?.join(" ") || scope.t("certificates.selectedRenewalChanged");
            } else row.plan = plan;
          } catch (err) {
            row.problem = err instanceof Error ? err.message : scope.t("certificates.selectedRenewalChanged");
          }
        }
        next.push(row);
      }
      if (!controller.signal.aborted) setRows(next);
    }
    void Promise.resolve().then(load);
    return () => controller.abort();
  }, []);

  async function apply() {
    const signal = request.current?.signal;
    if (!signal || signal.aborted || busy) return;
    setBusy(true);
    try {
      for (const row of rows) {
        if (signal.aborted) return;
        if (!row.plan || row.queued || !row.identity || (row.approval && canRestartLifecycleApproval(row.approval))) continue;
        try {
          const receipt = await api.applySelectedRenewal(row.plan, account, signal, row.closedRequestId);
          if (signal.aborted) return;
          onAccepted(receipt);
          setRows((current) => current.map((item) => (item.id === row.id ? { ...item, queued: true, problem: undefined, approval: undefined } : item)));
        } catch (err) {
          if (signal.aborted) return;
          const approval = lifecycleApproval(err) ?? undefined;
          const problem = err instanceof Error ? err.message : t("certificates.selectedRenewalChanged");
          setRows((current) => current.map((item) => (item.id === row.id ? { ...item, problem, approval } : item)));
        }
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  return (
    <Dialog open titleId="selected-renewal-title" onClose={onClose}>
      <h2 id="selected-renewal-title" className="text-title font-semibold">
        {t("certificates.selectedRenewalReview")}
      </h2>
      {rows.length === 0 && <p role="status">{t("certificates.selectedRenewalLoading")}</p>}
      <ul className="max-h-80 space-y-3 overflow-y-auto">
        {rows.map((row) => {
          const binding = row.plan?.selected_renewal;
          return (
            <li key={row.id} className="border-b py-2">
              <strong>{row.name}</strong>
              {binding && (
                <div className="break-all">
                  <div>{binding.fingerprint}</div>
                  <div>
                    {t("certificates.selectedRenewalRoute", {
                      issuer: binding.issuer_id,
                      target: binding.target_id || t("certificates.selectedRenewalNoTarget"),
                    })}
                  </div>
                  {binding.approval_required && <div>{t("certificates.selectedRenewalApproval")}</div>}
                </div>
              )}
              {row.problem && <p role="alert">{row.problem}</p>}
              {row.approval && (
                <Link to={`/approvals?status=pending&request=${encodeURIComponent(row.approval.requestId)}`}>
                  {t("certificates.selectedRenewalReviewRequest", { id: row.approval.requestId })}
                </Link>
              )}
              {row.approval && canRestartLifecycleApproval(row.approval) && (
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  onClick={() =>
                    setRows((current) =>
                      current.map((item) =>
                        item.id === row.id ? { ...item, closedRequestId: row.approval?.requestId, approval: undefined, problem: undefined } : item,
                      ),
                    )
                  }
                >
                  {t("identities.lifecycle.reviewNewRequest")}
                </Button>
              )}
              {row.queued && row.identity && (
                <Link to={`/identities?identity=${encodeURIComponent(row.identity.id)}`}>{t("certificates.selectedRenewalQueued")}</Link>
              )}
            </li>
          );
        })}
      </ul>
      <div className="mt-4 flex gap-2">
        <Button
          type="button"
          loading={busy}
          disabled={busy || !rows.some((row) => row.plan && !row.queued && !(row.approval && canRestartLifecycleApproval(row.approval)))}
          onClick={() => void apply()}
        >
          {t("certificates.selectedRenewalApply")}
        </Button>
        <Button type="button" variant="outline" onClick={onClose}>
          {t("source.close.7d9eb7acb1")}
        </Button>
      </div>
    </Dialog>
  );
}
