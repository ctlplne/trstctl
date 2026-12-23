import { useState } from "react";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { ApiError } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { downloadText } from "@/lib/downloadText";
import { getCodeSigningRekorBundle } from "@/lib/heldActionsApi";
import { useLoad } from "@/lib/useLoad";

function Entry({ operationId, onClose }: { operationId: string; onClose: () => void }) {
  const { t, formatDateTime } = useTranslation();
  const entry = useLoad((signal) => getCodeSigningRekorBundle(operationId, signal), [operationId]);
  const missing = entry.error instanceof ApiError && entry.error.status === 404;
  const denied = entry.error instanceof ApiError && entry.error.status === 403;
  const bundle = entry.data;
  return (
    <Dialog open onClose={onClose} titleId="rekor-entry-title" descriptionId="rekor-entry-body">
      <h3 id="rekor-entry-title" className="text-title">
        {t("codesign.rekor.title")}
      </h3>
      <div id="rekor-entry-body" className="grid gap-3 text-sm">
        <p className="break-all font-mono text-xs">{operationId}</p>
        {entry.loading ? (
          <p role="status" className="text-muted-foreground">
            {t("codesign.rekor.loading")}
          </p>
        ) : missing ? (
          <p>{t("codesign.rekor.missing")}</p>
        ) : denied ? (
          <p>{t("codesign.rekor.denied")}</p>
        ) : entry.error ? (
          <ErrorState title={t("codesign.rekor.failed")}>{apiProblemMessage(entry.error, t("codesign.rekor.failed"))}</ErrorState>
        ) : bundle ? (
          <>
            <p className="text-muted-foreground">{t("codesign.rekor.explain")}</p>
            <dl className="grid gap-2">
              <div>
                <dt className="text-caption font-medium text-muted-foreground">{t("codesign.rekor.index")}</dt>
                <dd className="font-mono text-xs">{bundle.log_index}</dd>
              </div>
              <div>
                <dt className="text-caption font-medium text-muted-foreground">{t("codesign.rekor.uuid")}</dt>
                <dd className="break-all font-mono text-xs">{bundle.entry_uuid}</dd>
              </div>
              <div>
                <dt className="text-caption font-medium text-muted-foreground">{t("codesign.rekor.logId")}</dt>
                <dd className="break-all font-mono text-xs">{bundle.log_id}</dd>
              </div>
              <div>
                <dt className="text-caption font-medium text-muted-foreground">{t("codesign.rekor.integrated")}</dt>
                <dd>{formatDateTime(new Date(bundle.integrated_time * 1000).toISOString())}</dd>
              </div>
              <div>
                <dt className="text-caption font-medium text-muted-foreground">{t("codesign.rekor.recorded")}</dt>
                <dd>{formatDateTime(bundle.recorded_at)}</dd>
              </div>
            </dl>
          </>
        ) : null}
      </div>
      <div className="flex flex-wrap gap-2">
        {bundle ? (
          <Button type="button" onClick={() => downloadText(`${operationId}.sigstore-bundle.json`, bundle.cosign_bundle, "application/json")}>
            {t("codesign.rekor.download")}
          </Button>
        ) : null}
        <Button type="button" variant="outline" onClick={onClose}>
          {t("codesign.rekor.close")}
        </Button>
      </div>
    </Dialog>
  );
}

/** The transparency-log entry of one signing operation, and its bundle for download. */
export function CodeSigningRekorEntry({ operationId }: { operationId: string }) {
  const { t } = useTranslation();
  const canRead = useCan("certs:read");
  const [open, setOpen] = useState(false);
  if (!canRead) return <span className="text-caption text-muted-foreground">{t("codesign.rekor.needsPermission")}</span>;
  return (
    <>
      <Button type="button" size="sm" variant="outline" aria-label={t("codesign.rekor.openLabel", { id: operationId })} onClick={() => setOpen(true)}>
        {t("codesign.rekor.open")}
      </Button>
      {open ? <Entry operationId={operationId} onClose={() => setOpen(false)} /> : null}
    </>
  );
}
