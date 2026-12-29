// SPDX-License-Identifier: BUSL-1.1

import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useHasAppQueryProvider, useQueryClient } from "@/lib/query";
import { translateNow } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";

const restoreNoticeQueryKey = ["restore-notice"] as const;
const restoreChecklistUrl = "https://docs.trstctl.com/disaster-recovery/#after-a-restore";

// After a restore from a backup, whatever happened after the backup is undone.
// Administrators see this notice until one of them confirms that they checked.
export function RestoreNoticeBanner() {
  const hasQueryProvider = useHasAppQueryProvider();
  if (!hasQueryProvider || typeof api.restoreNotice !== "function") return null;
  return <LiveRestoreNoticeBanner />;
}

function LiveRestoreNoticeBanner() {
  const canConfirm = useCan("access:write");
  const queryClient = useQueryClient();
  const notice = useApiQuery(restoreNoticeQueryKey, () => api.restoreNotice(), { enabled: canConfirm, live: { intervalMs: 300_000 } });
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  if (!canConfirm || !notice.data?.pending || !notice.data.cut_at) return null;

  const confirm = async () => {
    setBusy(true);
    setFailed(false);
    try {
      await api.acknowledgeRestoreNotice(newIdempotencyKey());
      void queryClient.invalidateQueries({ queryKey: restoreNoticeQueryKey });
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      role="region"
      aria-label={translateNow("restoreNotice.landmark")}
      data-testid="restore-notice-banner"
      className="flex flex-wrap items-center justify-center gap-3 border-b border-status-warning/40 bg-status-warning/10 px-4 py-2 text-sm text-foreground"
    >
      <span>{translateNow("restoreNotice.text", { cut: formatDateTime(notice.data.cut_at) })}</span>
      <a className="text-link underline" href={restoreChecklistUrl} target="_blank" rel="noopener noreferrer">
        {translateNow("restoreNotice.guide")}
      </a>
      <Link className="text-link underline" to="/certificates#take-back">
        {translateNow("restoreNotice.takeBack")}
      </Link>
      <Button type="button" size="sm" disabled={busy} onClick={() => void confirm()}>
        {translateNow("restoreNotice.confirm")}
      </Button>
      {failed ? (
        <span role="alert" className="text-risk-critical">
          {translateNow("restoreNotice.confirmFailed")}
        </span>
      ) : null}
    </div>
  );
}
