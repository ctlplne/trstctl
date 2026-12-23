import { useEffect, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { ApprovalWaitNote } from "@/components/ApprovalWaitNote";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { MDMCheckIn, MDMCheckInApproval } from "@/lib/api-types.gen";
import { ApiError } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { executeMDMCheckIn, listMDMCheckIns, requestMDMCheckInApproval } from "@/lib/heldActionsApi";
import { findOwnOpenApproval } from "@/lib/openApproval";
import { readOutcome } from "@/lib/readOutcome";
import type { StatusTone } from "@/lib/statusVocab";
import { useLoad } from "@/lib/useLoad";
import { useRetryKey } from "@/lib/useRetryKey";

export type CheckInTarget = { mdm: "intune" | "jamf"; deviceId: string; deviceName: string };

const statusName: Record<MDMCheckIn["status"], MessageKey> = {
  queued: "mdm.checkIn.status.queued",
  checked_in: "mdm.checkIn.status.checkedIn",
  failed: "mdm.checkIn.status.failed",
};
const statusTone: Record<MDMCheckIn["status"], StatusTone> = { queued: "operate", checked_in: "success", failed: "critical" };

/** The check-ins asked of one MDM, newest first, with what the MDM answered. */
export function MDMCheckInHistory({ mdm, reloadToken }: { mdm: "intune" | "jamf"; reloadToken: number }) {
  const { t, formatDateTime } = useTranslation();
  const canRead = useCan("certs:read");
  const list = useLoad(canRead ? (signal) => listMDMCheckIns(mdm, signal) : null, [mdm, canRead, reloadToken]);
  if (!canRead) return null;
  const outcome = readOutcome(list.error, canRead);
  const items = list.data?.items ?? [];
  const provider = mdm === "jamf" ? t("mdm.checkIn.jamf") : t("mdm.checkIn.intune");
  return (
    <section aria-label={t("mdm.checkIn.historyFor", { mdm: provider })} className="grid gap-1 text-sm">
      <h3 className="font-semibold">{t("mdm.checkIn.historyFor", { mdm: provider })}</h3>
      {outcome === "denied" ? (
        <p className="text-muted-foreground">{t("mdm.checkIn.readDenied")}</p>
      ) : outcome === "unavailable" ? (
        <p className="text-muted-foreground">{t("mdm.checkIn.unavailable")}</p>
      ) : outcome === "failed" ? (
        <ErrorState title={t("mdm.checkIn.loadFailed")}>{apiProblemMessage(list.error, t("mdm.checkIn.loadFailed"))}</ErrorState>
      ) : list.loading ? (
        <p role="status" className="text-muted-foreground">
          {t("mdm.checkIn.loading")}
        </p>
      ) : items.length === 0 ? (
        <p className="text-muted-foreground">{t("mdm.checkIn.none")}</p>
      ) : (
        <table className="ui-table" aria-label={t("mdm.checkIn.tableLabel", { mdm: provider })}>
          <thead>
            <tr>
              <th scope="col">{t("mdm.checkIn.col.device")}</th>
              <th scope="col">{t("mdm.checkIn.col.reason")}</th>
              <th scope="col">{t("mdm.checkIn.col.asked")}</th>
              <th scope="col">{t("mdm.checkIn.col.state")}</th>
              <th scope="col">{t("mdm.checkIn.col.answer")}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id}>
                <td>{item.device_name || item.device_id}</td>
                <td>{item.reason}</td>
                <td>{t("mdm.checkIn.by", { name: item.requested_by, time: formatDateTime(item.queued_at) })}</td>
                <td>
                  <StatusBadge value={item.status} label={t(statusName[item.status])} tone={statusTone[item.status]} />
                </td>
                <td>
                  {item.status === "checked_in"
                    ? t("mdm.checkIn.answered", { time: formatDateTime(item.checked_in_at ?? item.queued_at) })
                    : item.status === "failed"
                      ? (item.failure ?? t("mdm.checkIn.failedNoReason"))
                      : t("mdm.checkIn.waitsForMDM")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

/** Asks one MDM to have one device check in now. The change needs a second person:
 * the person asks, another reviewer approves on the Approvals page, and the
 * person then runs exactly what was approved. */
export function MDMCheckInDialog({
  target,
  asked,
  onAsked,
  onClose,
  onDone,
}: {
  target: CheckInTarget;
  asked: MDMCheckInApproval | null;
  onAsked: (approval: MDMCheckInApproval | null) => void;
  onClose: () => void;
  onDone: (checkIn: MDMCheckIn) => void;
}) {
  const { t } = useTranslation();
  const canAsk = useCan("certs:write");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [waiting, setWaiting] = useState(false);
  const askKey = useRetryKey();
  const runKey = useRetryKey();
  const provider = target.mdm === "jamf" ? t("mdm.checkIn.jamf") : t("mdm.checkIn.intune");
  const { user } = useAuth();
  const [resumed, setResumed] = useState(false);
  const [unreadable, setUnreadable] = useState(false);
  const subject = user?.subject;
  const reasonKey = `trstctl:mdm-check-in-reason:${target.mdm}:${target.deviceId}`;
  // The person's own open request for this device survives a reload. Reading the
  // approval queue needs the permission to issue certificates; without it the
  // reason that was asked with is prefilled, and asking again with it continues
  // the same request because the server answers with the existing one.
  useEffect(() => {
    if (asked || !canAsk || !subject) return;
    const controller = new AbortController();
    void findOwnOpenApproval(
      { requester: subject, kind: "mdm_device", actions: ["check_in"], reference: `mdm-device:${target.mdm}:${target.deviceId}` },
      controller.signal,
    ).then((open) => {
      if (controller.signal.aborted) return;
      if (!open) {
        const kept = window.sessionStorage.getItem(reasonKey);
        if (kept) setReason(kept);
        setUnreadable(true);
        return;
      }
      onAsked({
        mdm: target.mdm,
        device_id: target.deviceId,
        device_name: target.deviceName,
        reason: open.reason ?? "",
        approval_request_id: open.id,
        approval_intent_digest: open.intent_digest,
        status: open.status,
        required_approvals: open.required_approvals,
        approval_count: open.approval_count,
        expires_at: open.expires_at,
      });
      setResumed(true);
    });
    return () => controller.abort();
    // Looked up once when the dialog opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function ask() {
    const body = { reason: reason.trim() };
    setBusy(true);
    setError(null);
    try {
      onAsked(await requestMDMCheckInApproval(target.mdm, target.deviceId, body, askKey.keyFor({ ...target, ...body })));
      // Only the reason is kept, in this tab, so the same request can be asked for again.
      window.sessionStorage.setItem(reasonKey, body.reason);
      askKey.finish();
    } catch (err) {
      setError(apiProblemMessage(err, t("mdm.checkIn.askFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function run() {
    if (!asked) return;
    const body = { approval_request_id: asked.approval_request_id, approval_intent_digest: asked.approval_intent_digest };
    setBusy(true);
    setError(null);
    setWaiting(false);
    try {
      const done = await executeMDMCheckIn(target.mdm, target.deviceId, body, runKey.keyFor({ ...target, ...body }));
      runKey.finish();
      window.sessionStorage.removeItem(reasonKey);
      onDone(done);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) setWaiting(true);
      else setError(apiProblemMessage(err, t("mdm.checkIn.runFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onClose={() => !busy && onClose()} titleId="mdm-checkin-title" descriptionId="mdm-checkin-body">
      <h3 id="mdm-checkin-title" className="text-title">
        {t("mdm.checkIn.dialogTitle", { name: target.deviceName })}
      </h3>
      <div id="mdm-checkin-body" className="grid gap-3 text-sm">
        <p>{t("mdm.checkIn.explain", { name: target.deviceName, mdm: provider })}</p>
        {!canAsk ? (
          <p className="text-muted-foreground">{t("mdm.checkIn.needsPermission")}</p>
        ) : !asked ? (
          <>
            <p className="text-muted-foreground">{t("mdm.checkIn.askExplain")}</p>
            {unreadable ? <p className="text-muted-foreground">{t("mdm.checkIn.sameReason")}</p> : null}
            <Field label={t("mdm.checkIn.field.reason")} description={t("mdm.checkIn.field.reasonHelp")} required>
              {(control) => <Input {...control} value={reason} maxLength={200} autoComplete="off" onChange={(event) => setReason(event.target.value)} />}
            </Field>
          </>
        ) : (
          <>
            <p className="text-muted-foreground">{t("mdm.checkIn.reasonShown", { reason: asked.reason })}</p>
            {resumed ? <p className="text-muted-foreground">{t("approvalWait.resumed")}</p> : null}
            <ApprovalWaitNote
              status={asked.status}
              count={asked.approval_count}
              required={asked.required_approvals}
              expiresAt={asked.expires_at}
              who={t("approvalWait.whoIssue")}
            />
            {waiting ? <p role="status">{t("mdm.checkIn.notApprovedYet")}</p> : null}
          </>
        )}
        {error ? <ErrorState title={asked ? t("mdm.checkIn.runFailed") : t("mdm.checkIn.askFailed")}>{error}</ErrorState> : null}
      </div>
      <div className="flex flex-wrap gap-2">
        {canAsk && !asked ? (
          <Button type="button" loading={busy} disabled={reason.trim() === ""} onClick={() => void ask()}>
            {t("mdm.checkIn.ask")}
          </Button>
        ) : null}
        {canAsk && asked ? (
          <Button type="button" loading={busy} onClick={() => void run()}>
            {t("mdm.checkIn.run", { name: target.deviceName })}
          </Button>
        ) : null}
        {asked ? (
          <Button type="button" variant="outline" disabled={busy} onClick={() => onAsked(null)}>
            {t("mdm.checkIn.startOver")}
          </Button>
        ) : null}
        <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
          {t("mdm.checkIn.close")}
        </Button>
      </div>
    </Dialog>
  );
}
