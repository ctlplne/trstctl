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
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { ADCSDecision, ADCSDecisionApproval, ADCSPendingRequests } from "@/lib/api-types.gen";
import { ApiError } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { executeADCSDecision, listADCSDecisions, requestADCSDecisionApproval } from "@/lib/heldActionsApi";
import { findOwnOpenApproval } from "@/lib/openApproval";
import { readOutcome } from "@/lib/readOutcome";
import type { StatusTone } from "@/lib/statusVocab";
import { useLoad } from "@/lib/useLoad";
import { useRetryKey } from "@/lib/useRetryKey";
import { who } from "@/lib/people";

type PendingRequest = ADCSPendingRequests["items"][number];
export type DecisionTarget = { authorityID: string; authorityName: string; caConfig: string; request: PendingRequest };

const statusName: Record<ADCSDecision["status"], MessageKey> = {
  queued: "adcsDecisions.status.queued",
  decided: "adcsDecisions.status.decided",
  failed: "adcsDecisions.status.failed",
};
const statusTone: Record<ADCSDecision["status"], StatusTone> = { queued: "operate", decided: "success", failed: "critical" };

/** What the CA answered to the decisions of one Windows CA, newest first. */
export function ADCSDecisionHistory({ authorityID, reloadToken }: { authorityID: string; reloadToken: number }) {
  const { t, formatDateTime } = useTranslation();
  const canRead = useCan("certs:read");
  const list = useLoad(canRead ? (signal) => listADCSDecisions(authorityID, signal) : null, [authorityID, canRead, reloadToken]);
  if (!canRead) return null;
  const outcome = readOutcome(list.error, canRead);
  const items = list.data?.items ?? [];
  return (
    <div className="mt-4">
      <h4 className="text-sm font-semibold">{t("adcsDecisions.historyHeading")}</h4>
      {outcome === "denied" ? (
        <p className="mt-1 text-muted-foreground">{t("adcsDecisions.readDenied")}</p>
      ) : outcome === "unavailable" ? (
        <p className="mt-1 text-muted-foreground">{t("adcsDecisions.unavailable")}</p>
      ) : outcome === "failed" ? (
        <div className="mt-1">
          <ErrorState title={t("adcsDecisions.loadFailed")}>{apiProblemMessage(list.error, t("adcsDecisions.loadFailed"))}</ErrorState>
        </div>
      ) : list.loading ? (
        <p role="status" className="mt-1 text-muted-foreground">
          {t("adcsDecisions.loading")}
        </p>
      ) : items.length === 0 ? (
        <p className="mt-1 text-muted-foreground">{t("adcsDecisions.none")}</p>
      ) : (
        <table className="ui-table mt-2" aria-label={t("adcsDecisions.historyLabel")}>
          <thead>
            <tr>
              <th scope="col">{t("adcsDecisions.col.request")}</th>
              <th scope="col">{t("adcsDecisions.col.decision")}</th>
              <th scope="col">{t("adcsDecisions.col.reason")}</th>
              <th scope="col">{t("adcsDecisions.col.state")}</th>
              <th scope="col">{t("adcsDecisions.col.answer")}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.id}>
                <td className="font-mono">{item.request_id}</td>
                <td>
                  {item.decision === "approve" ? t("adcsDecisions.approve") : t("adcsDecisions.deny")}
                  <span className="block text-2xs text-muted-foreground">
                    {t("adcsDecisions.by", { name: who(item.requested_by, item.requested_by_person), time: formatDateTime(item.queued_at) })}
                  </span>
                </td>
                <td>{item.reason}</td>
                <td>
                  <StatusBadge value={item.status} label={t(statusName[item.status])} tone={statusTone[item.status]} />
                </td>
                <td>
                  {item.status === "decided"
                    ? [item.disposition, item.serial ? t("adcsDecisions.serial", { serial: item.serial }) : ""].filter(Boolean).join(", ") || "-"
                    : item.status === "failed"
                      ? (item.failure ?? t("adcsDecisions.failedNoReason"))
                      : t("adcsDecisions.waitsForCA")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/** Decide one request a Windows CA holds. The change needs a second person:
 * the person asks, another reviewer approves on the Approvals page, and the
 * person then runs exactly what was approved. */
export function ADCSDecisionDialog({
  target,
  asked,
  onAsked,
  onClose,
  onDone,
}: {
  target: DecisionTarget | null;
  asked: ADCSDecisionApproval | null;
  onAsked: (approval: ADCSDecisionApproval | null) => void;
  onClose: () => void;
  onDone: (decision: ADCSDecision) => void;
}) {
  const { t } = useTranslation();
  const canDecide = useCan("certs:issue");
  const [decision, setDecision] = useState<"approve" | "deny">("approve");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [waiting, setWaiting] = useState(false);
  const askKey = useRetryKey();
  const runKey = useRetryKey();
  const { user } = useAuth();
  const [resumed, setResumed] = useState(false);
  const subject = user?.subject;
  const lookupAuthority = target?.authorityID;
  const lookupRequest = target?.request.request_id;
  const lookupCA = target?.caConfig ?? "";
  // The person's own open request for this exact CA request survives a reload:
  // the server keeps it, so it is found again instead of asked for again.
  useEffect(() => {
    if (asked || !canDecide || !subject || !lookupAuthority || lookupRequest === undefined) return;
    const controller = new AbortController();
    void findOwnOpenApproval(
      { requester: subject, kind: "adcs_request", actions: ["approve", "deny"], reference: `adcs-request:${lookupAuthority}:${lookupRequest}` },
      controller.signal,
    ).then((open) => {
      if (!open || controller.signal.aborted) return;
      onAsked({
        issuer_id: lookupAuthority,
        ca_config: lookupCA,
        request_id: lookupRequest,
        decision: open.action === "deny" ? "deny" : "approve",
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
  if (!target) return null;
  const { authorityID, request } = target;
  const names = [request.common_name, request.template].filter(Boolean).join(", ");

  async function ask() {
    const body = { decision, reason: reason.trim() };
    setBusy(true);
    setError(null);
    try {
      onAsked(await requestADCSDecisionApproval(authorityID, request.request_id, body, askKey.keyFor({ authorityID, id: request.request_id, ...body })));
      askKey.finish();
    } catch (err) {
      setError(apiProblemMessage(err, t("adcsDecisions.askFailed")));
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
      const done = await executeADCSDecision(authorityID, request.request_id, body, runKey.keyFor({ authorityID, id: request.request_id, ...body }));
      runKey.finish();
      onDone(done);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) setWaiting(true);
      else setError(apiProblemMessage(err, t("adcsDecisions.runFailed")));
    } finally {
      setBusy(false);
    }
  }

  const choice = asked?.decision ?? decision;
  return (
    <Dialog open onClose={() => !busy && onClose()} titleId="adcs-decide-heading" descriptionId="adcs-decide-body">
      <h3 id="adcs-decide-heading" className="text-title">
        {t("adcsDecisions.dialogTitle", { id: request.request_id })}
      </h3>
      <div id="adcs-decide-body" className="grid gap-3 text-sm">
        <dl className="grid gap-1">
          <div>
            <dt className="text-caption font-medium text-muted-foreground">{t("adcsDecisions.caLabel")}</dt>
            <dd>{target.authorityName}</dd>
          </div>
          <div>
            <dt className="text-caption font-medium text-muted-foreground">{t("adcsDecisions.requestLabel")}</dt>
            <dd>{names ? t("adcsDecisions.requestNamed", { id: request.request_id, names }) : request.request_id}</dd>
          </div>
        </dl>
        {!canDecide ? (
          <p className="text-muted-foreground">{t("adcsDecisions.needsPermission")}</p>
        ) : !asked ? (
          <>
            <p className="text-muted-foreground">{t("adcsDecisions.askExplain")}</p>
            <Field label={t("adcsDecisions.field.decision")}>
              {(control) => (
                <Select {...control} value={decision} onChange={(event) => setDecision(event.target.value === "deny" ? "deny" : "approve")}>
                  <option value="approve">{t("adcsDecisions.approve")}</option>
                  <option value="deny">{t("adcsDecisions.deny")}</option>
                </Select>
              )}
            </Field>
            <Field label={t("adcsDecisions.field.reason")} description={t("adcsDecisions.field.reasonHelp")} required>
              {(control) => <Input {...control} value={reason} maxLength={200} autoComplete="off" onChange={(event) => setReason(event.target.value)} />}
            </Field>
          </>
        ) : (
          <>
            <p>
              {choice === "approve"
                ? t("adcsDecisions.runApproveBody", { id: request.request_id, ca: target.authorityName })
                : t("adcsDecisions.runDenyBody", { id: request.request_id, ca: target.authorityName })}
            </p>
            <p className="text-muted-foreground">{t("adcsDecisions.reasonShown", { reason: asked.reason })}</p>
            {resumed ? <p className="text-muted-foreground">{t("approvalWait.resumed")}</p> : null}
            <ApprovalWaitNote
              status={asked.status}
              count={asked.approval_count}
              required={asked.required_approvals}
              expiresAt={asked.expires_at}
              who={t("approvalWait.whoIssue")}
            />
            {waiting ? <p role="status">{t("adcsDecisions.notApprovedYet")}</p> : null}
          </>
        )}
        {error ? <ErrorState title={asked ? t("adcsDecisions.runFailed") : t("adcsDecisions.askFailed")}>{error}</ErrorState> : null}
      </div>
      <div className="flex flex-wrap gap-2">
        {canDecide && !asked ? (
          <Button type="button" loading={busy} disabled={reason.trim() === ""} onClick={() => void ask()}>
            {t("adcsDecisions.ask")}
          </Button>
        ) : null}
        {canDecide && asked ? (
          <Button type="button" variant={choice === "deny" ? "destructive" : "default"} loading={busy} onClick={() => void run()}>
            {choice === "approve" ? t("adcsDecisions.runApprove", { id: request.request_id }) : t("adcsDecisions.runDeny", { id: request.request_id })}
          </Button>
        ) : null}
        {asked ? (
          <Button type="button" variant="outline" disabled={busy} onClick={() => onAsked(null)}>
            {t("adcsDecisions.startOver")}
          </Button>
        ) : null}
        <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
          {t("adcsDecisions.close")}
        </Button>
      </div>
    </Dialog>
  );
}
