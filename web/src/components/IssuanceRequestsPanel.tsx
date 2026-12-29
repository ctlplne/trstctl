import { OwnerName } from "@/components/OwnerName";
import { useState, type FormEvent } from "react";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { Link } from "react-router-dom";
import { CredentialChip } from "@/components/CredentialChip";
import { VaultRecovery } from "@/components/issuance/VaultRecovery";
import { CertificateReview } from "@/components/issuance/CertificateReview";
import { Card } from "@/components/ui/card";
import { issuanceRequestRecovery, type IssuanceRequestRecovery } from "@/lib/issuanceRequestRecovery";
import { api, type IssuanceRequest, type IssuanceRequestList } from "@/lib/api";
import { fulfillApprovedRequest } from "@/lib/fulfillIssuance";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { optionalApiCall } from "@/lib/optionalApi";
import { hasPermission } from "@/lib/access";
import { apiProblemMessage } from "@/lib/apiProblem";
import { approvalRequestsQueryKey } from "@/lib/approvalQueue";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { Button } from "@/components/ui/button";
import { TicketIntakeSchedulesPanel } from "@/components/issuance/TicketIntakeSchedulesPanel";
import { externalSigningGuidance, vaultSigningGuidance } from "@/lib/vaultSigning";
import { who } from "@/lib/people";

export function readIssuanceRequests(): Promise<IssuanceRequestList> {
  return optionalApiCall<IssuanceRequestList>("issuanceRequests", { items: [], open: 0, total: 0, guidance: "" });
}

// IssuanceRequestsPanel shows the request queue with its real lifecycle (I3).
//
// Every state is rendered by name rather than folded into open/closed. That is
// the point of the object: a DENIAL is somebody's decision with a reason, an
// EXPIRY is the absence of one, and a requester needs to tell those apart to
// know whether re-asking is reasonable. An "approved" row is still shown as
// outstanding work, because approval is a decision and issuance is an outcome —
// a request approved but never minted would otherwise vanish from every queue.
export interface IssuanceRequestsPanelProps {
  scope?: "signing" | "history";
  onReviewOwn?: (request: IssuanceRequest) => void;
  currentPrincipal?: { subject?: string; email?: string; permissions?: string[] } | null;
}

export const issuanceRequestsQueryKey = ["issuance-requests"] as const;

export function signingNeedsAttention(item: IssuanceRequest) {
  // An approved request that nobody has issued yet needs the signing step as
  // much as a failed one does. Hiding it in history left operators with an
  // approval and no certificate.
  return (
    item.status === "approved" &&
    (!item.issuance_status ||
      item.issuance_status === "issued" ||
      item.issuance_status === "issuance_failed" ||
      item.issuance_status === "issuance_unconfirmed" ||
      (item.issuance_status === "issuing" && Boolean(item.issuance_failure_code)))
  );
}

export function IssuanceRequestsPanel({ currentPrincipal, onReviewOwn, scope }: IssuanceRequestsPanelProps = {}) {
  const { formatDateTime } = useTranslation();
  const queryClient = useQueryClient();
  const requests = useApiQuery(issuanceRequestsQueryKey, readIssuanceRequests);
  const [busyRequestID, setBusyRequestID] = useState<string | null>(null);
  const [denyRequestID, setDenyRequestID] = useState<string | null>(null);
  const [denyReason, setDenyReason] = useState("");
  const [decisionNotice, setDecisionNotice] = useState<string | null>(null);
  const [decisionError, setDecisionError] = useState<string | null>(null);
  const [recovery, setRecovery] = useState<Record<string, IssuanceRequestRecovery>>({});
  const canDecideRequests = hasPermission(currentPrincipal, "certs:issue");
  const canRequestCertificates = hasPermission(currentPrincipal, "certs:request");
  const canRemoveIntake = hasPermission(currentPrincipal, "certs:write");
  const canConfigureIntake = canRemoveIntake && hasPermission(currentPrincipal, "secrets:read");
  const canFulfillRequests = canDecideRequests && hasPermission(currentPrincipal, "identities:write");
  const signing = scope === "signing";
  const headingId = signing ? "signing-requests-heading" : "issuance-requests-heading";
  const rows = requests.data?.items ?? [];
  // Filter the server page before truncating history. A more recent completed
  // request must never push an unresolved signature out of the visible list.
  const items = scope ? rows.filter((item) => signingNeedsAttention(item) === signing) : rows;
  const more = useShowMore(items, 25);
  function retainDecision(updated: IssuanceRequest) {
    queryClient.setQueryData<IssuanceRequestList>(issuanceRequestsQueryKey, (current) => {
      if (!current) return current;
      const before = current.items.find((item) => item.id === updated.id);
      const items = current.items.map((item) => (item.id === updated.id ? updated : item));
      // The server counted every request; keep that count and move it by this decision.
      const moved = (updated.status === "requested" ? 1 : 0) - (before?.status === "requested" ? 1 : 0);
      return { ...current, items, open: Math.max(0, current.open + moved) };
    });
  }

  async function approve(item: IssuanceRequest) {
    setBusyRequestID(item.id);
    setDecisionError(null);
    setDecisionNotice(null);
    try {
      retainDecision(await api.approveIssuanceRequest(item.id));
      setDecisionNotice(translateNow("source.issuance.requests.approvalrecorded.i3req00015", { value1: item.subject }));
    } catch (err) {
      setDecisionError(apiProblemMessage(err, translateNow("source.issuance.requests.approvalfailed.i3req00018")));
    } finally {
      setBusyRequestID(null);
    }
  }

  async function deny(event: FormEvent<HTMLFormElement>, item: IssuanceRequest) {
    event.preventDefault();
    setBusyRequestID(item.id);
    setDecisionError(null);
    setDecisionNotice(null);
    try {
      retainDecision(await api.denyIssuanceRequest(item.id, denyReason.trim()));
      setDecisionNotice(translateNow("source.issuance.requests.denialrecorded.i3req00016", { value1: item.subject }));
      setDenyRequestID(null);
      setDenyReason("");
    } catch (err) {
      setDecisionError(apiProblemMessage(err, translateNow("source.issuance.requests.denialfailed.i3req00019")));
    } finally {
      setBusyRequestID(null);
    }
  }

  async function withdraw(item: IssuanceRequest) {
    setBusyRequestID(item.id);
    setDecisionError(null);
    setDecisionNotice(null);
    try {
      retainDecision(await api.cancelIssuanceRequest(item.id));
      setDecisionNotice(translateNow("source.issuance.requests.withdrawalrecorded.i3req00017", { value1: item.subject }));
    } catch (err) {
      setDecisionError(apiProblemMessage(err, translateNow("source.issuance.requests.withdrawalfailed.i3req00020")));
    } finally {
      setBusyRequestID(null);
    }
  }

  async function fulfill(item: IssuanceRequest) {
    setBusyRequestID(item.id);
    setDecisionError(null);
    setDecisionNotice(null);
    try {
      if (item.issuance_status === "issued") {
        retainDecision(await api.completeIssuanceRequest(item.id));
        setDecisionNotice(translateNow("source.issuance.requests.issued.i3req00023", { value1: item.subject }));
        return;
      }
      const completed = await fulfillApprovedRequest(item);
      retainDecision(completed);
      setRecovery((current) => {
        const next = { ...current };
        delete next[`${item.tenant_id}:${item.id}`];
        return next;
      });
      setDecisionNotice(translateNow("source.issuance.requests.issued.i3req00023", { value1: item.subject }));
    } catch (err) {
      setRecovery((current) => ({ ...current, [`${item.tenant_id}:${item.id}`]: issuanceRequestRecovery(err) }));
      setDecisionError(apiProblemMessage(err, translateNow("source.issuance.requests.issuefailed.i3req00024")));
      // The issuer worker can already have a receipt even when completion failed.
      void queryClient.invalidateQueries({ queryKey: issuanceRequestsQueryKey });
    } finally {
      setBusyRequestID(null);
      // An attempt can create an approval request or consume its authority.
      // Refresh that independent queue even if the issuance step was refused.
      void queryClient.invalidateQueries({ queryKey: approvalRequestsQueryKey });
    }
  }

  return (
    <Card aria-labelledby={headingId} className="space-y-3 p-comfortable">
      <h2 id={headingId} className="text-title font-semibold">
        {signing ? translateNow("issuance.signing.heading") : translateNow("source.issuance.requests.heading.i3req00001")}
      </h2>
      {signing ? <p className="text-sm text-muted-foreground">{translateNow("issuance.signing.intro")}</p> : null}
      {decisionNotice ? (
        <p role="status" className="text-sm text-status-success">
          {decisionNotice}
        </p>
      ) : null}
      {decisionError ? (
        <p role="alert" className="text-sm text-destructive">
          {decisionError}
        </p>
      ) : null}
      {requests.error ? (
        <p role="alert" className="text-sm text-destructive">
          {translateNow("request.signing.refreshError")}
        </p>
      ) : null}
      {!signing && <TicketIntakeSchedulesPanel canConfigure={canConfigureIntake} canRemove={canRemoveIntake} />}
      {items.length > 0 ? (
        <>
          {!signing && (
            <p className="text-sm">
              {translateNow("source.issuance.requests.counts.i3req00002", {
                value1: String(requests.data?.open ?? 0),
                value2: String(Math.max(requests.data?.total ?? 0, items.length)),
              })}
            </p>
          )}
          <ul className="space-y-2 text-sm">
            {more.visible.map((item, index) => {
              const ownRequest = requesterMatchesCurrentPrincipal(item.requester, currentPrincipal);
              const recoveryMode = recovery[`${item.tenant_id}:${item.id}`];
              const observed = item.status === "approved" && item.issuance_status;
              const signingDetail = externalSigningGuidance(item.issuance_failure_code);
              const offerReplacement =
                (recoveryMode === "replace" || (item.profile_inactive && !observed)) &&
                !signingDetail &&
                (!observed || observed === "issuance_failed") &&
                (item.status === "approved" || item.status === "cancelled");
              const canWithdraw = ownRequest && canRequestCertificates && (item.status === "requested" || item.status === "approved");
              return (
                <li key={item.id} {...more.itemProps(index)} className="min-w-0 border-b border-border pb-3 wrap-anywhere last:border-0">
                  <span className="font-mono text-xs">{item.subject}</span>{" "}
                  <span className="text-caption text-muted-foreground">
                    {item.status === "expired" ? (
                      translateNow("source.issuance.requests.expired.i3req00003")
                    ) : item.status === "approved" && awaitsIssueApprovals(item) ? (
                      <T k="governance.issue.progress" values={{ have: item.issue_approvals ?? 0, required: item.issue_approvals_required ?? 0 }} />
                    ) : (
                      item.status
                    )}
                  </span>
                  {item.issue_covered_by ? (
                    <p className="mt-1 text-caption text-muted-foreground">
                      {translateNow("approval.covered", {
                        who: item.issue_covered_by.decided_by,
                        when: formatDateTime(item.issue_covered_by.decided_at),
                      })}
                    </p>
                  ) : (item.status === "requested" || item.status === "approved") && awaitsIssueApprovals(item) ? (
                    <p className="mt-1 text-caption text-muted-foreground">
                      {item.status === "requested" && item.issue_approvals_required === 1 ? (
                        translateNow("approval.coversSigning")
                      ) : (
                        <T k="governance.issue.announce" values={{ required: item.issue_approvals_required ?? 0 }} />
                      )}
                    </p>
                  ) : null}
                  {observed && observed !== "issued" ? (
                    <div className="my-2 space-y-1 border-s-2 border-border ps-3">
                      <p className="text-sm">
                        {translateNow(
                          observed === "issuing"
                            ? "identities.application.state.issuing"
                            : observed === "issuance_failed"
                              ? "identities.application.state.failed"
                              : "identities.application.state.unconfirmed",
                        )}
                      </p>
                      {signingDetail ? <p className="text-sm font-medium">{signingDetail}</p> : null}
                      {item.issuance_failure_detail ? <p className="text-sm">{item.issuance_failure_detail}</p> : null}
                      {vaultSigningGuidance(item.issuance_failure_code) &&
                      item.issuer?.source === "external" &&
                      typeof item.vault_audit_reference === "string" &&
                      /^trstctl-v1-[0-9a-f]{64}$/.test(item.vault_audit_reference) ? (
                        <div className="space-y-1 text-sm">
                          <p>{translateNow("request.vault.reference")}</p>
                          <CredentialChip fullValue value={item.vault_audit_reference} label={translateNow("request.vault.auditLabel")} />
                          <p className="text-muted-foreground">{translateNow("request.vault.match")}</p>
                          {observed === "issuance_failed" &&
                          item.identity_id &&
                          currentPrincipal?.subject &&
                          canDecideRequests &&
                          hasPermission(currentPrincipal, "certs:read") ? (
                            <VaultRecovery
                              key={JSON.stringify([item.id, item.identity_id, item.tenant_id, currentPrincipal.subject, item.vault_audit_reference])}
                              item={item}
                              actor={currentPrincipal.subject}
                              identity={item.identity_id}
                              canSign={canFulfillRequests}
                              onAccepted={(signing) => {
                                setDecisionError(null);
                                setDecisionNotice(
                                  translateNow(signing ? "request.vault.signingRequested" : "request.vault.recoveryRequested", { subject: item.subject }),
                                );
                                void queryClient.invalidateQueries({ queryKey: issuanceRequestsQueryKey });
                                void queryClient.invalidateQueries({ queryKey: approvalRequestsQueryKey });
                              }}
                            />
                          ) : null}
                        </div>
                      ) : null}
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          className="h-auto min-h-8 max-w-full py-1 whitespace-normal wrap-anywhere"
                          disabled={requests.fetching}
                          onClick={() => requests.refetch()}
                        >
                          {translateNow("request.signing.check", { subject: item.subject })}
                        </Button>
                        {item.identity_id && hasPermission(currentPrincipal, "identities:read") ? (
                          <Link className="text-sm underline underline-offset-4" to={`/identities?identity=${encodeURIComponent(item.identity_id)}`}>
                            {translateNow("notifications.context.openIdentity")}
                          </Link>
                        ) : null}
                      </div>
                    </div>
                  ) : null}
                  <CertificateReview review={item} />
                  {item.certificate_id && hasPermission(currentPrincipal, "certs:read") ? (
                    <Link
                      className="mt-1 block text-sm font-medium underline underline-offset-4"
                      to={`/certificates?certificate=${encodeURIComponent(item.certificate_id)}`}
                    >
                      {translateNow("request.issued.openCertificate")}
                    </Link>
                  ) : null}
                  <span className="mt-1 block text-caption text-muted-foreground">
                    {item.decided_by
                      ? translateNow("source.issuance.requests.decidedby.i3req00004", {
                          value1: who(item.requester, item.requester_person),
                          value2: who(item.decided_by, item.decided_by_person),
                        })
                      : who(item.requester, item.requester_person)}
                  </span>
                  <span className="mt-1 block text-caption text-muted-foreground">
                    {translateNow("request.wizard.issuerLabel")}:{" "}
                    {item.issuer
                      ? translateNow("request.wizard.issuerSummary", { name: item.issuer.name, source: item.issuer.source, id: item.issuer.id })
                      : translateNow("request.wizard.issuerLegacy")}
                  </span>
                  <span className="mt-1 block text-caption text-muted-foreground">
                    {translateNow("ticket.intake.named.requestOwner")}:{" "}
                    {item.owner_id ? <OwnerName id={item.owner_id} /> : translateNow("ticket.intake.named.unassigned")}
                  </span>
                  {item.justification ? (
                    <span className="mt-1 block text-caption text-muted-foreground">
                      {translateNow("source.issuance.requests.purpose.i3req00005", { value1: item.justification })}
                    </span>
                  ) : null}
                  {item.decision_reason ? (
                    <span className="mt-1 block text-caption text-muted-foreground">
                      {translateNow("source.issuance.requests.decisionreason.i3req00006", { value1: item.decision_reason })}
                    </span>
                  ) : null}
                  {item.status === "requested" && ownRequest ? (
                    onReviewOwn && canDecideRequests ? (
                      <Button type="button" size="sm" variant="outline" onClick={() => onReviewOwn(item)}>
                        {translateNow("approvals.issuance.reviewOwn", { subject: item.subject })}
                      </Button>
                    ) : (
                      <p className="mt-2 text-caption text-muted-foreground">{translateNow("source.issuance.requests.selfapproval.i3req00007")}</p>
                    )
                  ) : null}
                  {item.status === "requested" && !ownRequest && canDecideRequests ? (
                    <div
                      className="mt-2 flex flex-wrap gap-2"
                      aria-label={translateNow("source.issuance.requests.decisiongroup.i3req00008", { value1: item.subject })}
                    >
                      <Button type="button" size="sm" disabled={busyRequestID === item.id || item.profile_inactive} onClick={() => void approve(item)}>
                        {translateNow("source.issuance.requests.approve.i3req00009", { value1: item.subject })}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={busyRequestID === item.id}
                        onClick={() => {
                          setDenyRequestID(item.id);
                          setDenyReason("");
                        }}
                      >
                        {translateNow("source.issuance.requests.deny.i3req00010", { value1: item.subject })}
                      </Button>
                    </div>
                  ) : null}
                  {item.status === "requested" && !ownRequest && currentPrincipal && !canDecideRequests ? (
                    <p className="mt-2 text-caption text-muted-foreground">{translateNow("source.issuance.requests.readonly.i3req00021")}</p>
                  ) : null}
                  {offerReplacement ? (
                    <div className="mt-2 space-y-2">
                      <p className="text-caption text-muted-foreground">{translateNow("request.recovery.replace")}</p>
                      {ownRequest && canRequestCertificates ? (
                        <Link className="text-sm font-medium underline underline-offset-4" to={`/request?from_request=${encodeURIComponent(item.id)}`}>
                          {translateNow("request.recovery.startNew", { subject: item.subject })}
                        </Link>
                      ) : (
                        <p className="text-caption text-muted-foreground">{translateNow("request.recovery.askRequester")}</p>
                      )}
                    </div>
                  ) : item.status === "approved" && canFulfillRequests && (!observed || observed === "issued") ? (
                    <div className="mt-2 space-y-2">
                      {!observed && recoveryMode ? (
                        <p className="text-caption text-muted-foreground">
                          {translateNow(recoveryMode === "repair" ? "request.recovery.repair" : "request.recovery.safe")}
                        </p>
                      ) : null}
                      <Button type="button" size="sm" disabled={busyRequestID === item.id} onClick={() => void fulfill(item)}>
                        {awaitsIssueApprovals(item)
                          ? translateNow("governance.issue.ask", { subject: item.subject })
                          : observed === "issued"
                            ? translateNow("request.signing.confirm", { subject: item.subject })
                            : recoveryMode === "repair"
                              ? translateNow("request.recovery.afterRepair", { subject: item.subject })
                              : recoveryMode === "retry"
                                ? translateNow("request.recovery.retry", { subject: item.subject })
                                : translateNow("source.issuance.requests.issue.i3req00022", { value1: item.subject })}
                      </Button>
                    </div>
                  ) : null}
                  {!observed && item.status === "approved" && currentPrincipal && !canFulfillRequests ? (
                    <p className="mt-2 text-caption text-muted-foreground">{translateNow("source.issuance.requests.awaitingissuance.i3req00025")}</p>
                  ) : null}
                  {item.status === "issued" && item.issued_by ? (
                    <p className="mt-2 text-caption text-muted-foreground">
                      {translateNow("source.issuance.requests.issuedevidence.i3req00026", { value1: who(item.issued_by, item.issued_by_person) })}
                    </p>
                  ) : null}
                  {denyRequestID === item.id ? (
                    <form
                      className="mt-2 grid max-w-xl gap-2"
                      aria-label={translateNow("source.issuance.requests.deny.i3req00010", { value1: item.subject })}
                      onSubmit={(event) => void deny(event, item)}
                    >
                      <label className="grid gap-1 text-caption font-medium">
                        {translateNow("source.issuance.requests.denyprompt.i3req00011")}
                        <input
                          className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-sm"
                          value={denyReason}
                          onChange={(event) => setDenyReason(event.target.value)}
                          required
                        />
                      </label>
                      <div className="flex flex-wrap gap-2">
                        <Button type="submit" size="sm" variant="destructive" disabled={busyRequestID === item.id || !denyReason.trim()}>
                          {translateNow("source.issuance.requests.recorddenial.i3req00012")}
                        </Button>
                        <Button type="button" size="sm" variant="ghost" onClick={() => setDenyRequestID(null)}>
                          {translateNow("source.issuance.requests.keepopen.i3req00013")}
                        </Button>
                      </div>
                    </form>
                  ) : null}
                  {canWithdraw ? (
                    <div className="mt-2">
                      <Button type="button" size="sm" variant="outline" disabled={busyRequestID === item.id} onClick={() => void withdraw(item)}>
                        {translateNow("source.issuance.requests.withdraw.i3req00014", { value1: item.subject })}
                      </Button>
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
          <ShowMore state={more} serverTotal={scope ? undefined : requests.data?.total} />
          <p className="text-caption text-muted-foreground">{requests.data?.guidance}</p>
        </>
      ) : null}
    </Card>
  );
}

/** Signing an approved request is its own decision here, and it does not have its approvals yet. */
function awaitsIssueApprovals(item: IssuanceRequest): boolean {
  return (item.issue_approvals ?? 0) < (item.issue_approvals_required ?? 0);
}

function T({ k, values }: { k: "governance.issue.progress" | "governance.issue.announce"; values: Record<string, number> }) {
  const { t } = useTranslation();
  return <>{t(k, values)}</>;
}

function requesterMatchesCurrentPrincipal(requester: string, principal?: IssuanceRequestsPanelProps["currentPrincipal"]): boolean {
  const normalizedRequester = requester.trim().toLowerCase();
  if (!normalizedRequester || !principal) return false;
  return [principal.subject, principal.email].some((candidate) => candidate?.trim().toLowerCase() === normalizedRequester);
}
