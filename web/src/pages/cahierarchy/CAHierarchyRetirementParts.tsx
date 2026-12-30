import { RetirementApprovals } from "./RetirementApprovals";
import { CALastRevocationList, type OpenCeremonyReview } from "./CALastRevocationList";
import { CEREMONY_SERVER_FLOOR, ceremonyApprovalText } from "@/lib/rootCeremony";
import { useRuntimeOperationExecution } from "@/lib/capabilities";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useAuth } from "@/auth/AuthProvider";
import { OnlyOperatorOffer, SingleOperatorApproveAction, isSignedInPerson, useSingleOperatorMode } from "@/components/SingleOperatorApproval";
import { useEffect, useMemo, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { translateNow } from "@/i18n/I18nProvider";
import {
  api,
  ApiError,
  type CAAuthority,
  type CAKeyCeremony,
  type CACeremonyPlanPreview,
  type CACeremonyStartRequest,
  type Certificate,
  type RetirementChecklist,
  type CARetirementApproval,
} from "@/lib/api";
import { CACeremonyReviewDialog } from "./CAHierarchyCeremonyParts";
import { CAReprotectionPanel } from "./CAReprotectionPanel";

const releaseReasonFor = (
  certificate: Certificate,
): "revoked-unserved-host-custody-external-use-risk-accepted" | "expired-requester-custody-external-use-risk-accepted" =>
  certificate.status === "revoked" && certificate.key_origin === "host_agent"
    ? "revoked-unserved-host-custody-external-use-risk-accepted"
    : "expired-requester-custody-external-use-risk-accepted";

const retrySchema = z.object({
  reason: z.string().trim().min(8, translateNow("source.retirement.retry.reason.required.h4ret00020")).max(1024),
  confirmed: z.boolean().refine(Boolean, translateNow("source.retirement.retry.confirm.required.h4ret00021")),
});
type RetryFields = z.infer<typeof retrySchema>;

function RetryDeliveryForm({ checklist, onRecovered }: { checklist: RetirementChecklist; onRecovered: () => Promise<unknown> }) {
  const [submitError, setSubmitError] = useState<string | null>(null);
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<RetryFields>({
    resolver: zodResolver(retrySchema),
    defaultValues: { reason: "", confirmed: false },
  });
  const attempts = checklist.delivery_attempts ?? 0;
  const commandID = checklist.command_event_id ?? "";

  async function submit(values: RetryFields) {
    setSubmitError(null);
    try {
      await api.retryCAKeyRetirement(checklist.key_id, {
        command_event_id: commandID,
        expected_attempts: attempts,
        reason: values.reason,
        confirm_irreversible: true,
      });
      reset();
      await onRecovered();
    } catch (err) {
      setSubmitError(errorText(err, translateNow("source.retirement.retry.failed.h4ret00022")));
    }
  }

  return (
    <form className="grid gap-3 rounded-md border border-destructive/40 p-3" onSubmit={handleSubmit(submit)}>
      <h4 className="text-sm font-semibold">{translateNow("source.retirement.retry.heading.h4ret00017")}</h4>
      <p className="text-sm">{translateNow("source.retirement.retry.explanation.h4ret00018")}</p>
      <label className="grid gap-1 text-sm" htmlFor={`retirement-retry-reason-${checklist.key_id}`}>
        {translateNow("source.retirement.retry.reason.h4ret00019")}
        <textarea className="ui-input" id={`retirement-retry-reason-${checklist.key_id}`} maxLength={1024} {...register("reason")} />
      </label>
      {errors.reason && (
        <span className="text-sm text-destructive" role="alert">
          {errors.reason.message}
        </span>
      )}
      <label className="flex items-start gap-2 text-sm">
        <input type="checkbox" {...register("confirmed")} />
        <span>{translateNow("source.retirement.retry.confirm.h4ret00023")}</span>
      </label>
      {errors.confirmed && (
        <span className="text-sm text-destructive" role="alert">
          {errors.confirmed.message}
        </span>
      )}
      <Button type="submit" variant="destructive" disabled={isSubmitting || !commandID || attempts < 1}>
        {translateNow("source.retirement.retry.action.h4ret00024")}
      </Button>
      {submitError && (
        <p className="text-sm text-destructive" role="alert">
          {submitError}
        </p>
      )}
    </form>
  );
}

// RetirementChecklistPanel explains why a CA key cannot be destroyed yet (H4).
//
// It explains the gate; it is not the gate. The refusal is enforced in the
// isolated signer, and the served guidance says so — an operator who believes
// this panel is the control will route around it, have the key destroyed by
// hand, and the evidence chain the whole feature exists to produce never gets
// written.
//
// An unlicensed deployment returns 501 rather than an empty list, so a failure
// to load renders NOTHING rather than a reassuring zero: "no outstanding
// dependents" is permission to destroy, and it must never appear because a
// request failed.
function RetirementChecklistPanel({ keyId, status, openCeremonyReview }: { keyId: string; status: string; openCeremonyReview: OpenCeremonyReview }) {
  const { user } = useAuth();
  const ceremonyApprovals = CEREMONY_SERVER_FLOOR;
  const [checklist, setChecklist] = useState<RetirementChecklist | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [requestError, setRequestError] = useState<string | null>(null);
  const [sending, setBusy] = useState(false);
  const [checkingEvidence, setCheckingEvidence] = useState(false);
  const busy = sending || checkingEvidence;
  const [finalEpoch, setFinalEpoch] = useState("1");
  const [confirmed, setConfirmed] = useState(false);
  const [approvals, setApprovals] = useState<CARetirementApproval[]>([]);
  const [editingApproval, setEditingApproval] = useState(false);
  const [approvalVersion, setApprovalVersion] = useState(0);
  const [commandKey, setCommandKey] = useState<string | null>(null);
  const statementAccess = useRuntimeOperationExecution("getCAKeyRetirementApprovalStatement");
  const retireAccess = useRuntimeOperationExecution("retireCAKey");
  function changeApprovals(next: CARetirementApproval[], editing: boolean) {
    setConfirmed(false);
    setApprovals(next);
    setEditingApproval(editing);
    setCommandKey(null);
    setRequestError(null);
  }
  function resetReview() {
    changeApprovals([], false);
    setApprovalVersion((version) => version + 1);
  }
  const [releaseCertificateID, setReleaseCertificateID] = useState("");
  const [releaseCertificate, setReleaseCertificate] = useState<Certificate | null>(null);
  const [releaseRiskAccepted, setReleaseRiskAccepted] = useState(false);
  const [releasePreview, setReleasePreview] = useState<CACeremonyPlanPreview | null>(null);
  const [releaseRequest, setReleaseRequest] = useState<CACeremonyStartRequest | null>(null);
  const [releaseCeremony, setReleaseCeremony] = useState<CAKeyCeremony | null>(null);
  const singleOperatorOn = useSingleOperatorMode(isSignedInPerson(releaseCeremony?.opener, user));
  const [releaseReceiptID, setReleaseReceiptID] = useState("");
  const [releaseBusy, setReleaseBusy] = useState(false);
  const [releaseError, setReleaseError] = useState<string | null>(null);

  const releasable = useMemo(() => (checklist?.outstanding ?? []).filter((dep) => dep.kind === "credential"), [checklist]);

  useEffect(() => {
    const id = releasable[0]?.ref ?? "";
    if (!id || (releaseCertificateID && releasable.some((dep) => dep.ref === releaseCertificateID))) return;
    setReleaseCertificateID(id);
  }, [releasable, releaseCertificateID]);

  useEffect(() => {
    let active = true;
    setReleaseCertificate(null);
    if (!releaseCertificateID) return;
    api
      .getCertificate(releaseCertificateID)
      .then((certificate) => {
        if (active) setReleaseCertificate(certificate);
      })
      .catch((err) => {
        if (active) setReleaseError(errorText(err, translateNow("caHierarchy.release.certificateLoadFailed")));
      });
    return () => {
      active = false;
    };
  }, [releaseCertificateID]);

  async function previewRelease() {
    if (!releaseCertificate || !releaseRiskAccepted || releaseCertificate.id !== releaseCertificateID) return;
    setReleaseBusy(true);
    setReleaseError(null);
    const request: CACeremonyStartRequest = {
      operation: "release_managed_ca_leaf",
      authority_id: keyId,
      dependent_id: releaseCertificateID,
      expected_certificate_sha256: releaseCertificate.fingerprint,
      reason: releaseReasonFor(releaseCertificate),
      risk_accepted: true,
      threshold: ceremonyApprovals,
    };
    try {
      const preview = await api.previewCACeremony(request);
      if (
        !preview.ready ||
        preview.release_review?.certificate_id !== releaseCertificateID ||
        preview.release_review.certificate_sha256 !== releaseCertificate.fingerprint
      ) {
        throw new Error(translateNow("caHierarchy.release.previewChanged"));
      }
      setReleaseRequest(request);
      setReleasePreview(preview);
    } catch (err) {
      setReleaseError(errorText(err, translateNow("caHierarchy.release.previewFailed")));
    } finally {
      setReleaseBusy(false);
    }
  }

  async function createReleaseCeremony() {
    if (!releaseRequest) return;
    setReleaseBusy(true);
    setReleaseError(null);
    try {
      setReleaseCeremony(await api.createCACeremony(releaseRequest));
      setReleasePreview(null);
    } catch (err) {
      setReleaseError(errorText(err, translateNow("caHierarchy.release.ceremonyFailed")));
    } finally {
      setReleaseBusy(false);
    }
  }

  async function refreshReleaseCeremony() {
    if (!releaseCeremony) return;
    setReleaseBusy(true);
    setReleaseError(null);
    try {
      setReleaseCeremony(await api.caCeremony(releaseCeremony.id));
    } catch (err) {
      setReleaseError(errorText(err, translateNow("caHierarchy.release.ceremonyReadFailed")));
    } finally {
      setReleaseBusy(false);
    }
  }

  async function approveReleaseCeremony(singleOperator = false) {
    if (!releaseCeremony) return;
    setReleaseBusy(true);
    setReleaseError(null);
    try {
      setReleaseCeremony(
        await (singleOperator ? api.approveCACeremony(releaseCeremony.id, { singleOperator: true }) : api.approveCACeremony(releaseCeremony.id)),
      );
    } catch (err) {
      setReleaseError(errorText(err, translateNow("caHierarchy.release.approvalFailed")));
    } finally {
      setReleaseBusy(false);
    }
  }

  async function activateRelease() {
    if (!releaseCeremony || !releaseCertificate || releaseCeremony.approvals < releaseCeremony.threshold) return;
    setReleaseBusy(true);
    setReleaseError(null);
    try {
      const receipt = await api.releaseCAKeyDependent(keyId, {
        certificate_id: releaseCertificate.id,
        expected_certificate_sha256: releaseCertificate.fingerprint,
        ceremony_id: releaseCeremony.id,
        reason: releaseReasonFor(releaseCertificate),
        risk_accepted: true,
      });
      setReleaseReceiptID(receipt.release_event_id);
      setReleaseCeremony(await api.caCeremony(releaseCeremony.id));
      await refresh();
    } catch (err) {
      setReleaseError(errorText(err, translateNow("caHierarchy.release.activationFailed")));
    } finally {
      setReleaseBusy(false);
    }
  }

  async function refresh() {
    resetReview();
    setCheckingEvidence(true);
    try {
      const next = await api.caRetirementChecklist(keyId);
      if (next.key_id !== keyId) throw new Error("Wrong key");
      setChecklist(next);
      if (Number.isSafeInteger(next.final_epoch) && (next.final_epoch ?? 0) > 0) setFinalEpoch(String(next.final_epoch));
      setLoadError(false);
      return next;
    } catch {
      setChecklist(null);
      setLoadError(true);
      return null;
    } finally {
      setCheckingEvidence(false);
    }
  }

  useEffect(() => {
    let active = true;
    setChecklist(null);
    setLoadError(false);
    setFinalEpoch("1");
    if (!keyId || typeof api.caRetirementChecklist !== "function") return;
    api
      .caRetirementChecklist(keyId)
      .then((res) => {
        if (active) {
          if (res.key_id !== keyId) throw new Error("Wrong key");
          setChecklist(res);
          if (Number.isSafeInteger(res.final_epoch) && (res.final_epoch ?? 0) > 0) setFinalEpoch(String(res.final_epoch));
          setLoadError(false);
        }
      })
      .catch(() => {
        if (active) {
          setChecklist(null);
          setLoadError(true);
        }
      });
    return () => {
      active = false;
    };
  }, [keyId]);

  async function requestRetirement() {
    const epoch = Number(finalEpoch);
    if (busy || !confirmed || !canRetire || !user?.subject || !user.tenant_id) return;
    if (approvals.some((item) => item.not_after <= Math.floor(Date.now() / 1000))) {
      setConfirmed(false);
      setRequestError(translateNow("retirementVotes.expired"));
      return;
    }
    const key = commandKey ?? newIdempotencyKey();
    setCommandKey(key);
    setConfirmed(false);
    setBusy(true);
    setRequestError(null);
    try {
      await api.retireCAKey(keyId, { final_epoch: epoch, confirm_irreversible: true, ...(approvals.length ? { approvals } : {}) }, key, {
        tenant_id: user.tenant_id,
        subject: user.subject,
      });
      await refresh();
    } catch (err) {
      setRequestError(errorText(err, translateNow("source.retirement.request.failed.h4ret00015")));
    } finally {
      setBusy(false);
    }
  }

  if (loadError) {
    return (
      <section aria-labelledby="retirement-heading" className="ui-panel space-y-3 p-comfortable">
        <h3 id="retirement-heading" className="text-title font-semibold">
          {translateNow("source.retirement.checklist.h4ret00001")}
        </h3>
        <p className="text-sm text-destructive" role="alert">
          {translateNow("source.retirement.unavailable.h4ret00014")}
        </p>
        <Button type="button" variant="outline" onClick={() => void refresh()}>
          {translateNow("source.retirement.refresh.h4ret00007")}
        </Button>
      </section>
    );
  }
  if (!checklist) return null;
  const epoch = Number(finalEpoch);
  const destroyed = checklist.retirement_status === "destroyed";
  const validEpoch = Number.isSafeInteger(epoch) && epoch > 0;
  const canRetire =
    !!user?.tenant_id &&
    !!user.subject &&
    retireAccess.runnable &&
    validEpoch &&
    !editingApproval &&
    !(checklist.recovery_action === "fresh_command" && checklist.blocked) &&
    (approvals.length === 0 || statementAccess.runnable);
  const recordHref = checklist.destruction_record ? `data:application/json;charset=utf-8,${encodeURIComponent(checklist.destruction_record)}` : "";
  return (
    <section aria-labelledby="retirement-heading" className="ui-panel space-y-3 p-comfortable">
      <h3 id="retirement-heading" className="text-title font-semibold">
        {translateNow("source.retirement.checklist.h4ret00001")}
      </h3>
      <p className="text-sm">
        {checklist.blocked
          ? translateNow("source.retirement.blocked.h4ret00002", { value1: String(checklist.outstanding?.length ?? 0) })
          : translateNow("source.retirement.clear.h4ret00003")}
      </p>
      {(checklist.outstanding?.length ?? 0) > 0 && (
        <ul className="space-y-1 text-sm">
          {(checklist.outstanding ?? []).map((dep) => (
            <li key={`${dep.kind}:${dep.ref}`} className="flex justify-between gap-3">
              <span className="font-mono text-xs">{dep.ref}</span>
              <span className="text-muted-foreground">{dep.kind}</span>
            </li>
          ))}
        </ul>
      )}
      {checklist.last_revocation_list && (
        <CALastRevocationList
          caId={keyId}
          list={checklist.last_revocation_list}
          status={status}
          keyDestroyed={destroyed}
          openCeremonyReview={openCeremonyReview}
          onPublished={() => void refresh()}
        />
      )}
      {releasable.length > 0 && !destroyed && <CAReprotectionPanel keyId={keyId} certificateIDs={releasable.map((dep) => dep.ref)} onRefresh={refresh} />}
      {releasable.length > 0 && !destroyed && (
        <section className="grid gap-3 rounded-md border p-3" aria-label={translateNow("caHierarchy.release.heading")}>
          <h4 className="font-semibold">{translateNow("caHierarchy.release.heading")}</h4>
          <p className="text-sm text-muted-foreground">{translateNow("caHierarchy.release.explanation")}</p>
          <label className="grid gap-1 text-sm">
            {translateNow("caHierarchy.release.certificate")}
            <select
              className="ui-input"
              value={releaseCertificateID}
              onChange={(event) => {
                setReleaseCertificateID(event.target.value);
                setReleaseCeremony(null);
                setReleasePreview(null);
                setReleaseRequest(null);
                setReleaseRiskAccepted(false);
              }}
            >
              {releasable.map((dep) => (
                <option key={dep.ref} value={dep.ref}>
                  {dep.ref}
                </option>
              ))}
            </select>
          </label>
          {releaseCertificate && (
            <dl className="grid gap-1 break-all text-xs sm:grid-cols-2">
              <dt>{translateNow("caHierarchy.release.subject")}</dt>
              <dd>{releaseCertificate.subject}</dd>
              <dt>{translateNow("caHierarchy.release.sha256")}</dt>
              <dd className="font-mono">{releaseCertificate.fingerprint}</dd>
              <dt>{translateNow("caHierarchy.release.expires")}</dt>
              <dd>{releaseCertificate.not_after ?? ""}</dd>
              <dt>{translateNow("caHierarchy.release.custody")}</dt>
              <dd>{releaseCertificate.key_origin ?? ""}</dd>
            </dl>
          )}
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" checked={releaseRiskAccepted} onChange={(event) => setReleaseRiskAccepted(event.target.checked)} />
            <span>{translateNow("caHierarchy.release.risk")}</span>
          </label>
          <Button
            type="button"
            variant="outline"
            disabled={releaseBusy || !releaseCertificate || !releaseRiskAccepted || !!releaseCeremony}
            onClick={() => void previewRelease()}
          >
            {translateNow("caHierarchy.release.review")}
          </Button>
          {releaseCeremony && (
            <div className="grid gap-2 text-sm">
              <p>
                {translateNow("caHierarchy.release.ceremony")}: <span className="font-mono">{releaseCeremony.id}</span> ·{" "}
                {ceremonyApprovalText(translateNow, releaseCeremony, "ratio")}
              </p>
              {releaseCeremony.release_review && (
                <dl className="grid gap-1 break-all text-xs sm:grid-cols-2">
                  <dt>{translateNow("caHierarchy.release.certificate")}</dt>
                  <dd className="font-mono">{releaseCeremony.release_review.certificate_id}</dd>
                  <dt>{translateNow("caHierarchy.release.sha256")}</dt>
                  <dd className="font-mono">{releaseCeremony.release_review.certificate_sha256}</dd>
                  <dt>{translateNow("caHierarchy.release.sourceEvent")}</dt>
                  <dd className="font-mono">
                    {releaseCeremony.release_review.source_event_id} · {releaseCeremony.release_review.source_sequence}
                  </dd>
                  <dt>{translateNow("caHierarchy.release.reason")}</dt>
                  <dd>{releaseCeremony.release_review.reason}</dd>
                  {releaseCeremony.release_review.revocation_event_id && (
                    <>
                      <dt>{translateNow("caHierarchy.release.revocationEvent")}</dt>
                      <dd className="font-mono">
                        {releaseCeremony.release_review.revocation_event_id} · {releaseCeremony.release_review.revocation_sequence}
                      </dd>
                    </>
                  )}
                </dl>
              )}
              <p>{translateNow("caHierarchy.release.distinctApprovers")}</p>
              <OnlyOperatorOffer wanted={isSignedInPerson(releaseCeremony.opener, user) && releaseCeremony.status === "pending"} />
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={releaseBusy || releaseCeremony.status !== "pending"}
                  onClick={() => void approveReleaseCeremony()}
                >
                  {translateNow("caHierarchy.release.approve")}
                </Button>
                {singleOperatorOn && isSignedInPerson(releaseCeremony.opener, user) && releaseCeremony.status === "pending" ? (
                  <SingleOperatorApproveAction busy={releaseBusy} onConfirm={() => approveReleaseCeremony(true)} />
                ) : null}
                <Button type="button" variant="outline" disabled={releaseBusy} onClick={() => void refreshReleaseCeremony()}>
                  {translateNow("caHierarchy.release.refresh")}
                </Button>
                <Button
                  type="button"
                  disabled={releaseBusy || releaseCeremony.status !== "pending" || releaseCeremony.approvals < releaseCeremony.threshold}
                  onClick={() => void activateRelease()}
                >
                  {translateNow("caHierarchy.release.activate")}
                </Button>
              </div>
            </div>
          )}
          {releaseError && (
            <p className="text-sm text-destructive" role="alert">
              {releaseError}
            </p>
          )}
        </section>
      )}
      {releaseReceiptID && (
        <p className="text-sm">
          {translateNow("caHierarchy.release.receipt")}: <span className="font-mono">{releaseReceiptID}</span>
        </p>
      )}
      {releasePreview && (
        <CACeremonyReviewDialog
          busy={releaseBusy}
          error={releaseError}
          preview={releasePreview}
          onClose={() => setReleasePreview(null)}
          onConfirm={() => void createReleaseCeremony()}
        />
      )}
      <dl className="grid gap-1 text-sm sm:grid-cols-2">
        <dt className="text-muted-foreground">{translateNow("source.retirement.status.h4ret00004")}</dt>
        <dd className="font-mono">{checklist.retirement_status || translateNow("source.retirement.not.requested.h4ret00005")}</dd>
        {checklist.command_event_id && (
          <>
            <dt className="text-muted-foreground">{translateNow("source.retirement.command.h4ret00025")}</dt>
            <dd className="break-all font-mono text-xs">{checklist.command_event_id}</dd>
          </>
        )}
        {checklist.delivery_status && (
          <>
            <dt className="text-muted-foreground">{translateNow("source.retirement.delivery.h4ret00026")}</dt>
            <dd className="font-mono">
              {checklist.delivery_status} ({checklist.delivery_attempts ?? 0})
            </dd>
          </>
        )}
      </dl>
      {checklist.recovery_action === "retry_delivery" && <RetryDeliveryForm checklist={checklist} onRecovered={refresh} />}
      {checklist.refusal_record && (
        <details className="text-sm">
          <summary>{translateNow("source.retirement.signed.refusal.h4ret00013")}</summary>
          <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all text-xs">{checklist.refusal_record}</pre>
        </details>
      )}
      {checklist.destruction_record && (
        <div className="space-y-2">
          <a className="text-sm font-medium text-brand-accent underline" download={`trstctl-ca-key-${keyId}-destruction-record.json`} href={recordHref}>
            {translateNow("source.retirement.download.record.h4ret00012")}
          </a>
          <details className="text-sm">
            <summary>{translateNow("source.retirement.record.preview.h4ret00016")}</summary>
            <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all text-xs">{checklist.destruction_record}</pre>
          </details>
        </div>
      )}
      {!destroyed && (checklist.retirement_status !== "pending" || checklist.recovery_action === "fresh_command") && (
        <div className="grid gap-3 rounded-md border border-destructive/40 p-3">
          {checklist.recovery_action === "fresh_command" && <p className="text-sm">{translateNow("caHierarchy.retirement.freshCommandExplanation")}</p>}
          <label className="grid gap-1 text-sm" htmlFor={`retirement-final-epoch-${keyId}`}>
            {translateNow("source.retirement.final.epoch.h4ret00006")}
            <input
              className="ui-input"
              id={`retirement-final-epoch-${keyId}`}
              min={1}
              disabled={busy}
              onChange={(event) => {
                resetReview();
                setFinalEpoch(event.target.value);
              }}
              type="number"
              value={finalEpoch}
            />
          </label>
          {user?.tenant_id && user.subject && statementAccess.runnable && validEpoch ? (
            <RetirementApprovals
              key={JSON.stringify([epoch, approvalVersion])}
              keyID={keyId}
              epoch={epoch}
              reviewer={{ tenant_id: user.tenant_id, subject: user.subject }}
              approvals={approvals}
              editing={editingApproval}
              busy={busy}
              writable={retireAccess.runnable}
              change={changeApprovals}
            />
          ) : null}
          {!retireAccess.runnable ? <p className="text-sm">{translateNow("retirementVotes.readonly")}</p> : null}
          <label className="flex items-start gap-2 text-sm">
            <input checked={confirmed} disabled={busy || !canRetire} onChange={(event) => setConfirmed(event.target.checked)} type="checkbox" />
            <span>{translateNow("source.retirement.confirm.h4ret00008")}</span>
          </label>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="destructive" disabled={busy || !confirmed || !canRetire} onClick={() => void requestRetirement()}>
              {checklist.recovery_action === "fresh_command"
                ? translateNow("caHierarchy.retirement.freshCommand")
                : translateNow("source.retirement.irreversible.action.h4ret00009")}
            </Button>
            <Button type="button" variant="outline" disabled={busy} onClick={() => void refresh()}>
              {translateNow("source.retirement.refresh.h4ret00007")}
            </Button>
          </div>
          {requestError && (
            <p className="text-sm text-destructive" role="alert">
              {requestError}
            </p>
          )}
        </div>
      )}
      <p className="text-caption text-muted-foreground">{checklist.guidance}</p>
    </section>
  );
}

export function RetirementWorkspace({ candidates, openCeremonyReview }: { candidates: CAAuthority[]; openCeremonyReview: OpenCeremonyReview }) {
  const { user } = useAuth();
  const [keyId, setKeyId] = useState(candidates[0]?.id ?? "");

  useEffect(() => {
    if (!candidates.some((candidate) => candidate.id === keyId)) {
      setKeyId(candidates[0]?.id ?? "");
    }
  }, [candidates, keyId]);

  if (!keyId || !candidates.some((candidate) => candidate.id === keyId)) return null;
  return (
    <div className="space-y-3">
      <label className="grid gap-1 text-sm" htmlFor="retirement-key-selector">
        {translateNow("source.retirement.checklist.h4ret00001")}
        <select className="ui-input" id="retirement-key-selector" onChange={(event) => setKeyId(event.target.value)} value={keyId}>
          {candidates.map((candidate) => (
            <option key={candidate.id} value={candidate.id}>
              {candidate.common_name} ({candidate.status})
            </option>
          ))}
        </select>
      </label>
      <RetirementChecklistPanel
        key={JSON.stringify([keyId, user?.tenant_id, user?.subject, user?.permissions])}
        keyId={keyId}
        status={candidates.find((candidate) => candidate.id === keyId)?.status ?? ""}
        openCeremonyReview={openCeremonyReview}
      />
    </div>
  );
}

function errorText(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    try {
      const problem = JSON.parse(err.body) as { detail?: string; title?: string };
      return problem.detail || problem.title || fallback;
    } catch {
      return err.body || fallback;
    }
  }
  return err instanceof Error ? err.message : fallback;
}
