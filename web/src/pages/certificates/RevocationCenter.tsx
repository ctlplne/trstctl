import { useIdentityNames } from "@/components/identityNames";
import { RevokeCertificateInstead } from "@/pages/identities/RevokeCertificateInstead";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ShieldAlert } from "lucide-react";
import { graphNodeKindLabel } from "@/components/GraphView";
import {
  api,
  type BulkRevokeRequest,
  type Certificate,
  type CRLDistribution,
  type GraphImpact,
  type Identity,
  type IdentityTransitionPreview,
  type KeyCompromisePlan,
  type KeyCompromiseResult,
  type RevocationHealth,
} from "@/lib/api";
import { apiProblemContext } from "@/lib/apiProblem";
import { certificateLifecycleActive, certificateSerial } from "@/lib/certificatePresentation";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { QueuedCertificateRevocation } from "./QueuedCertificateRevocation";
import { StepShell, type CarouselStep } from "@/components/wizard/StepShell";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { graphNodeIdForIdentity, revocationReasons } from "@/lib/revocation";
import { LifecycleApprovalRecovery } from "@/components/LifecycleApprovalRecovery";
import { RevocationApprovalWait } from "@/components/RevocationApprovalWait";
import { RevocationCommand, revocationApproval, type RevocationApproval } from "@/lib/revocationApproval";
import { lifecycleApproval, lifecycleCommandKey, reviewedCommandKey, type LifecycleApproval } from "@/lib/lifecycleCommand";
import { useApiQuery } from "@/lib/query";
import { KeyCompromiseEffects } from "./KeyCompromiseEffects";
import { KeyCompromiseRecovery } from "./KeyCompromiseRecovery";
import { SigningKeyUse } from "@/pages/codesigning/CodeSigningCompromise";
import { RevocationProbeNow } from "./RevocationProbeNow";
import { RevocationRelayWaits } from "./RevocationRelayWaits";
import { EndpointHostReadinessPanel } from "@/pages/connectors/EndpointHostReadinessPanel";

type ReviewBase = {
  impact: GraphImpact | null;
  impactError: string | null;
  key: string;
};

type IdentityReview = ReviewBase & {
  kind: "identity";
  plan: IdentityTransitionPreview;
};

// Whether trstctl puts a new certificate in the place of a revoked one: it follows, nothing
// renews this one, the reason ends the service, or the reader may not see it.
type Replacement = "follows" | "none" | "ended" | "unknown";

type CertificateReview = ReviewBase & {
  certificate: Certificate;
  kind: "certificate";
  replacement: Replacement;
};

type CompromiseReview = ReviewBase & {
  kind: "compromise";
  plan: KeyCompromisePlan;
};

type ReviewState = CertificateReview | IdentityReview | CompromiseReview;
type CompletedState =
  | { certificate: Certificate; kind: "certificate"; notice?: string; queued?: boolean; issuerConfirmed?: boolean }
  | { identity: Identity; kind: "identity" }
  | { identity: Identity; result: KeyCompromiseResult; requestKey: string; kind: "compromise" };
type RevocationTarget =
  | { identity: Identity; key: string; kind: "identity"; name: string }
  | { certificate: Certificate; key: string; kind: "certificate"; name: string };

export interface RevocationCenterProps {
  certificates?: Certificate[];
  recordSearch?: {
    query: string;
    onChange: (value: string) => void;
    loading: boolean;
    failed: boolean;
    loadingMore: boolean;
    loadMore?: () => void;
    /** How many certificates the list shows now, and how many match in all (when the server said). */
    loaded: number;
    total?: number;
    /** Whether superseded and revoked records are offered too; by default only active ones are. */
    includeInactive: boolean;
    onIncludeInactiveChange: (value: boolean) => void;
  };
  distributions: CRLDistribution[];
  health: RevocationHealth | null;
  identities: Identity[];
  onCertificateRevoked?: (certificate: Certificate) => void;
  onRevoked?: (identity: Identity) => void;
  targetCertificateID?: string;
  targetIdentityID?: string;
}

const revocableIdentityStates = new Set(["issued", "deployed", "renewing", "renewal_failed"]);
function revocableCertificate(c: Certificate): boolean {
  return certificateLifecycleActive(c) || (c.status === "superseded" && (!c.lifecycle_status || c.lifecycle_status === "superseded"));
}

function certificateTargetKey(id: string): string {
  return `certificate:${id}`;
}

function certificateTargetName(certificate: Certificate): string {
  return certificate.sans?.[0]?.trim() || certificate.subject.trim() || certificate.id;
}

export function RevocationTime({ value }: { value?: string }) {
  const { t, formatDateTime } = useTranslation();
  const instant = value ? new Date(value) : null;
  if (!instant || !Number.isFinite(instant.getTime()) || instant.getUTCFullYear() <= 1) {
    return <span>{t("certificates.revocation.timeUnavailable")}</span>;
  }
  return (
    <time dateTime={value} title={value}>
      {formatDateTime(instant, undefined, { timeStyle: "long" })}
    </time>
  );
}

function reviewKey(targetKey: string, reason: string, hostTargetID: string): string {
  return `${targetKey}\u0000${reason}\u0000${hostTargetID}`;
}

function affectedCopy(impact: GraphImpact | null, error: string | null, t: (key: MessageKey, values?: Record<string, number | string>) => string): string {
  if (error) return t("certificates.revocation.impactUnknown", { error });
  if (!impact) return t("certificates.revocation.impactLoading");
  const count = impact.affected.filter((node) => node.kind === "resource").length;
  return t(count === 1 ? "certificates.revocation.impactOne" : "certificates.revocation.impactMany", { count });
}

const outlookWithSites: Record<Replacement, MessageKey> = {
  follows: "certificates.revocation.outlookRenews",
  none: "certificates.revocation.outlookNoRenewal",
  ended: "certificates.revocation.outlookEnded",
  unknown: "certificates.revocation.outlookSites",
};
const outlookWithoutSites: Record<Replacement, MessageKey> = {
  follows: "certificates.revocation.outlookNoSiteRenews",
  none: "certificates.revocation.outlookNoSiteNoRenewal",
  ended: "certificates.revocation.outlookNoSiteEnded",
  unknown: "certificates.revocation.outlookNoSite",
};

// What the sites do after a certificate is revoked: they serve it until a new one is
// installed, and a new one starts by itself only when something renews this certificate.
function certificateOutlookCopy(
  replacement: Replacement,
  impact: GraphImpact | null,
  t: (key: MessageKey, values?: Record<string, number | string>) => string,
): string {
  const sites = (impact?.affected ?? []).filter((node) => node.kind === "resource").map((node) => node.name || node.id);
  if (sites.length === 0) return t(outlookWithoutSites[replacement]);
  return t(outlookWithSites[replacement], { sites: sites.slice(0, 10).join(", ") + (sites.length > 10 ? "…" : "") });
}

// The server replaces a certificate that was revoked while a site serves it for a deployed
// identity, unless the reason says that the service has ended or is on hold.
async function readReplacement(certificate: Certificate, reason: BulkRevokeRequest["reason"]): Promise<Replacement> {
  if (reason === "cessationOfOperation" || reason === "certificateHold") return "ended";
  if (certificate.status !== "active") return "none";
  let found: Replacement = "none";
  for (const id of certificate.identity_ids ?? []) {
    try {
      if (["deployed", "renewing", "renewal_failed"].includes((await api.getIdentity(id)).status)) return "follows";
    } catch {
      found = "unknown";
    }
  }
  return found;
}

async function readImpact(nodeID: string, t: (key: MessageKey, values?: Record<string, number | string>) => string) {
  try {
    return { impact: await api.graphBlastRadius(nodeID), impactError: null };
  } catch (error) {
    return { impact: null, impactError: apiProblemContext(error, t("certificates.revocation.graphFailed")) };
  }
}

export function RevocationCenter({
  certificates = [],
  recordSearch,
  distributions,
  health,
  identities,
  onCertificateRevoked,
  onRevoked,
  targetCertificateID,
  targetIdentityID,
}: RevocationCenterProps) {
  const { t, formatDate } = useTranslation();
  const linkedFailedCopy = t("certificates.revocation.linkedFailed");
  const linkedMismatchCopy = t("certificates.revocation.linkedMismatch");
  const [linkedCertificate, setLinkedCertificate] = useState<Certificate | null>(null);
  const [linkedLoading, setLinkedLoading] = useState(Boolean(targetCertificateID));
  const [linkedError, setLinkedError] = useState<string | null>(null);
  const [step, setStep] = useState(0);
  const [targetKey, setTargetKey] = useState(() => (targetCertificateID ? certificateTargetKey(targetCertificateID) : (targetIdentityID ?? "")));
  const [reason, setReason] = useState<BulkRevokeRequest["reason"]>(targetIdentityID ? "keyCompromise" : "unspecified");
  const [hostTargetID, setHostTargetID] = useState("");
  const [review, setReview] = useState<ReviewState | null>(null);
  const [reviewLoading, setReviewLoading] = useState(false);
  const [reviewError, setReviewError] = useState<string | null>(null);
  const [confirmName, setConfirmName] = useState("");
  const [executeLoading, setExecuteLoading] = useState(false);
  const [executeError, setExecuteError] = useState<string | null>(null);
  const [approvalNotice, setApprovalNotice] = useState<LifecycleApproval | null>(null);
  const [certificateCommand] = useState(() => new RevocationCommand());
  const [certificateApproval, setCertificateApproval] = useState<RevocationApproval | null>(null);
  const [approvalRestart, setApprovalRestart] = useState<{ fingerprint: string; requestId: string } | null>(null);
  const [completed, setCompleted] = useState<CompletedState | null>(null);

  useEffect(() => {
    setStep(0);
    setReview(null);
    setReviewError(null);
    setConfirmName("");
    setExecuteError(null);
    setApprovalNotice(null);
    setCertificateApproval(null);
    setApprovalRestart(null);
    setCompleted(null);
    setLinkedCertificate(null);
    setLinkedError(null);
    if (!targetCertificateID) {
      setLinkedLoading(false);
      return;
    }
    setTargetKey(certificateTargetKey(targetCertificateID));
    setLinkedLoading(true);
    let cancelled = false;
    api
      .getCertificate(targetCertificateID)
      .then((certificate) => {
        if (cancelled) return;
        if (certificate.id !== targetCertificateID) {
          throw new Error(linkedMismatchCopy);
        }
        setLinkedCertificate(certificate);
      })
      .catch((error) => {
        if (!cancelled) setLinkedError(apiProblemContext(error, linkedFailedCopy));
      })
      .finally(() => {
        if (!cancelled) setLinkedLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [linkedFailedCopy, linkedMismatchCopy, targetCertificateID]);

  const nameOf = useIdentityNames(identities);
  const searchingRecords = Boolean(recordSearch?.query.trim());
  const eligibleIdentities = useMemo(
    () =>
      searchingRecords
        ? []
        : identities
            .filter((identity) => identity.kind === "x509_certificate" && revocableIdentityStates.has(identity.status))
            .sort((left, right) => left.name.localeCompare(right.name)),
    [identities, searchingRecords],
  );
  const certificateRecords = useMemo(() => {
    // Only certificates that trstctl issued can be revoked here; a certificate that was only found has no issuer to ask.
    const records = new Map(certificates.filter((certificate) => certificate.issued_by_trstctl !== false).map((certificate) => [certificate.id, certificate]));
    if (linkedCertificate) records.set(linkedCertificate.id, linkedCertificate);
    return Array.from(records.values()).sort((left, right) => certificateTargetName(left).localeCompare(certificateTargetName(right)));
  }, [certificates, linkedCertificate]);
  const targets = useMemo<RevocationTarget[]>(
    () => [
      ...eligibleIdentities.map((identity) => ({ identity, key: identity.id, kind: "identity" as const, name: identity.name })),
      ...certificateRecords.map((certificate) => ({
        certificate,
        key: certificateTargetKey(certificate.id),
        kind: "certificate" as const,
        name: certificateTargetName(certificate),
      })),
    ],
    [certificateRecords, eligibleIdentities],
  );
  const selected = targets.find((target) => target.key === targetKey) ?? null;
  const boundHostTargetID =
    selected?.kind === "identity" && typeof selected.identity.attributes?.deployment_target_id === "string"
      ? selected.identity.attributes.deployment_target_id
      : "";
  const effectiveHostTargetID = hostTargetID || boundHostTargetID;
  const hostTargets = useApiQuery(["key-compromise-targets"], () => api.connectorTargets(), {
    enabled: selected?.kind === "identity" && reason === "keyCompromise",
    retry: false,
  });
  const channels = useApiQuery(["notification-channels"], () => api.notificationChannels(), {
    enabled: selected?.kind === "certificate",
    retry: false,
  });
  const selectedCanReview = selected?.kind === "identity" || (selected?.kind === "certificate" && revocableCertificate(selected.certificate));
  const currentKey = reviewKey(targetKey, reason, reason === "keyCompromise" ? effectiveHostTargetID : "");
  const reviewCurrent = review?.key === currentKey;
  const reviewReady = reviewCurrent && (review.kind === "certificate" || review.plan.ready);
  const freshEndpoints = health?.summary.fresh ?? 0;
  const endpointCount = health?.summary.endpoints ?? 0;
  const propagationCopy =
    health?.observed && endpointCount > 0
      ? freshEndpoints === endpointCount
        ? t(freshEndpoints === 1 ? "certificates.revocation.propagationFreshOne" : "certificates.revocation.propagationFreshMany", {
            count: freshEndpoints,
          })
        : t("certificates.revocation.propagationAttention", {
            count: endpointCount,
            fresh: freshEndpoints,
            attention: endpointCount - freshEndpoints,
          })
      : t("certificates.revocation.propagationUnknown");
  const crlCopy =
    distributions.length > 0
      ? t(distributions.length === 1 ? "certificates.revocation.crlPublishedOne" : "certificates.revocation.crlPublishedMany", {
          count: distributions.length,
        })
      : t("certificates.revocation.crlUnknown");

  const steps = useMemo<CarouselStep[]>(
    () => [
      {
        id: "configure",
        label: t("certificates.revocation.configureTitle"),
        description: t("certificates.revocation.configureDescription"),
        progressState: reviewCurrent ? "done" : "pending",
      },
      {
        id: "review",
        label: t("certificates.revocation.reviewTitle"),
        description: t("certificates.revocation.reviewDescription"),
        progressState: reviewCurrent ? "done" : "pending",
      },
      {
        id: "confirm",
        label: t("certificates.revocation.confirmTitle"),
        description: t("certificates.revocation.confirmDescription"),
        progressState: completed && completed.kind !== "compromise" && !(completed.kind === "certificate" && completed.queued) ? "done" : "pending",
      },
    ],
    [completed, reviewCurrent, t],
  );

  function invalidateReview() {
    setReview(null);
    setReviewError(null);
    setConfirmName("");
    setExecuteError(null);
    setCompleted(null);
  }

  async function loadReview() {
    if (!selected || !selectedCanReview) return;
    setReviewLoading(true);
    setReviewError(null);
    setExecuteError(null);
    setApprovalNotice(null);
    setCertificateApproval(null);
    try {
      if (selected.kind === "identity") {
        if (reason === "keyCompromise") {
          if (!effectiveHostTargetID) throw new Error(t("certificates.revocation.compromiseTargetRequired"));
          const plan = await api.previewKeyCompromise(selected.identity.id, effectiveHostTargetID);
          const nodeID = graphNodeIdForIdentity(selected.identity);
          const graph = nodeID ? await readImpact(nodeID, t) : { impact: null, impactError: t("certificates.revocation.graphBindingMissing") };
          setReview({ kind: "compromise", key: currentKey, plan, ...graph });
          setStep(1);
          return;
        }
        const plan = await api.previewIdentityTransition(selected.identity.id, "revoked", reason);
        const nodeID = graphNodeIdForIdentity(selected.identity);
        const graph = nodeID ? await readImpact(nodeID, t) : { impact: null, impactError: t("certificates.revocation.graphBindingMissing") };
        setReview({ kind: "identity", key: currentKey, plan, ...graph });
      } else {
        const certificate = await api.getCertificate(selected.certificate.id);
        if (certificate.id !== selected.certificate.id) throw new Error(t("certificates.revocation.linkedMismatch"));
        if (!revocableCertificate(certificate)) throw new Error(t("certificates.revocation.alreadyRevoked"));
        const [graph, replacement] = await Promise.all([readImpact(`cert:${certificate.id}`, t), readReplacement(certificate, reason)]);
        setLinkedCertificate(certificate);
        setReview({ kind: "certificate", key: currentKey, certificate, replacement, ...graph });
      }
      setStep(1);
    } catch (error) {
      setReview(null);
      setReviewError(apiProblemContext(error, t("certificates.revocation.previewFailed")));
    } finally {
      setReviewLoading(false);
    }
  }

  async function execute() {
    if (!selected || selected.name.length === 0 || !reviewCurrent || !reviewReady || confirmName.trim() !== selected.name) return;
    setExecuteLoading(true);
    setExecuteError(null);
    setApprovalNotice(null);
    setCertificateApproval(null);
    try {
      if (selected.kind === "identity" && review.kind === "compromise") {
        const plan = review.plan;
        const closedRequestId = approvalRestart?.fingerprint === plan.preview_fingerprint ? approvalRestart.requestId : undefined;
        const key = reviewedCommandKey("identity-compromise", plan.preview_fingerprint, closedRequestId);
        const result = await api.executeKeyCompromise(
          selected.identity.id,
          {
            target_id: plan.target.target_id,
            target_revision: plan.target.target_revision,
            target_name: plan.target.target_name,
            connector: plan.target.connector,
            identity_id: plan.identity_id,
            expected_fingerprint: plan.target.expected_fingerprint,
            required_agent_id: plan.target.required_agent_id,
            expected_version: plan.expected_version,
            preview_fingerprint: plan.preview_fingerprint,
          },
          key,
        );
        if (
          result.identity.status !== "revoked" ||
          result.revocation.destination !== "revocation.publish" ||
          !result.revocation.id ||
          result.containment.destination !== "endpoint.contain" ||
          result.containment.identity_id !== plan.identity_id ||
          result.containment.fingerprint !== plan.target.expected_fingerprint ||
          !result.containment.outbox_id
        ) {
          throw new Error(t("certificates.revocation.verifyFailed"));
        }
        setCompleted({ kind: "compromise", identity: result.identity, result, requestKey: key });
        onRevoked?.(result.identity);
      } else if (selected.kind === "identity" && review.kind === "identity") {
        const closedRequestId = approvalRestart?.fingerprint === review.plan.request_fingerprint ? approvalRestart.requestId : undefined;
        const updated = await api.transitionIdentity(
          selected.identity.id,
          "revoked",
          reason,
          undefined,
          lifecycleCommandKey(review.plan, closedRequestId),
          review.plan.expected_version,
        );
        if (updated.status !== "revoked") throw new Error(t("certificates.revocation.verifyFailed"));
        setCompleted({ kind: "identity", identity: updated });
        onRevoked?.(updated);
      } else if (selected.kind === "certificate" && review.kind === "certificate") {
        const current = await api.getCertificate(selected.certificate.id);
        if (
          current.id !== review.certificate.id ||
          current.fingerprint !== review.certificate.fingerprint ||
          current.subject !== review.certificate.subject ||
          current.status !== review.certificate.status ||
          !revocableCertificate(current)
        ) {
          throw new Error(t("certificates.revocation.reviewStale"));
        }
        const result = await api.bulkRevokeCertificates(
          { certificate_ids: [current.id], reason },
          certificateCommand.keyFor([current.id, current.fingerprint, reason].join("|")),
        );
        certificateCommand.renew();
        setCertificateApproval(null);
        const item = result.items.find((candidate) => candidate.id === current.id);
        if (item?.status === "queued") {
          setCompleted({ kind: "certificate", certificate: current, notice: item.notice, queued: true });
          return;
        }
        if (!item || (item.status !== "revoked" && !(item.status === "skipped" && item.error === "already revoked"))) {
          throw new Error(item?.error || t("certificates.revocation.certificateVerifyFailed"));
        }
        const verified = await api.getCertificate(current.id);
        if (verified.id !== current.id || verified.fingerprint !== current.fingerprint || verified.status !== "revoked") {
          throw new Error(t("certificates.revocation.certificateVerifyFailed"));
        }
        setLinkedCertificate(verified);
        setCompleted({ kind: "certificate", certificate: verified, notice: item.notice });
        onCertificateRevoked?.(verified);
      }
    } catch (error) {
      setApprovalNotice(lifecycleApproval(error));
      const certificateWait = revocationApproval(error);
      setCertificateApproval(certificateWait);
      setExecuteError(certificateWait ? "" : apiProblemContext(error, t("certificates.revocation.executeFailed")));
    } finally {
      setExecuteLoading(false);
    }
  }

  return (
    <section aria-labelledby="revocation-center-heading" className="grid gap-4">
      <header className="max-w-3xl">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-status-warning" aria-hidden="true" />
          <h2 id="revocation-center-heading" className="text-base font-semibold">
            {t("certificates.revocation.heading")}
          </h2>
        </div>
        {!completed && <p className="mt-1 text-sm text-muted-foreground">{t("certificates.revocation.description")}</p>}
        <div className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
          <p className="rounded-control border border-border bg-muted/30 px-3 py-2">{propagationCopy}</p>
          <p className="rounded-control border border-border bg-muted/30 px-3 py-2">{crlCopy}</p>
          <RevocationProbeNow />
        </div>
      </header>

      <RevocationRelayWaits />

      <KeyCompromiseRecovery />

      <StepShell
        currentIndex={step}
        steps={steps}
        progressLabel={t("certificates.revocation.progress")}
        onPrevious={step > 0 && !executeLoading && !completed ? () => setStep((current) => Math.max(0, current - 1)) : undefined}
        onNext={
          step === 0
            ? () => void loadReview()
            : step === 1 && reviewReady
              ? () => {
                  setConfirmName("");
                  setStep(2);
                }
              : undefined
        }
        nextDisabled={(step === 0 && (!selectedCanReview || linkedLoading || reviewLoading)) || (step === 1 && !reviewReady)}
        nextLabel={
          step === 0
            ? reviewLoading || linkedLoading
              ? t("certificates.revocation.reviewLoading")
              : t("certificates.revocation.reviewAction")
            : t("certificates.revocation.continueAction")
        }
      >
        {step === 0 && (
          <div className="grid max-w-2xl gap-4">
            {recordSearch && (
              <Field label={t("certificates.inventory.search")} description={t("certificates.revocation.searchHelp")} controlId="revocation-center-search">
                {(control) => (
                  <Input
                    {...control}
                    type="search"
                    value={recordSearch.query}
                    disabled={reviewLoading}
                    onChange={(event) => {
                      setTargetKey("");
                      setHostTargetID("");
                      invalidateReview();
                      recordSearch.onChange(event.target.value);
                    }}
                  />
                )}
              </Field>
            )}
            {recordSearch && (
              <label className="flex items-start gap-2 text-sm">
                <Checkbox
                  className="mt-0.5"
                  checked={recordSearch.includeInactive}
                  disabled={reviewLoading}
                  onChange={(event) => {
                    setTargetKey("");
                    setHostTargetID("");
                    invalidateReview();
                    recordSearch.onIncludeInactiveChange(event.target.checked);
                  }}
                />
                <span>{t("certificates.revocation.includeInactive")}</span>
              </label>
            )}
            <Field label={t("certificates.revocation.identityLabel")} controlId="revocation-center-identity">
              {(control) => (
                <Select
                  {...control}
                  value={targetKey}
                  onChange={(event) => {
                    setTargetKey(event.target.value);
                    setHostTargetID("");
                    invalidateReview();
                  }}
                >
                  <option value="">{t("certificates.revocation.identityPlaceholder")}</option>
                  {linkedLoading && targetCertificateID ? (
                    <option value={certificateTargetKey(targetCertificateID)}>{t("certificates.revocation.linkedLoading")}</option>
                  ) : null}
                  {certificateRecords.length > 0 ? (
                    <optgroup label={t("certificates.revocation.recordsGroup")}>
                      {certificateRecords.map((certificate) => (
                        <option key={certificate.id} value={certificateTargetKey(certificate.id)}>
                          {t(certificate.status === "active" ? "certificates.revocation.recordChoice" : "certificates.revocation.recordChoiceInactive", {
                            name: certificateTargetName(certificate),
                            server: certificate.deployment_location || t("certificates.revocation.recordSerial", { serial: certificate.serial ?? "-" }),
                            date: certificate.not_after ? formatDate(certificate.not_after) : "-",
                            status: certificate.status,
                          })}
                        </option>
                      ))}
                    </optgroup>
                  ) : null}
                  {eligibleIdentities.length > 0 ? (
                    <optgroup label={t("certificates.revocation.lifecycleGroup")}>
                      {eligibleIdentities.map((identity) => (
                        <option key={identity.id} value={identity.id}>
                          {nameOf(identity.id, identity.name)} · {identity.status}
                          {t("certificates.revocation.duplicateIdentitySuffix", { id: identity.id })}
                        </option>
                      ))}
                    </optgroup>
                  ) : null}
                </Select>
              )}
            </Field>
            {recordSearch && recordSearch.total !== undefined && !recordSearch.loading && (
              <p role="status" className="text-sm text-muted-foreground">
                {recordSearch.total > recordSearch.loaded
                  ? t("certificates.revocation.matchesOfTotal", { loaded: String(recordSearch.loaded), total: String(recordSearch.total) })
                  : t("certificates.revocation.matchesAll", { count: String(recordSearch.total) })}
              </p>
            )}
            {recordSearch?.loadMore && (
              <Button type="button" variant="outline" loading={recordSearch.loadingMore} disabled={reviewLoading} onClick={recordSearch.loadMore}>
                {t("source.load.next.page.d31b4bf690")}
              </Button>
            )}
            {selected?.kind === "identity" && reason === "keyCompromise" ? (
              <Field
                label={t("certificates.revocation.compromiseTarget")}
                description={t("certificates.revocation.compromiseTargetHelp")}
                controlId="revocation-center-host-target"
              >
                {(control) => (
                  <Select
                    {...control}
                    value={effectiveHostTargetID}
                    onChange={(event) => {
                      setHostTargetID(event.target.value);
                      invalidateReview();
                    }}
                  >
                    <option value="">{t("certificates.revocation.compromiseTargetRequired")}</option>
                    {boundHostTargetID && !hostTargets.data?.items.some((target) => target.id === boundHostTargetID) ? (
                      <option value={boundHostTargetID}>{boundHostTargetID}</option>
                    ) : null}
                    {hostTargets.data?.items.map((target) => (
                      <option key={target.id} value={target.id}>
                        {target.name} · {target.connector}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
            ) : null}
            {hostTargets.error && selected?.kind === "identity" && reason === "keyCompromise" ? <p role="alert">{hostTargets.error}</p> : null}
            <Field label={t("certificates.revocation.reasonLabel")} description={t("certificates.revocation.reasonHelp")} controlId="revocation-center-reason">
              {(control) => (
                <Select
                  {...control}
                  value={reason}
                  onChange={(event) => {
                    setReason(event.target.value as BulkRevokeRequest["reason"]);
                    invalidateReview();
                  }}
                >
                  {revocationReasons.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            {recordSearch?.loading && <p role="status">{t("source.loading.certificates.3ed54a94d8")}</p>}
            {!linkedLoading && !recordSearch?.loading && !recordSearch?.failed && targets.length === 0 && !linkedError ? (
              <p role={searchingRecords ? "status" : undefined} className="rounded-control border border-border bg-muted/30 p-3 text-sm text-muted-foreground">
                {t(searchingRecords ? "certificates.revocation.noMatches" : "certificates.revocation.empty")}
              </p>
            ) : null}
            {selected?.kind === "certificate" && selected.certificate.status === "revoked" ? (
              <p className="rounded-control border border-border bg-muted/30 p-3 text-sm text-muted-foreground">
                {t("certificates.revocation.alreadyRevoked")}
              </p>
            ) : null}
            {linkedError ? (
              <p role="alert" className="rounded-control border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive">
                {linkedError}
              </p>
            ) : null}
            {reviewError ? (
              <p role="alert" className="rounded-control border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive">
                {reviewError}
              </p>
            ) : null}
          </div>
        )}

        {step === 1 && reviewReady && review ? (
          <div className="grid gap-4 text-sm">
            <div className="rounded-control border border-status-success/30 bg-status-success/5 p-3">
              <p className="font-semibold text-status-success">{t("certificates.revocation.noChanges")}</p>
              <p className="mt-1 text-muted-foreground">
                {review.kind === "identity"
                  ? review.plan.guidance
                  : review.kind === "compromise"
                    ? t("certificates.revocation.compromiseReviewGuidance")
                    : t("certificates.revocation.certificateReviewGuidance")}
              </p>
            </div>
            {review.kind === "compromise" ? (
              <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Fact label={t("certificates.revocation.compromiseTarget")}>{review.plan.target.target_name}</Fact>
                <Fact label={t("certificates.revocation.version")} mono>
                  {String(review.plan.expected_version)}
                </Fact>
                <Fact label={t("connectors.containment.agent")} mono>
                  {review.plan.target.required_agent_id}
                </Fact>
                <Fact label={t("connectors.containment.leaf")} mono>
                  {review.plan.target.expected_fingerprint}
                </Fact>
                {review.plan.target.host_readiness ? (
                  <div className="sm:col-span-2 lg:col-span-4">
                    <EndpointHostReadinessPanel
                      readiness={review.plan.target.host_readiness}
                      targetId={review.plan.target.target_id}
                      identityId={review.plan.target.identity_id}
                      onAsked={() => void loadReview()}
                    />
                  </div>
                ) : null}
              </dl>
            ) : review.kind === "identity" ? (
              <>
                <RevokeCertificateInstead certificateId={review.plan.ready ? review.plan.served_certificate_id : undefined} />
                {(review.plan.warnings ?? []).length > 0 ? (
                  <ul className="list-disc space-y-1 rounded-control border border-status-warning/30 bg-status-warning/5 p-3 ps-8 text-status-warning">
                    {(review.plan.warnings ?? []).map((warning) => (
                      <li key={warning}>{warning}</li>
                    ))}
                  </ul>
                ) : null}
                <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <Fact label={t("certificates.revocation.owner")}>{review.plan.owner_name || review.plan.owner_id}</Fact>
                  <Fact label={t("certificates.revocation.reasonLabel")} mono>
                    {reason}
                  </Fact>
                  <Fact label={t("certificates.revocation.version")} mono>
                    {String(review.plan.expected_version)}
                  </Fact>
                  <Fact label={t("certificates.revocation.effect")} mono>
                    {review.plan.side_effect_destination || t("certificates.revocation.noExternalEffect")}
                  </Fact>
                </dl>
              </>
            ) : (
              <>
                <p className="font-semibold">{t("certificates.revocation.recordTitle")}</p>
                <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <Fact label={t("certificates.revocation.recordID")} mono>
                    {review.certificate.id}
                  </Fact>
                  <Fact label={t("certificates.revocation.recordState")} mono>
                    {review.certificate.status}
                  </Fact>
                  <Fact label={t("certificates.revocation.reasonLabel")} mono>
                    {reason}
                  </Fact>
                  <Fact label={t("certificates.revocation.effect")} mono>
                    {t("certificates.revocation.certificateEffect")}
                  </Fact>
                </dl>
              </>
            )}
            <div className="rounded-control border border-border p-3">
              <h3 className="font-semibold">{t("certificates.revocation.impactTitle")}</h3>
              <p className="mt-1 text-muted-foreground">{affectedCopy(review.impact, review.impactError, t)}</p>
              {review.impact && review.impact.affected.length > 0 ? (
                <ul className="mt-2 flex flex-wrap gap-2 text-xs">
                  {review.impact.affected.map((node) => (
                    <li key={node.id} className="rounded-control border border-border px-2 py-1">
                      <span className="font-medium">{node.name || node.id}</span>
                      <span className="ml-2 text-muted-foreground">{graphNodeKindLabel(node.kind)}</span>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
            {review.kind === "certificate" ? <SigningKeyUse fingerprint={review.certificate.fingerprint} /> : null}
            {review.kind === "certificate" ? (
              <p className="rounded-control border border-status-warning/30 bg-status-warning/5 p-3 text-status-warning">
                {certificateOutlookCopy(review.replacement, review.impact, t)}
              </p>
            ) : null}
            {review.kind === "certificate" && channels.data ? (
              <p className="rounded-control border border-border p-3">
                {(() => {
                  const names = channels.data.items.filter((channel) => channel.configured && channel.enabled).map((channel) => channel.label);
                  return names.length ? (
                    t("certificates.revocation.toldThrough", { channels: names.join(", ") })
                  ) : (
                    <>
                      {t("certificates.revocation.toldNobody")}{" "}
                      <Link className="text-link underline" to="/notifications">
                        {t("certificates.revocation.setUpNotifications")}
                      </Link>
                    </>
                  );
                })()}
              </p>
            ) : null}
            {review.kind === "identity" && review.plan.no_notification_channel ? (
              <p>
                <Link className="text-link underline" to="/notifications">
                  {t("certificates.revocation.setUpNotifications")}
                </Link>
              </p>
            ) : null}
            <div className="grid gap-4 lg:grid-cols-3">
              {review.kind === "compromise" ? (
                <>
                  <PlanList
                    title={t("certificates.revocation.prerequisites")}
                    items={[
                      t("certificates.revocation.compromiseCertificates", { count: review.plan.certificates.length }),
                      ...(review.plan.excluded_certificates.length
                        ? [t("certificates.revocation.compromiseExcludedCertificates", { count: review.plan.excluded_certificates.length })]
                        : []),
                      ...review.plan.warnings,
                      ...review.plan.required_permissions,
                    ]}
                  />
                  <PlanList title={t("certificates.revocation.writes")} items={review.plan.execution_effects} />
                  <PlanList title={t("certificates.revocation.proof")} items={review.plan.verification_steps} />
                </>
              ) : review.kind === "identity" ? (
                <>
                  <PlanList title={t("certificates.revocation.prerequisites")} items={review.plan.prerequisites} />
                  <PlanList title={t("certificates.revocation.writes")} items={[...review.plan.execution_writes, ...review.plan.execution_external_effects]} />
                  <PlanList title={t("certificates.revocation.proof")} items={review.plan.verification_steps} />
                </>
              ) : (
                <>
                  <PlanList
                    title={t("certificates.revocation.prerequisites")}
                    items={[t("certificates.revocation.certificateBefore", { status: review.certificate.status })]}
                  />
                  <PlanList
                    title={t("certificates.revocation.writes")}
                    items={[t("certificates.revocation.certificateWrite", { id: review.certificate.id }), t("certificates.revocation.certificatePublish")]}
                  />
                  <PlanList
                    title={t("certificates.revocation.proof")}
                    items={[
                      t("certificates.revocation.certificateProof", { id: review.certificate.id }),
                      t("certificates.revocation.certificateClientProof"),
                      t("certificates.revocation.certificateAudit"),
                    ]}
                  />
                </>
              )}
            </div>
            <div>
              <p className="text-xs text-muted-foreground">
                {review.kind === "certificate" ? t("certificates.revocation.certificateFingerprint") : t("certificates.revocation.fingerprint")}
              </p>
              <code className="mt-1 block break-all rounded-control bg-muted px-2 py-1 text-xs">
                {review.kind === "identity"
                  ? review.plan.request_fingerprint
                  : review.kind === "compromise"
                    ? review.plan.preview_fingerprint
                    : review.certificate.fingerprint}
              </code>
            </div>
          </div>
        ) : null}

        {step === 2 && completed ? (
          <div role="region" aria-label={t("certificates.revocation.confirmRegion")} className="grid max-w-2xl gap-4">
            <p className="font-medium break-all">{completed.kind === "certificate" ? certificateTargetName(completed.certificate) : completed.identity.name}</p>
            <div className="rounded-control border border-border bg-muted/30 p-3 text-sm">
              {completed.kind === "compromise" ? (
                <>
                  <p role="status" className="font-semibold text-status-warning">
                    {t("certificates.revocation.compromiseQueued")}
                  </p>
                  <p className="mt-2 text-sm">{t("certificates.revocation.compromiseVerify")}</p>
                  <p className="mt-2 break-all text-xs">
                    {t("certificates.revocation.compromiseRequestKey")}: {completed.requestKey}
                  </p>
                  <KeyCompromiseEffects identityID={completed.identity.id} requestKey={completed.requestKey} initial={completed.result} />
                </>
              ) : completed.kind === "certificate" && completed.queued ? (
                <QueuedCertificateRevocation
                  certificate={completed.certificate}
                  onConfirmed={(certificate) => {
                    setLinkedCertificate(certificate);
                    setCompleted({ kind: "certificate", certificate, notice: completed.notice, issuerConfirmed: true });
                    onCertificateRevoked?.(certificate);
                  }}
                />
              ) : (
                <>
                  <p role="status" className="font-semibold text-status-success">
                    {t(completed.kind === "identity" ? "certificates.revocation.accepted" : "certificates.revocation.certificateAccepted")}
                  </p>
                  {completed.kind === "certificate" ? (
                    <>
                      <dl className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
                        <div className="sm:col-span-2">
                          <dt className="font-medium">{t("certificates.revocation.localTime")}</dt>
                          <dd>
                            <RevocationTime value={completed.certificate.revoked_at} />
                          </dd>
                        </div>
                        {completed.certificate.issuer && (
                          <div>
                            <dt className="font-medium">{t("source.issuer.39e02c46a0")}</dt>
                            <dd className="break-all">{completed.certificate.issuer}</dd>
                          </div>
                        )}
                        {completed.certificate.serial && (
                          <div>
                            <dt className="font-medium">{t("source.serial.8ea0949377")}</dt>
                            <dd className="break-all font-mono">{certificateSerial(completed.certificate.serial)}</dd>
                          </div>
                        )}
                      </dl>
                      {completed.notice && <p className="mt-2 font-medium text-status-warning">{completed.notice}</p>}
                      <p className="mt-2">{t("certificates.revocation.verifyClient")}</p>
                    </>
                  ) : (
                    <p className="mt-2">{t("certificates.revocation.checkLinkedCertificates")}</p>
                  )}
                </>
              )}
              <div className="mt-2 flex flex-wrap gap-3">
                <Link
                  className="text-primary underline"
                  to={
                    completed.kind !== "certificate"
                      ? `/audit?type=${encodeURIComponent("identity.revoked")}&q=${encodeURIComponent(completed.identity.id)}`
                      : `/audit?type=certificate.revocation.batch.applied&q=${encodeURIComponent(completed.certificate.id)}`
                  }
                >
                  {t("certificates.revocation.auditLink")}
                </Link>
                {completed.kind === "certificate" && completed.issuerConfirmed && completed.certificate.fingerprint ? (
                  <Link className="text-primary underline" to={`/audit?type=certificate.revoked&q=${encodeURIComponent(completed.certificate.fingerprint)}`}>
                    {t("certificates.revocation.issuerConfirmation")}
                  </Link>
                ) : null}
                {completed.kind !== "certificate" && graphNodeIdForIdentity(completed.identity) ? (
                  <Link className="text-primary underline" to={`/graph?node=${encodeURIComponent(graphNodeIdForIdentity(completed.identity) ?? "")}`}>
                    {t("certificates.revocation.graphLink")}
                  </Link>
                ) : null}
                {completed.kind === "certificate" ? (
                  <Link className="text-primary underline" to={`/graph?node=${encodeURIComponent(`cert:${completed.certificate.id}`)}`}>
                    {t("certificates.revocation.graphLink")}
                  </Link>
                ) : null}
              </div>
            </div>

            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setTargetKey("");
                invalidateReview();
                setApprovalNotice(null);
                setCertificateApproval(null);
                setApprovalRestart(null);
                setStep(0);
              }}
            >
              {t("certificates.revocation.configureTitle")}
            </Button>
          </div>
        ) : null}

        {step === 2 && !completed && selected && reviewReady && review ? (
          <div role="region" aria-label={t("certificates.revocation.confirmRegion")} className="grid max-w-2xl gap-4">
            <div className="rounded-control border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive">
              <p className="font-semibold">{t("certificates.revocation.irreversibleTitle")}</p>
              <p className="mt-1">
                {review.kind === "compromise"
                  ? t("certificates.revocation.compromiseIrreversibleBody", { identity: selected.name, target: review.plan.target.target_name })
                  : t("certificates.revocation.irreversibleBody", { identity: selected.name, reason })}
              </p>
              {review.kind === "certificate" ? <p className="mt-2">{certificateOutlookCopy(review.replacement, review.impact, t)}</p> : null}
              {review.kind === "identity" ? (
                <ul className="mt-2 list-disc space-y-1 ps-5">
                  {review.plan.execution_external_effects.map((effect) => (
                    <li key={effect}>{effect}</li>
                  ))}
                </ul>
              ) : null}
            </div>
            <Field label={t("certificates.revocation.confirmName")} controlId="revocation-center-confirm-name">
              {(control) => <Input {...control} value={confirmName} onChange={(event) => setConfirmName(event.target.value)} placeholder={selected.name} />}
            </Field>
            {executeError ? (
              <p role="alert" className="rounded-control border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive">
                {executeError}
              </p>
            ) : null}
            <RevocationApprovalWait
              approval={certificateApproval}
              onAskAgain={() => {
                certificateCommand.renew();
                setCertificateApproval(null);
              }}
            />
            <LifecycleApprovalRecovery
              approval={approvalNotice}
              onReviewNew={(requestId) => {
                if (review.kind === "certificate") return;
                setApprovalRestart({
                  fingerprint: review.kind === "compromise" ? review.plan.preview_fingerprint : review.plan.request_fingerprint,
                  requestId,
                });
                setApprovalNotice(null);
                setCertificateApproval(null);
                setExecuteError(null);
                void loadReview();
              }}
            />
            <Button
              type="button"
              variant="destructive"
              loading={executeLoading}
              disabled={selected.name.length === 0 || confirmName.trim() !== selected.name || executeLoading}
              onClick={() => void execute()}
            >
              {certificateApproval && !certificateApproval.closed
                ? t("revocationApproval.finish")
                : t(review.kind === "compromise" ? "certificates.revocation.compromiseExecuteAction" : "certificates.revocation.executeAction")}
            </Button>
          </div>
        ) : null}
      </StepShell>
    </section>
  );
}

function Fact({ children, label, mono = false }: { children: string; label: string; mono?: boolean }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className={mono ? "break-all font-mono text-xs" : "font-medium"}>{children}</dd>
    </div>
  );
}

function PlanList({ items, title }: { items: string[]; title: string }) {
  return (
    <section className="rounded-control border border-border p-3">
      <h3 className="font-semibold">{title}</h3>
      <ul className="mt-2 list-disc space-y-1 ps-5 text-sm text-muted-foreground">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </section>
  );
}
