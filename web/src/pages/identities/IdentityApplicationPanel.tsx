import { useState, type ReactNode } from "react";
import { Can, useCan } from "@/components/rbac";
import { TestCAConnection } from "@/components/certs/TestCAConnection";
import { TryInstallAgain } from "@/components/certs/TryInstallAgain";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { CredentialChip } from "@/components/CredentialChip";
import { StatusBadge } from "@/components/StatusBadge";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useTranslation } from "@/i18n/I18nProvider";
import { unresolvedIssuance } from "@/lib/issuanceRequestRecovery";
import { externalSigningGuidance } from "@/lib/vaultSigning";
import { certificateSerial } from "@/lib/certificatePresentation";
import { api, newIdempotencyKey, type IdentityApplicationView } from "@/lib/api";
import { continueBindingHref, endpointBindingDefaultsHref } from "@/lib/endpointBindingDefaults";
import { useApiQuery } from "@/lib/query";
import { isAccessDenied } from "@/lib/apiTransport";
import { ApplicationBackends } from "./ApplicationBackends";
import { ApplicationHostPool } from "./ApplicationHostPool";
import { ApplicationBill } from "./ApplicationBill";
import { who } from "@/lib/people";

const stateCopy = {
  issuing: "identities.application.state.issuing",
  issuance_failed: "identities.application.state.failed",
  issuance_unconfirmed: "identities.application.state.unconfirmed",
  requested: "identities.application.state.requested",
  issued: "identities.application.state.issued",
  delivering: "identities.application.state.delivering",
  delivery_failed: "identities.application.state.deliveryFailed",
  verify_failed: "identities.application.state.verifyFailed",
  delivered: "identities.application.state.delivered",
  served: "identities.application.state.served",
  revoked: "identities.application.state.revoked",
  retired: "identities.application.state.retired",
  handed_over: "handOver.terminal",
} as const;

const sourceCopy = {
  external: "connectors.binding.sourceExternal",
  private: "connectors.binding.sourcePrivate",
  platform: "connectors.binding.sourcePlatform",
} as const;

const vantageCopy = {
  connector: "identities.application.vantage.connector",
  local: "identities.application.vantage.local",
  relay: "identities.application.vantage.relay",
} as const;

const nextCopy = {
  "issue on request": "identities.application.next.issue",
  none: "identities.application.next.none",
  "renewal retry": "identities.application.next.retry",
  "delivery retry": "identities.application.next.deliveryRetry",
  blocked: "identities.application.next.blocked",
  "renew now": "identities.application.next.renewNow",
  "renew before expiry": "identities.application.next.renewBeforeExpiry",
  "none scheduled": "identities.application.next.noneScheduled",
} as const;

const changeCopy = {
  profile: "identities.application.changed.profile",
  destination: "identities.application.changed.destination",
  issuer: "identities.application.changed.issuer",
  identity: "identities.application.changed.identity",
} as const;

const verifyCopy = {
  connector: "identities.application.plan.verify.connector",
  local: "identities.application.plan.verify.local",
  relay: "identities.application.plan.verify.relay",
} as const;

const previewStateCopy = {
  previewed: "identities.application.plan.state.previewed",
  accepted: "identities.application.plan.state.accepted",
  later: "identities.application.plan.state.later",
} as const;

const planStepCopy = {
  approve: "identities.application.plan.step.approve",
  issue: "identities.application.plan.step.issue",
  deploy: "identities.application.plan.step.deploy",
} as const;

const actionCopy = {
  recover: "identities.application.action.recover",
  revoke: "identities.application.action.revoke",
  retire: "identities.application.action.retire",
} as const;

// The issuance request and later lifecycle operations have different readers
// and different approval histories. Only use the attribute as a lookup key.
// The exact request endpoint enforces certs:read and its own access policy.
function OriginalDecision({ identity }: { identity: IdentityApplicationView["identity"] }) {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const requestID = identity.attributes?.issuance_request_id;
  const allowed = hasPermission(user, "certs:read");
  const valid = typeof requestID === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(requestID);
  const decision = useApiQuery(
    ["identity-issuance-decision", identity.tenant_id, identity.id, valid ? requestID : null, user?.subject],
    async () => {
      if (!allowed || !valid) return null;
      const request = await api.issuanceRequest(requestID);
      if (
        request.id !== requestID ||
        !identity.tenant_id ||
        request.tenant_id !== identity.tenant_id ||
        request.identity_id !== identity.id ||
        (request.status !== "approved" && request.status !== "issued") ||
        !request.requester?.trim() ||
        !request.decided_by?.trim() ||
        !request.decided_at ||
        !Number.isFinite(Date.parse(request.decided_at))
      )
        return null;
      return {
        requester: who(request.requester, request.requester_person),
        actor: who(request.decided_by, request.decided_by_person),
        at: request.decided_at,
        solo: request.sole_operator,
      };
    },
    { enabled: allowed && valid, retry: false, gcTime: 0, live: { intervalMs: 30_000 } },
  );
  if (requestID == null) return null;
  const record = decision.data;
  return (
    <div className="grid min-w-0 gap-1 wrap-anywhere">
      <h4 className="font-medium">{t("identities.application.requestDecision")}</h4>
      {!allowed ? (
        <p>{t("identities.application.decisionRestricted")}</p>
      ) : valid && decision.loading ? (
        <Skeleton className="h-8 w-full" />
      ) : decision.error || !record || !valid ? (
        <p>{t("identities.application.decisionUnverified")}</p>
      ) : (
        <>
          <p>
            {t(record.solo ? "identities.application.soloApproval" : "identities.application.approvedBy", {
              actor: record.actor,
              at: formatDateTime(record.at),
            })}
          </p>
          <p>{t("identities.application.requestedBy", { requester: record.requester })}</p>
          <code className="text-xs">{requestID}</code>
        </>
      )}
    </div>
  );
}

/** One certificate's application view (A244): owner, profile, exact CA,
 * destination, what was seen at the endpoint and from where, approvals, the
 * next automated action and the recover, revoke and retire actions. */
export function IdentityApplicationPanel({ identityId }: { identityId: string }) {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const canReadOwners = useCan("owners:read");
  const result = useApiQuery(
    ["identity-application", identityId, user?.tenant_id, user?.subject, (user?.permissions ?? []).join("|")],
    async () => {
      const view = await api.identityApplication(identityId);
      if (view.identity.id !== identityId) throw new Error(t("identities.application.mismatch"));
      return view;
    },
    { retry: false, live: { intervalMs: 10_000 } },
  );
  const view = result.data;
  return (
    <section className="mt-4 border-t border-border pt-4" aria-labelledby="identity-application-heading">
      <h3 id="identity-application-heading" className="font-semibold">
        {t("identities.application.title")}
      </h3>
      <p className="mt-1 text-xs text-muted-foreground">{t("identities.application.scope")}</p>
      {result.error ? (
        <div className="mt-3 grid gap-2">
          <ErrorState title={t("identities.application.failed")}>{result.error}</ErrorState>
          <Button onClick={result.refetch}>{t("identities.application.retry")}</Button>
        </div>
      ) : !view ? (
        <div className="mt-3 grid grid-cols-2 gap-3" aria-busy="true">
          <Skeleton className="h-12" />
          <Skeleton className="h-12" />
        </div>
      ) : (
        <>
          {view.host_pool && <ApplicationHostPool view={view} pool={view.host_pool} refresh={result.refetch} />}
          <ApplicationBackends view={view} refresh={result.refetch} />
          {view.can_export_cbom && <ApplicationBill key={view.identity.id} view={view} />}
          {canReadOwners && view.owner?.application && (
            <Link
              to={"/posture?application=" + encodeURIComponent(view.owner.application) + "#application-inventory"}
              className="text-sm font-medium text-primary underline"
            >
              {t("posture.estate.browse")}
            </Link>
          )}
          <ApplicationDetails view={view} formatDateTime={formatDateTime} />
        </>
      )}
    </section>
  );
}

/** A244-L3: a list the view starts and "show more" continues from its cursor.
 * Pages append in order; an item a refreshed first page already holds is not
 * repeated. emptyStretch says the last page read found nothing there (a
 * bounded alerts read can stop with more to read). */
function useMore<T extends { id: string }>(
  first: T[],
  firstCursor: string | undefined,
  load: (cursor: string) => Promise<{ items: T[]; next_cursor?: string }>,
) {
  const [extra, setExtra] = useState<{ items: T[]; cursor?: string; emptyStretch: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [denied, setDenied] = useState(false);
  const seen = new Set<string>();
  const items = denied ? [] : [...first, ...(extra?.items ?? [])].filter((item) => !seen.has(item.id) && seen.add(item.id) !== undefined);
  const cursor = denied ? undefined : extra ? extra.cursor : firstCursor;
  const more = async () => {
    if (!cursor) return;
    setBusy(true);
    setFailed(false);
    try {
      const page = await load(cursor);
      setExtra((prev) => ({ items: [...(prev?.items ?? []), ...page.items], cursor: page.next_cursor, emptyStretch: page.items.length === 0 }));
    } catch (error) {
      if (isAccessDenied(error)) {
        setExtra(null);
        setDenied(true);
      } else {
        setFailed(true);
      }
    } finally {
      setBusy(false);
    }
  };
  return { items, cursor, more, busy, failed, denied, emptyStretch: extra?.emptyStretch ?? false };
}

// The API can supply a platform fallback in issuer even when the operator
// never saved a CA. Only a matching, explicit pair can seed a new enrollment.
function applicationCA({ defaults, issuer, identity }: IdentityApplicationView) {
  const { issuer_source: source, issuer_id: id } = defaults;
  const attrs = identity.attributes;
  if (attrs?.issuing_authority_source || attrs?.issuing_authority_id || attrs?.issuing_authority_name) {
    if (!source || !id || attrs.issuing_authority_source !== source || attrs.issuing_authority_id !== id) return "incomplete";
  }
  if (!source && !id) return "unselected";
  if (source !== "platform" && source !== "private" && source !== "external") return "incomplete";
  return id?.trim() && id === id.trim() && source === issuer.source && id === issuer.id ? "selected" : "incomplete";
}

function ApplicationDetails({ view, formatDateTime }: { view: IdentityApplicationView; formatDateTime: (value?: string) => string }) {
  const { t } = useTranslation();
  const { owner, profile, issuer, certificate, destination, served, renewal } = view;
  const unresolved = unresolvedIssuance(view.identity.status);
  const canReadProfiles = useCan("profiles:read");
  const canReadOwners = useCan("owners:read");
  const canReadConnectors = useCan("connectors:read");
  const canReadIssuers = useCan("issuers:read");
  const canReadCertificates = useCan("certs:read");
  const canReadApprovals = useCan("certs:issue");
  // An identity whose setup stopped before issuing: it is only requested, has a destination,
  // nothing waits for an approval and no issuance was ever accepted (that would make it
  // issuing, failed or unconfirmed). Nothing would ever move it, so say so and offer the way on.
  const stalledHref =
    view.inventory_state === "requested" && canReadApprovals && !view.approvals.some((approval) => approval.status === "pending")
      ? continueBindingHref(view.identity)
      : null;
  const ca = applicationCA(view);
  const leafIssuer = certificate?.status === "active" && certificate.id?.trim() && issuer.certificate_issuer?.trim();
  const reuse =
    canReadConnectors && canReadIssuers && ca !== "incomplete" && (canReadProfiles || !view.defaults.profile_name) && (canReadOwners || !view.defaults.owner_id)
      ? endpointBindingDefaultsHref(view.defaults)
      : null;
  // The plan repeats the profile, authority and target names.
  const steps = view.review_plan.filter(({ action }) => {
    if (action === "approve") return canReadProfiles;
    if (action === "issue") return canReadIssuers;
    if (action === "deploy" || action === "verify") return canReadConnectors;
    return true;
  });
  return (
    <div className="mt-3 grid gap-4">
      <p>
        <span className="me-2 font-medium text-muted-foreground">{t("identities.application.inventory")}</span>
        <StatusBadge vocabulary="inventory" value={view.inventory_state} />
        <span className="ms-2 text-muted-foreground">{t(stateCopy[view.inventory_state])}</span>
      </p>
      {view.identity.install_refusal && (
        <div className="grid gap-1">
          <span className="wrap-anywhere">{view.identity.install_refusal.detail}</span>
          <TryInstallAgain identityId={view.identity.id} refusal={view.identity.install_refusal} />
          <TestCAConnection authority={view.identity.install_refusal.unavailable_ca} />
        </div>
      )}
      <dl className="grid gap-3 sm:grid-cols-2">
        {view.identity.issuance_failure_code && (
          <Fact label={t("identities.issuance.failureCode")}>
            <code className="break-all">{view.identity.issuance_failure_code}</code>
            <span className="block">{externalSigningGuidance(view.identity.issuance_failure_code)}</span>
            {view.identity.issuance_failure_detail ? <span className="block">{view.identity.issuance_failure_detail}</span> : null}
            {view.identity.issuance_failure_code === "external_ca_profile_refused" && (
              <Can permission="certs:issue">
                <RetryRefused identityId={view.identity.id} />
              </Can>
            )}
          </Fact>
        )}
        <Fact label={t("identities.application.owner")}>
          <Can permission="owners:read" fallback={t("identities.owner.restricted")}>
            {owner ? t("identities.application.ownerDetail", { name: owner.name, kind: owner.kind }) : t("identities.application.noOwner")}
          </Can>
        </Fact>
        <Fact label={t("identities.application.profile")}>
          <Can permission="profiles:read" fallback={t("identities.application.profileRestricted")}>
            {profile
              ? t("identities.application.profileVersion", { name: profile.name, version: String(profile.version) })
              : t("identities.application.noProfile")}
            {profile?.requires_approval && <span className="block text-xs text-muted-foreground">{t("identities.application.approvalRequired")}</span>}
            {profile && (
              <span className="block text-xs text-muted-foreground">
                {profile.enrollment_methods.length > 0
                  ? t("identities.application.enrollment", { methods: profile.enrollment_methods.join(", ") })
                  : t("identities.application.enrollmentAny")}
              </span>
            )}
          </Can>
        </Fact>
        <Fact label={t("identities.application.issuer")}>
          <Can permission="issuers:read" fallback={t("identities.issuer.restricted")}>
            {ca === "selected"
              ? t("identities.issuer.selection", { source: t(sourceCopy[issuer.source]), name: issuer.name?.trim() || issuer.id || "-" })
              : t(ca === "unselected" ? "identities.issuer.unselected" : "identities.issuer.incomplete")}
          </Can>
        </Fact>
        <Fact label={t("identities.application.certificateIssuer")}>
          {!canReadCertificates ? (
            t("identities.issuer.leafRestricted")
          ) : leafIssuer ? (
            <code className="break-all">{leafIssuer}</code>
          ) : (
            t("identities.issuer.leafUnknown")
          )}
        </Fact>
        <Fact label={t("identities.application.certificate")}>
          {certificate ? (
            <>
              <CredentialChip value={certificateSerial(certificate.serial || "-")} label={t("source.serial.8ea0949377")} />
              {certificate.fingerprint && <Fingerprint label={t("identities.application.inventoryFingerprint")} value={certificate.fingerprint} />}
              <span className="block text-xs text-muted-foreground">
                {t("identities.certificate.expires")}: {formatDateTime(certificate.not_after)}
              </span>
              {certificate.placement === "on_server" && <span className="block text-xs text-muted-foreground">{t("identities.application.onServer")}</span>}
              {certificate.placement === "waiting" && (
                <span className="block text-xs text-risk-warning" role="status">
                  {t("identities.application.waiting")} {certificate.waiting_reason}
                </span>
              )}
              {view.enrollment?.current_method && (
                <span className="block text-xs text-muted-foreground">
                  {t("identities.application.enrolledBy", { method: view.enrollment.current_method })}
                </span>
              )}
            </>
          ) : (
            t("identities.application.noCertificate")
          )}
          {view.enrollment?.first_method && (
            <span className="block text-xs text-muted-foreground">{t("identities.application.firstEnrolledBy", { method: view.enrollment.first_method })}</span>
          )}
        </Fact>
        <Fact label={t("identities.application.destination")}>
          <Can permission="connectors:read" fallback={t("identities.application.destinationRestricted")}>
            {destination ? (
              <>
                {t("identities.application.destinationDetail", { name: destination.name, connector: destination.connector })}
                {!destination.enabled && <span className="block text-xs text-muted-foreground">{t("identities.application.destinationDisabled")}</span>}
                <span className="block text-xs text-muted-foreground">
                  {destination.verify_address
                    ? t("identities.application.checkedAt", { address: destination.verify_address })
                    : t("identities.application.unchecked")}
                </span>
                {destination.last_delivery_status && (
                  <span className="block text-xs text-muted-foreground">
                    {t("identities.application.lastDelivery", { at: formatDateTime(destination.last_delivery_at) })}{" "}
                    <StatusBadge vocabulary="delivery" value={destination.last_delivery_status} />
                  </span>
                )}
              </>
            ) : (
              t("identities.application.noDestination")
            )}
          </Can>
        </Fact>
        <Fact label={t("identities.application.seen")}>
          {served ? (
            <>
              {t("identities.application.seenBy", { vantage: t(vantageCopy[served.vantage]), at: formatDateTime(served.at) })}
              <Fingerprint label={t("identities.application.observedFingerprint")} value={served.fingerprint} />
              {!served.matches_current && <span className="block text-xs text-muted-foreground">{t("identities.application.seenEarlier")}</span>}
            </>
          ) : (
            t("identities.application.notSeen")
          )}
        </Fact>
        <Fact label={t("identities.application.next")}>
          <Can permission="lifecycle:read" fallback={t("identities.automation.restricted")}>
            {stalledHref ? (
              <>
                <span className="block">{t("identities.application.stalled")}</span>
                <Link className="text-primary underline" to={stalledHref}>
                  {t("identities.application.stalledAction", { name: view.identity.name })}
                </Link>
              </>
            ) : (
              t(nextCopy[renewal.next_action as keyof typeof nextCopy] ?? "identities.application.next.noneScheduled")
            )}
            {renewal.latest_run_status && (
              <span className="block text-xs text-muted-foreground">{t("identities.application.latestRun", { status: renewal.latest_run_status })}</span>
            )}
            {renewal.blockers.length > 0 && (
              <span className="block text-xs text-muted-foreground">
                {t("identities.application.blockers")}: {renewal.blockers.join("; ")}
              </span>
            )}
          </Can>
        </Fact>
      </dl>
      <div>
        <h4 className="font-medium">{t("identities.application.plan")}</h4>
        <p className="text-xs text-muted-foreground">{t("identities.application.planHelp")}</p>
        {steps.length === 0 ? (
          <p className="text-muted-foreground">{t("identities.application.planNone")}</p>
        ) : (
          <ol className="mt-1 grid list-decimal gap-1 ps-5">
            {steps.map((step) => (
              <li key={step.action}>
                {planStep(step, t, issuer, ca)}
                <PlanStepPreview preview={step.preview} t={t} pendingIdentity={unresolved ? view.identity.name : undefined} />
              </li>
            ))}
          </ol>
        )}
      </div>
      <OriginalDecision identity={view.identity} />
      {/* A new cursor starts a new history. Unmount the old page, including
          requests that might finish after authorization has changed. */}
      <Can
        permission="certs:issue"
        fallback={
          <div>
            <h4 className="font-medium">{t("identities.application.approvals")}</h4>
            <p className="text-muted-foreground">{t("identities.application.approvalsRestricted")}</p>
          </div>
        }
      >
        <ApprovalHistory key={`approvals:${view.identity.id}:${view.approvals_next_cursor ?? ""}`} view={view} />
      </Can>
      <Can
        permission="notifications:read"
        fallback={
          <div>
            <h4 className="font-medium">{t("identities.application.alerts")}</h4>
            <p className="text-muted-foreground">{t("identities.application.alertsRestricted")}</p>
          </div>
        }
      >
        <AlertHistory key={`alerts:${view.identity.id}:${view.alerts_next_cursor ?? ""}`} view={view} />
      </Can>
      <div>
        <h4 className="font-medium">{t("identities.application.actions")}</h4>
        <ul className="mt-1 grid gap-1">
          {view.actions.map((action) => (
            <li key={action.action}>
              <span className="font-medium">{t(actionCopy[action.action])}</span>:{" "}
              <span className="text-muted-foreground">
                {unresolved && action.action === "revoke" && action.available
                  ? t("identities.application.revokeUnconfirmed")
                  : unresolved && action.action === "recover" && !action.available
                    ? t("identities.application.recoverUnconfirmed")
                    : action.available
                      ? t("identities.application.actionAvailable")
                      : action.reason}
              </span>
            </li>
          ))}
        </ul>
      </div>
      {reuse && (
        <p>
          <Link className="text-primary underline" to={reuse}>
            {t("identities.application.reuse")}
          </Link>
          <span className="block text-xs text-muted-foreground">
            {t(ca === "selected" ? "identities.application.reuseHelp" : "identities.application.reuseWithoutCA")}
          </span>
        </p>
      )}
    </div>
  );
}

function planStep(
  step: IdentityApplicationView["review_plan"][number],
  t: ReturnType<typeof useTranslation>["t"],
  issuer: IdentityApplicationView["issuer"],
  ca: ReturnType<typeof applicationCA>,
): string {
  switch (step.action) {
    case "approve":
      return t("identities.application.plan.approve", { subject: step.subject });
    case "issue":
      if (ca === "incomplete" || !issuer.id?.trim() || step.subject !== `${issuer.source}:${issuer.id}`) return t("identities.issuer.review");
      return t(ca === "selected" ? "identities.application.plan.issue" : "identities.issuer.planned", { subject: step.subject });
    case "deploy":
      return t("identities.application.plan.deploy", { subject: step.subject });
    default:
      return step.subject in verifyCopy ? t(verifyCopy[step.subject as keyof typeof verifyCopy]) : t("identities.application.plan.verify.none");
  }
}

/** What the effect-free transition preview says about one plan step (A244-L2):
 * whether it was previewed now, what refuses it or which earlier step it waits
 * on, and what execution checks and how to confirm it. */
function PlanStepPreview({
  preview,
  t,
  pendingIdentity,
}: {
  pendingIdentity?: string;
  preview: IdentityApplicationView["review_plan"][number]["preview"];
  t: ReturnType<typeof useTranslation>["t"];
}) {
  return (
    <>
      <span className="block text-xs text-muted-foreground">
        {pendingIdentity && preview.state === "accepted" && preview.to === "issued"
          ? t("identities.issuance.accepted", { name: pendingIdentity })
          : preview.from && preview.to
            ? t(previewStateCopy[preview.state], { from: preview.from, to: preview.to })
            : t("identities.application.plan.state.reading")}
      </span>
      {!preview.ready && (
        <span className="block text-xs text-destructive">
          {preview.waits_on
            ? t("identities.application.plan.waitsOn", { step: t(planStepCopy[preview.waits_on]) })
            : t("identities.application.plan.refused", { refusals: preview.refusals.join("; ") })}
        </span>
      )}
      {preview.warnings.length > 0 && (
        <span className="block text-xs text-muted-foreground">{t("identities.application.plan.warnings", { warnings: preview.warnings.join("; ") })}</span>
      )}
      {(preview.policy.length > 0 || preview.readback.length > 0) && (
        <details className="text-xs text-muted-foreground">
          <summary>{t("identities.application.plan.details")}</summary>
          {preview.policy.length > 0 && (
            <>
              <p className="font-medium">{t("identities.application.plan.policy")}</p>
              <ul className="list-disc ps-4">
                {preview.policy.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </>
          )}
          {preview.readback.length > 0 && (
            <>
              <p className="font-medium">{t("identities.application.plan.readback")}</p>
              <ul className="list-disc ps-4">
                {preview.readback.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </>
          )}
        </details>
      )}
    </>
  );
}

function ApprovalHistory({ view }: { view: IdentityApplicationView }) {
  const { t, formatDateTime } = useTranslation();
  const approvals = useMore(view.approvals, view.approvals_next_cursor, (cursor) => api.identityApplicationApprovals(view.identity.id, cursor));
  return (
    <div>
      <h4 className="font-medium">{t("identities.application.approvals")}</h4>
      {approvals.denied ? (
        <p role="alert">{t("identities.application.historyDenied")}</p>
      ) : approvals.items.length === 0 ? (
        <p className="text-muted-foreground">{t("identities.application.noApprovals")}</p>
      ) : (
        <ul className="mt-1 grid gap-1">
          {approvals.items.map((approval) => (
            <li key={approval.id}>
              <StatusBadge value={approval.status} />{" "}
              {t("identities.application.approval", { action: approval.action, at: formatDateTime(approval.created_at) })}
              {approval.changed.length > 0 && (
                <span className="block text-xs text-destructive">
                  {t("identities.application.changed", { changes: approval.changed.map((change) => t(changeCopy[change])).join(", ") })}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      <MoreButton list={approvals} label={t("identities.application.moreApprovals")} />
    </div>
  );
}

function AlertHistory({ view }: { view: IdentityApplicationView }) {
  const { t, formatDateTime } = useTranslation();
  const alerts = useMore(view.alerts, view.alerts_next_cursor, (cursor) => api.identityApplicationAlerts(view.identity.id, cursor));
  return (
    <div>
      <h4 className="font-medium">{t("identities.application.alerts")}</h4>
      {alerts.denied ? (
        <p role="alert">{t("identities.application.historyDenied")}</p>
      ) : alerts.items.length === 0 ? (
        <p className="text-muted-foreground">{t("identities.application.noAlerts")}</p>
      ) : (
        <ul className="mt-1 grid gap-1">
          {alerts.items.map((alert) => (
            <li key={alert.id}>
              <StatusBadge vocabulary="delivery" value={alert.status} /> {alert.kind ?? alert.destination} · {formatDateTime(alert.created_at)}
            </li>
          ))}
        </ul>
      )}
      {alerts.emptyStretch && alerts.cursor && <p className="text-xs text-muted-foreground">{t("identities.application.moreAlertsEmptyStretch")}</p>}
      <MoreButton list={alerts} label={t("identities.application.moreAlerts")} />
    </div>
  );
}

function MoreButton({ list, label }: { list: { cursor?: string; busy: boolean; failed: boolean; more: () => Promise<void> }; label: string }) {
  const { t } = useTranslation();
  if (!list.cursor) return null;
  return (
    <div className="mt-1">
      <Button type="button" size="sm" variant="outline" loading={list.busy} onClick={() => void list.more()}>
        {label}
      </Button>
      {list.failed && <p className="text-xs text-destructive">{t("identities.application.moreFailed")}</p>}
    </div>
  );
}

function Fingerprint({ label, value }: { label: string; value: string }) {
  return (
    <div className="mt-1 grid gap-0.5">
      <span className="text-xs text-muted-foreground">{label}</span>
      <CredentialChip label={label} value={value} fullValue className="w-fit" />
    </div>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="font-medium text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

/** Asks the CA once more after it sent a certificate that the rule refused. */
function RetryRefused({ identityId }: { identityId: string }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [state, setState] = useState<{ busy: boolean; done?: boolean; error?: string }>({ busy: false });
  async function retry() {
    setState({ busy: true });
    try {
      const reviewedBy = { tenant_id: user?.tenant_id ?? "", subject: user?.subject ?? "" };
      await api.retryFirstIssuance(identityId, { reason: t("identities.issuance.tryAgain.reason") }, newIdempotencyKey(), reviewedBy);
      setState({ busy: false, done: true });
    } catch (err) {
      setState({ busy: false, error: err instanceof Error ? err.message : String(err) });
    }
  }
  return (
    <span className="mt-1 grid justify-items-start gap-1">
      <Button type="button" size="sm" disabled={state.busy || state.done} onClick={() => void retry()}>
        {t("identities.issuance.tryAgain")}
      </Button>
      {state.done && <span role="status">{t("identities.issuance.tryAgain.done")}</span>}
      {state.error && <span role="alert">{t("identities.issuance.tryAgain.failed", { reason: state.error })}</span>}
    </span>
  );
}
