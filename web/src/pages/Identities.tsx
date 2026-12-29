import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { Can, useCan } from "@/components/rbac";
import { useForm, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Link, useSearchParams } from "react-router-dom";
import type { MessageKey } from "@/i18n/messages";
import {
  api,
  ApiError,
  identityState,
  type BulkRevokeRequest,
  type BulkRevokeResult,
  type ConnectorDelivery,
  type GraphImpact,
  type Identity,
  type IdentityTransitionPreview,
  type NHIDecommissionRequest,
  type NHIDecommissionResponse,
  type Owner,
  type RotationRun,
  type TransitionTo,
} from "@/lib/api";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { useRuntimeOperationExecution } from "@/lib/capabilities";
import { useLifecycleAccess } from "@/lib/useLifecycleAccess";
import { apiProblemContext, apiProblemMessage } from "@/lib/apiProblem";
import { Dialog } from "@/components/Dialog";
import { IssuancePipeline } from "@/components/issuance";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { DetailDrawer } from "@/components/DetailDrawer";
import { IdentityActivityEvidence } from "@/pages/identities/IdentityActivityEvidence";
import { IdentityCertificateEvidence } from "@/pages/identities/IdentityCertificateEvidence";
import { connectorReceiptStatus, lifecycleStatus } from "@/lib/statusVocab";
import { unresolvedIssuance } from "@/lib/issuanceRequestRecovery";
import { IdentityApplicationPanel } from "@/pages/identities/IdentityApplicationPanel";
import { useLinkedSearch } from "@/lib/linkedSearch";
import { IdentityRevocationReport } from "@/pages/identities/IdentityRevocationReport";
import { RevokeCertificateInstead } from "@/pages/identities/RevokeCertificateInstead";
import { IdentityIssuerEvidence } from "@/pages/identities/IdentityIssuerEvidence";
import { IdentityRenewalHold } from "@/pages/identities/IdentityRenewalHold";
import { IdentityInstallationCheck } from "@/pages/identities/IdentityInstallationCheck";
import { PlannedRenewal } from "@/components/certs/PlannedRenewal";
import { IdentityRenewalFailure } from "@/pages/identities/IdentityRenewalFailure";
import { HeldByAgentLink } from "@/components/HeldByAgentLink";
import { ChangeProfileDialog } from "@/pages/identities/ChangeProfileDialog";
import { CloseSitesDialog, type SiteToClose } from "@/pages/identities/CloseSitesDialog";
import { HandOverDialog } from "@/pages/identities/HandOverDialog";
import { HandedOverSites } from "@/pages/identities/HandedOverSites";
import { Button, buttonVariants } from "@/components/ui/button";
import { RevocationApprovalWait } from "@/components/RevocationApprovalWait";
import { RevocationCommand, revocationApproval, type RevocationApproval } from "@/lib/revocationApproval";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { PageHeader } from "@/components/PageHeader";
import { formatDateTime as formatDateTimePolicy } from "@/i18n/format";
import { OtherIdentitiesNotice } from "@/components/OtherIdentitiesNotice";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { useLifetimeText } from "@/components/issuance/Lifetime";
import { graphNodeIdForIdentity, revocationReasons } from "@/lib/revocation";
import { LifecycleAutomationPanel } from "@/pages/identities/LifecycleAutomationPanel";
import { LifecycleApprovalRecovery } from "@/components/LifecycleApprovalRecovery";
import { lifecycleApproval, lifecycleCommandKey, type LifecycleApproval } from "@/lib/lifecycleCommand";
import { approvalRequestsQueryKey } from "@/lib/approvalQueue";

export { graphNodeIdForIdentity } from "@/lib/revocation";

/** action is a lifecycle transition offered for a given state. `to` is bound to the
 * OpenAPI-generated transition enum (TransitionTo), so the UI can never offer (or send)
 * a target the backend contract does not accept — drift here fails the build. */
interface Action {
  label: string;
  to: TransitionTo;
}

const lifecycleTargets: TransitionTo[] = ["issued", "deployed", "renewing", "revoked", "retired"];
const identityKinds = ["x509_certificate", "ssh_certificate", "ssh_key", "secret", "api_key", "workload_identity"] as const satisfies Identity["kind"][];
type KindFilter = "all" | Identity["kind"];
type DecommissionSignalType = NHIDecommissionRequest["signals"][number]["type"];
const decommissionFormSchema = z.object({
  signal: z.enum(["departure", "vendor_term", "inactivity"]),
  selector: z.enum(["owner", "identity"]),
  target: z.string().trim().min(1, "Enter the selected owner, identity, vendor, or cutoff."),
  reason: z.string().trim(),
});
type DecommissionFormValues = z.infer<typeof decommissionFormSchema>;
type BlastRadiusState = {
  error: string | null;
  impact: GraphImpact | null;
  loading: boolean;
  nodeId: string | null;
};

type PendingTransition = {
  status: string;
  id: string;
  name: string;
  to: TransitionTo;
  label: string;
  reason: string;
  destructive: boolean;
};

type TransitionPreviewState = {
  key: string;
  plan: IdentityTransitionPreview | null;
  loading: boolean;
  error: string | null;
};

// Restricted streams are empty, never loading. Keep the reference stable for memoized summaries.
const noDeliveries: ConnectorDelivery[] = [];
const noRotations: RotationRun[] = [];

const emptyBlastRadiusState: BlastRadiusState = {
  error: null,
  impact: null,
  loading: false,
  nodeId: null,
};

const kindCopy: Record<Identity["kind"], { title: string; description: string }> = {
  x509_certificate: {
    title: translateNow("source.x.509.certificate.identity.ac455e032b"),
    description: translateNow("source.a.tls.or.mtls.identity.whose.lifecycle.is.d720dfba65"),
  },
  ssh_certificate: {
    title: translateNow("source.ssh.certificate.identity.d5833485f8"),
    description: translateNow("source.a.short.lived.ssh.host.or.user.certificate.17848c47a5"),
  },
  ssh_key: {
    title: translateNow("source.ssh.key.identity.b8252e7aa8"),
    description: translateNow("source.a.standing.ssh.key.identity.that.should.be.6e4dc64176"),
  },
  secret: {
    title: translateNow("source.secret.identity.62453fba82"),
    description: translateNow("source.a.password.shared.secret.or.opaque.credent.b98b0c5e45"),
  },
  api_key: {
    title: translateNow("source.api.key.identity.bc78809131"),
    description: translateNow("source.an.api.token.or.service.key.identity.where.8f7b48a2e6"),
  },
  workload_identity: {
    title: translateNow("source.workload.identity.ebfedeba5e"),
    description: translateNow("source.a.service.job.agent.or.workload.identity.t.dcc4188b56"),
  },
};

function identityKindLabel(kind?: Identity["kind"]): string {
  switch (kind) {
    case "x509_certificate":
      return translateNow("identities.kind.x509");
    case "ssh_certificate":
      return translateNow("identities.kind.sshCertificate");
    case "ssh_key":
      return translateNow("identities.kind.sshKey");
    case "secret":
      return translateNow("identities.kind.secret");
    case "api_key":
      return translateNow("identities.kind.apiKey");
    case "workload_identity":
      return translateNow("identities.kind.workload");
    default:
      return translateNow("identities.kind.unknown");
  }
}

function titleCaseMachineValue(value?: string): string | null {
  const normalized = value?.trim().replace(/[_-]+/g, " ");
  if (!normalized) return null;
  return normalized.replace(/\b\w/g, (character) => character.toUpperCase());
}

function ownerLabel(owner?: Owner): string {
  return owner?.name?.trim() || translateNow("identities.owner.unavailable");
}

function ownerEnvironment(owner?: Owner): string | null {
  return titleCaseMachineValue(owner?.environment);
}

/** Revocation and retirement both require review and exact-name confirmation.
 * Publication, client enforcement, and retained history remain separate evidence. */
function isDestructive(to: TransitionTo): boolean {
  return to === "revoked" || to === "retired";
}

/** errorMessage renders an action error, special-casing a 429 so the user sees a
 * concrete retry hint (Retry-After) instead of a bare failure (SURFACE-007). */
function errorMessage(err: unknown): string {
  if (err instanceof ApiError && err.isRateLimited) {
    return err.retryAfterSeconds != null ? `Rate limited — please retry in ${err.retryAfterSeconds}s.` : "Rate limited — please retry shortly.";
  }
  return apiProblemContext(err, "Action failed");
}

/** actionsFor returns the lifecycle actions valid from a state — the UI mirror
 * of the orchestrator's transition table (issue → deploy → renew, revoke, and
 * retire). */
function actionsFor(state: string, unconfirmed = false): Action[] {
  switch (state) {
    case "requested":
      return [{ label: translateNow("source.issue.48dc76dfa2"), to: "issued" }];
    case "issued":
      return [
        // A certificate that is installed and not confirmed can be renewed at any time.
        // It is on its server already: Deploy would only mark it deployed unchecked.
        unconfirmed ? { label: translateNow("source.renew.90c1689b0b"), to: "renewing" } : { label: translateNow("source.deploy.4c236daafb"), to: "deployed" },
        { label: translateNow("source.revoke.87e6d00bbf"), to: "revoked" },
      ];
    case "deployed":
      return [
        { label: translateNow("source.renew.90c1689b0b"), to: "renewing" },
        { label: translateNow("source.revoke.87e6d00bbf"), to: "revoked" },
      ];
    case "renewal_failed":
      return [
        { label: translateNow("identities.lifecycle.retryRenewal"), to: "renewing" },
        { label: translateNow("source.revoke.87e6d00bbf"), to: "revoked" },
      ];
    case "issuing":
    case "issuance_failed":
    case "issuance_unconfirmed":
    case "renewing":
      return [{ label: translateNow("source.revoke.87e6d00bbf"), to: "revoked" }];
    case "revoked":
      return [{ label: translateNow("source.retire.da8597f3f2"), to: "retired" }];
    default:
      return [];
  }
}

function actionForTarget(state: string, target: TransitionTo, unconfirmed = false): Action | undefined {
  return actionsFor(state, unconfirmed).find((a) => a.to === target);
}

function terminalMessage(state: string): string | null {
  if (state === "handed_over") {
    return translateNow("handOver.terminal");
  }
  if (state === "revocation_pending" || state === "retirement_pending") {
    return translateNow("identities.lifecycle.terminalProjectionPending");
  }
  if (state === "retired") {
    return "Terminal state: retired identities have no valid next transition.";
  }
  if (state === "revoked") {
    return translateNow("identities.lifecycle.revokedState");
  }
  return null;
}

function evidenceTime(value: { created_at?: string; updated_at?: string }): number {
  const parsed = Date.parse(value.updated_at || value.created_at || "");
  return Number.isNaN(parsed) ? 0 : parsed;
}

function latestDeliveryByIdentity(deliveries: ConnectorDelivery[] | null): Map<string, ConnectorDelivery> {
  const out = new Map<string, ConnectorDelivery>();
  for (const receipt of deliveries ?? []) {
    if (!receipt.identity_id) continue;
    const current = out.get(receipt.identity_id);
    if (!current || evidenceTime(receipt) >= evidenceTime(current)) out.set(receipt.identity_id, receipt);
  }
  return out;
}

function latestRotationByIdentity(runs: RotationRun[] | null): Map<string, RotationRun> {
  const out = new Map<string, RotationRun>();
  for (const run of runs ?? []) {
    const current = out.get(run.identity_id);
    if (!current || evidenceTime(run) >= evidenceTime(current)) out.set(run.identity_id, run);
  }
  return out;
}

function shortFingerprint(value?: string): string {
  if (!value) return "-";
  return value.length <= 16 ? value : `${value.slice(0, 12)}...${value.slice(-8)}`;
}

function deliverySummary(identity: Identity, delivery: ConnectorDelivery | undefined, rotation: RotationRun | undefined, canReadDeliveries: boolean): string {
  const state = identityState(identity);
  // Historical work can remain pending after issuance has been stopped. Keep
  // that evidence available, but never describe a terminal identity as active.
  if (state === "revoked") return translateNow("identities.delivery.revoked");
  if (state === "retired") return translateNow("identities.delivery.retired");
  if (identity.inventory_state === "verify_failed") return translateNow("identities.application.state.verifyFailed");
  if (delivery && connectorReceiptStatus(delivery) === "verify_failed") return translateNow("identities.delivery.failed");
  if (rotation?.status === "running") return translateNow("identities.delivery.rotating");
  if (rotation?.status === "failed") return translateNow("identities.delivery.rotationFailed");
  if (rotation?.status === "succeeded" && !delivery) return translateNow("identities.delivery.rotationSucceeded");
  if (delivery?.status === "delivered" || delivery?.status === "verified") return translateNow("identities.delivery.delivered");
  if (delivery?.status === "failed" && delivery.reason === "plugin_surface_unconfigured") {
    return translateNow("identities.delivery.connectorSetup");
  }
  if (delivery?.status === "failed") return translateNow("identities.delivery.failed");
  if (delivery) return translateNow("identities.delivery.waiting");
  if (!canReadDeliveries) return translateNow("identities.evidence.deliveryRestricted");
  switch (state) {
    case "requested":
      return translateNow("identities.delivery.awaitingIssue");
    case "issuing":
      return translateNow("identities.application.state.issuing");
    case "issuance_failed":
      return translateNow("identities.application.state.failed");
    case "issuance_unconfirmed":
      return translateNow("identities.application.state.unconfirmed");
    case "issued":
      return translateNow("identities.delivery.readyToDeploy");
    case "deployed":
      return translateNow("identities.delivery.noReceipt");
    case "renewing":
      return translateNow("identities.delivery.rotating");
    default:
      return translateNow("identities.delivery.noReceipt");
  }
}

function connectorReasonSummary(reason?: string, detail?: string): string {
  if (reason === "plugin_surface_unconfigured") return translateNow("identities.delivery.connectorSetupShort");
  return titleCaseMachineValue(reason || detail) || translateNow("identities.delivery.noReason");
}

function transitionNotice(to: TransitionTo): string {
  return `${to} request accepted. Idempotency-Key protects retried submissions from duplicate execution; downstream outbox delivery receipts update asynchronously.`;
}

function deniedKey(id: string, to: TransitionTo): string {
  return `${id}:${to}`;
}

function transitionPreviewKey(id: string, to: TransitionTo, reason: string, subjectCSRPEM = ""): string {
  return JSON.stringify([id, to, reason.trim(), subjectCSRPEM.trim()]);
}

function decommissionInputLabelKey(
  type: DecommissionSignalType,
  selector: DecommissionFormValues["selector"],
):
  | "identities.decommission.vendor"
  | "identities.decommission.inactiveBefore"
  | "identities.decommission.ownerSubject"
  | "identities.decommission.exactIdentity" {
  if (type === "vendor_term") return "identities.decommission.vendor";
  if (type === "inactivity") return "identities.decommission.inactiveBefore";
  return selector === "identity" ? "identities.decommission.exactIdentity" : "identities.decommission.ownerSubject";
}

function localDateTimeToISO(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toISOString();
}

function displayValue(value: unknown): string {
  if (value == null) return "-";
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function attributeRows(identity: Identity): Array<[string, string]> {
  return (
    Object.entries(identity.attributes ?? {})
      // The typed hold section already names the target, time and reason. Keep
      // the raw attribute only for responses that lack the structured field.
      .filter(([key]) => key !== "renewal_paused" || !Array.isArray(identity.renewal_paused))
      .map(([key, value]) => [key, displayValue(value)])
  );
}

export function Identities() {
  const { t } = useTranslation();
  const lifetimeText = useLifetimeText();
  const { user } = useAuth();
  const createAuthority = useRuntimeOperationExecution("createIdentity");
  const transitionAuthority = useRuntimeOperationExecution("transitionIdentity");
  const { transitionReason, selectionReason } = useLifecycleAccess();
  const requestAuthority = useRuntimeOperationExecution("openIssuanceRequest");
  // Direct issuance creates an identity and then requests its issuance. The
  // authenticated shell must prove both operations and their combined rights.
  const canIssue =
    createAuthority.runnable &&
    transitionAuthority.runnable &&
    (!createAuthority.enforced || (hasPermission(user, "identities:write") && hasPermission(user, "certs:issue")));
  const canRequest = requestAuthority.runnable && (!requestAuthority.enforced || hasPermission(user, "certs:request"));
  const queryClient = useQueryClient();
  const [actionError, setError] = useState<string | null>(null);
  // Whether the person chose to end the identity, when its certificate could be replaced instead.
  const [endChosen, setEndChosen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [deniedTransitions, setDeniedTransitions] = useState<Record<string, string>>({});
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedId = searchParams.get("identity");
  const setSelectedId = useCallback(
    (id: string | null) => {
      setSearchParams((current) => {
        const next = new URLSearchParams(current);
        if (id) next.set("identity", id);
        else next.delete("identity");
        return next;
      });
    },
    [setSearchParams],
  );
  // Acceptance and outbox completion are different moments. Keep the inventory,
  // open drawer and projected receipts live, using the shared visible-tab gate.
  const statusSummary = useApiQuery(
    ["identity-status-summary", user?.tenant_id, user?.subject, (user?.permissions ?? []).join("|")],
    api.identityStatusSummary,
    {
      retry: false,
      live: { intervalMs: 30_000 },
    },
  );
  // The whole list, for names and for what needs attention. The grid below reads its own
  // page every ten seconds, so more than one page of these can wait a minute.
  const inventory = useApiQuery(["identities"], () => api.identities(), {
    live: { intervalMs: (statusSummary.data?.total ?? 0) > 1000 ? 60_000 : 10_000 },
  });
  const canReadOwners = useCan("owners:read");
  const canReadDeliveries = useCan("connectors:read");
  const canReadRotations = useCan("lifecycle:read");
  const ownerQuery = useApiQuery(["owners"], api.owners, { enabled: canReadOwners });
  const deliveryQuery = useApiQuery(["connector-deliveries", { limit: 50 }], () => api.connectorDeliveries({ limit: 50 }), {
    enabled: canReadDeliveries,
    live: { intervalMs: 10_000 },
  });
  const rotationQuery = useApiQuery(["rotation-runs", { limit: 50 }], () => api.rotationRuns({ limit: 50 }), {
    enabled: canReadRotations,
    live: { intervalMs: 10_000 },
  });
  const identityDetail = useApiQuery(["identity", selectedId], () => api.getIdentity(selectedId!), {
    enabled: selectedId !== null,
    live: { intervalMs: 10_000 },
  });
  const items = inventory.data;
  const owners = canReadOwners ? ownerQuery.data : null;
  const error = actionError ?? inventory.error;
  const deliveryReceipts = canReadDeliveries ? (deliveryQuery.data?.items ?? null) : noDeliveries;
  const rotationRuns = canReadRotations ? (rotationQuery.data?.items ?? null) : noRotations;
  const evidenceError = (canReadDeliveries ? deliveryQuery.error : null) ?? (canReadRotations ? rotationQuery.error : null);
  const evidencePartial = Boolean((canReadDeliveries && deliveryQuery.data?.next_cursor) || (canReadRotations && rotationQuery.data?.next_cursor));
  const evidenceNotice = evidenceError
    ? translateNow("source.delivery.evidence.failed.to.load.2625e33346")
    : !deliveryReceipts || !rotationRuns
      ? translateNow("source.loading.delivery.evidence.7f2cdadedd")
      : evidencePartial
        ? translateNow("identities.evidence.partialSummary")
        : null;
  const detail = identityDetail.data ?? items?.find((identity) => identity.id === selectedId) ?? null;
  const detailLoading = identityDetail.loading && selectedId !== null;
  const detailError = identityDetail.errorValue ? apiProblemContext(identityDetail.errorValue, "Could not load identity detail") : null;
  const [transitionReasons, setTransitionReasons] = useState<Record<string, string>>({});
  const [showForm, setShowForm] = useState(false);
  // A destructive transition awaiting explicit confirmation (SURFACE-007). null
  // means no confirmation is pending.
  const [pending, setPending] = useState<PendingTransition | null>(null);
  const [pendingConfirmName, setPendingConfirmName] = useState("");
  const [pendingReason, setPendingReason] = useState("");
  // A requester's own CSR for an issue, so the key never has to be generated
  // in the control plane (and must not be, when the tenant turned that off).
  const [pendingCSR, setPendingCSR] = useState("");
  const previewRequestRef = useRef(0);
  const [transitionPreview, setTransitionPreview] = useState<TransitionPreviewState>({ key: "", plan: null, loading: false, error: null });
  const [approvalNotice, setApprovalNotice] = useState<LifecycleApproval | null>(null);
  const [approvalRestart, setApprovalRestart] = useState<{ fingerprint: string; requestId: string } | null>(null);
  const [query, setQuery] = useState("");
  useLinkedSearch(searchParams, setQuery);
  const [settledQuery, setSettledQuery] = useState("");
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [pageCursors, setPageCursors] = useState<string[]>([""]);
  const agentFilter = searchParams.get("agent") ?? "";
  const attentionFilter = ["ended", "failed", "held", "unconfirmed", "undelivered", "revoked", "lapsed"].includes(searchParams.get("attention") ?? "")
    ? (searchParams.get("attention") ?? "")
    : "";
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [bulkConfirmOpen, setBulkConfirmOpen] = useState(false);
  const [closingSites, setClosingSites] = useState<SiteToClose[] | null>(null);
  const [handingOver, setHandingOver] = useState<SiteToClose[] | null>(null);
  // A window opened from the identity's page has to sit inside that page's drawer, or the drawer covers it.
  const [closingInDrawer, setClosingInDrawer] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkReason, setBulkReason] = useState<BulkRevokeRequest["reason"]>("keyCompromise");
  const [bulkCommand] = useState(() => new RevocationCommand());
  const [bulkApproval, setBulkApproval] = useState<RevocationApproval | null>(null);
  const [bulkError, setBulkError] = useState<string | null>(null);
  const [bulkResult, setBulkResult] = useState<BulkRevokeResult | null>(null);
  const [bulkResultNames, setBulkResultNames] = useState<Record<string, string>>({});
  const {
    control: decommissionControl,
    register: registerDecommission,
    handleSubmit: handleDecommissionSubmit,
    setValue: setDecommissionValue,
    formState: { errors: decommissionErrors },
  } = useForm<DecommissionFormValues>({
    resolver: zodResolver(decommissionFormSchema),
    defaultValues: { signal: "departure", selector: "owner", target: "", reason: "" },
  });
  const decommissionType = useWatch({ control: decommissionControl, name: "signal" });
  const decommissionSelector = useWatch({ control: decommissionControl, name: "selector" });
  const [decommissionBusy, setDecommissionBusy] = useState(false);
  const [decommissionResult, setDecommissionResult] = useState<NHIDecommissionResponse | null>(null);
  const decommissionMore = useShowMore(decommissionResult?.items ?? [], 5);
  const [pendingImpact, setPendingImpact] = useState<BlastRadiusState>(emptyBlastRadiusState);
  const pendingConfirmRef = useRef<HTMLInputElement>(null);
  const pendingReturnFocusRef = useRef<HTMLButtonElement | null>(null);
  const bulkConfirmRef = useRef<HTMLButtonElement>(null);
  const impactRequestRef = useRef(0);
  useEffect(() => {
    const timer = setTimeout(() => setSettledQuery(query.trim()), 250);
    return () => clearTimeout(timer);
  }, [query]);
  const searchWaiting = query.trim() !== settledQuery;
  const searchCursor = pageCursors[pageCursors.length - 1] ?? "";
  const searchPage = useApiQuery(
    [
      "identity-search",
      user?.tenant_id,
      user?.subject,
      (user?.permissions ?? []).join("|"),
      settledQuery,
      kindFilter,
      searchCursor,
      agentFilter,
      attentionFilter,
    ],
    ({ signal }) =>
      api.identityPage({
        limit: 50,
        cursor: searchCursor || undefined,
        // The server answers a list by agent alone, without a search or a kind.
        ...(attentionFilter
          ? { attention: attentionFilter }
          : agentFilter
            ? { agent: agentFilter }
            : { query: settledQuery || undefined, kind: kindFilter === "all" ? undefined : kindFilter }),
        signal,
      }),
    { enabled: !searchWaiting, live: { intervalMs: 10_000 } },
  );
  const ownerByID = useMemo(() => new Map((owners ?? []).map((owner) => [owner.id, owner])), [owners]);
  // During the debounce, the old query is still cached. Never leave its rows
  // selectable under the new search text.
  const filteredItems = useMemo(() => (searchWaiting ? [] : (searchPage.data?.items ?? [])), [searchPage.data, searchWaiting]);
  const selectedRows = useMemo(() => filteredItems.filter((identity) => selectedIds.has(identity.id)), [filteredItems, selectedIds]);
  const latestDelivery = useMemo(() => latestDeliveryByIdentity(deliveryReceipts), [deliveryReceipts]);
  const latestRotation = useMemo(() => latestRotationByIdentity(rotationRuns), [rotationRuns]);

  const load = useCallback(async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["identities"] }),
      queryClient.invalidateQueries({ queryKey: ["identity-status-summary"] }),
      queryClient.invalidateQueries({ queryKey: ["identity-search"] }),
      queryClient.invalidateQueries({ queryKey: ["owners"] }),
      queryClient.invalidateQueries({ queryKey: ["identity"] }),
    ]);
  }, [queryClient]);

  const loadEvidence = useCallback(async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["connector-deliveries"] }),
      queryClient.invalidateQueries({ queryKey: ["rotation-runs"] }),
      queryClient.invalidateQueries({ queryKey: ["lifecycle-automation-plan"] }),
    ]);
  }, [queryClient]);

  const acceptIdentity = useCallback(
    async (identity: Identity) => {
      // Discard reads started before this actual mutation response, then publish
      // the returned state. The subsequent invalidation and live reads obtain the
      // asynchronous outcome; the browser never invents a completed transition.
      await Promise.all([queryClient.cancelQueries({ queryKey: ["identities"] }), queryClient.cancelQueries({ queryKey: ["identity", identity.id] })]);
      queryClient.setQueryData<Identity[]>(["identities"], (current) =>
        current?.some((item) => item.id === identity.id) ? current.map((item) => (item.id === identity.id ? identity : item)) : [...(current ?? []), identity],
      );
      queryClient.setQueryData(["identity", identity.id], identity);
    },
    [queryClient],
  );

  const openDetail = useCallback(
    (identity: Identity) => {
      setSelectedId(identity.id);
      // Opening a recently cached identity also asks the server for its current
      // state. A late response for a previously selected ID stays in its own key.
      void queryClient.invalidateQueries({ queryKey: ["identity", identity.id] });
    },
    [queryClient, setSelectedId],
  );

  const act = useCallback(
    async (id: string, to: TransitionTo, reason: string, plan: IdentityTransitionPreview, identityName?: string, subjectCSRPEM = ""): Promise<boolean> => {
      setBusyId(id);
      setError(null);
      setNotice(null);
      setApprovalNotice(null);
      try {
        const closedRequestId = approvalRestart?.fingerprint === plan.request_fingerprint ? approvalRestart.requestId : undefined;
        const updated = await api.transitionIdentity(
          id,
          to,
          reason.trim() || `${to} via UI`,
          subjectCSRPEM.trim() || undefined,
          lifecycleCommandKey(plan, closedRequestId),
          plan.expected_version,
        );
        const queued = to === "issued" && identityState(updated) === "issuing";
        if (updated.id !== id || (!queued && identityState(updated) !== to)) {
          throw new Error(
            translateNow("identities.lifecycle.verificationFailed", {
              actual: identityState(updated) || "unknown",
              expected: to,
            }),
          );
        }
        await acceptIdentity(updated);
        await load();
        await loadEvidence();
        setNotice(
          queued
            ? translateNow("identities.issuance.accepted", { name: identityName || updated.name || id })
            : translateNow("identities.lifecycle.verified", {
                identity: identityName || updated.name || id,
                state: to,
                detail: transitionNotice(to),
              }),
        );
        setDeniedTransitions((current) => {
          const next = { ...current };
          delete next[deniedKey(id, to)];
          return next;
        });
        return true;
      } catch (err) {
        setApprovalNotice(lifecycleApproval(err));
        if (err instanceof ApiError && err.status === 403) {
          setDeniedTransitions((current) => ({ ...current, [deniedKey(id, to)]: apiProblemMessage(err, "Transition denied") }));
        }
        setError(errorMessage(err));
        return false;
      } finally {
        setBusyId(null);
        void queryClient.invalidateQueries({ queryKey: approvalRequestsQueryKey });
      }
    },
    [acceptIdentity, approvalRestart, load, loadEvidence, queryClient],
  );

  /** request runs a transition immediately, EXCEPT a destructive one (revoke/retire)
   * which is first parked in `pending` so the user must confirm it in a dialog that
   * names the credential (SURFACE-007). */
  function clearPending() {
    setEndChosen(false);
    const returnTarget = pendingReturnFocusRef.current;
    impactRequestRef.current += 1;
    previewRequestRef.current += 1;
    setPending(null);
    setPendingConfirmName("");
    setPendingReason("");
    setPendingCSR("");
    setTransitionPreview({ key: "", plan: null, loading: false, error: null });
    setApprovalNotice(null);
    setApprovalRestart(null);
    setPendingImpact(emptyBlastRadiusState);
    if (returnTarget) {
      requestAnimationFrame(() => {
        if (document.contains(returnTarget)) returnTarget.focus();
      });
    }
  }

  const loadBlastRadius = useCallback((identity: Identity) => {
    const nodeId = graphNodeIdForIdentity(identity);
    const requestID = impactRequestRef.current + 1;
    impactRequestRef.current = requestID;

    if (!nodeId) {
      setPendingImpact({
        nodeId: null,
        impact: null,
        loading: false,
        error: "Blast-radius impact unavailable: no graph node mapping for this identity.",
      });
      return;
    }

    setPendingImpact({ nodeId, impact: null, loading: true, error: null });
    api
      .graphBlastRadius(nodeId)
      .then((impact) => {
        if (impactRequestRef.current === requestID) {
          setPendingImpact({ nodeId, impact, loading: false, error: null });
        }
      })
      .catch((err) => {
        if (impactRequestRef.current === requestID) {
          setPendingImpact({
            nodeId,
            impact: null,
            loading: false,
            error: apiProblemContext(err, "Blast-radius impact unavailable"),
          });
        }
      });
  }, []);

  const reviewTransition = useCallback(async (transition: PendingTransition, reason: string, subjectCSRPEM = "") => {
    // Closing and reopening can reuse an identical command key. Only the
    // latest read may describe the signing outcome in the active dialog.
    const requestID = ++previewRequestRef.current;
    const key = transitionPreviewKey(transition.id, transition.to, reason, subjectCSRPEM);
    setTransitionPreview({ key, plan: null, loading: true, error: null });
    setApprovalNotice(null);
    try {
      const reasonText = reason.trim() || `${transition.to} via UI`;
      const csr = subjectCSRPEM.trim();
      const plan = csr
        ? await api.previewIdentityTransition(transition.id, transition.to, reasonText, csr)
        : await api.previewIdentityTransition(transition.id, transition.to, reasonText);
      if (previewRequestRef.current !== requestID) return;
      setTransitionPreview({ key, plan, loading: false, error: null });
    } catch (err) {
      if (previewRequestRef.current !== requestID) return;
      setTransitionPreview({
        key,
        plan: null,
        loading: false,
        error: apiProblemContext(err, translateNow("identities.lifecycle.previewFailed")),
      });
    }
  }, []);

  const request = useCallback(
    (identity: Identity, to: TransitionTo, label: string, reason?: string) => {
      const destructive = isDestructive(to);
      const requestedReason = reason?.trim() || "";
      const reviewedReason =
        to === "revoked"
          ? revocationReasons.includes(requestedReason as BulkRevokeRequest["reason"])
            ? requestedReason
            : "unspecified"
          : requestedReason || (to === "retired" ? "operator requested retirement" : `${to} via UI`);
      const transition: PendingTransition = { status: identity.status, id: identity.id, name: identity.name, to, label, reason: reviewedReason, destructive };
      // LifecycleAutomationPanel can start this review without the identity
      // drawer already being open. The reviewed-action dialog is intentionally
      // owned by that drawer, so bind the exact row before setting `pending`;
      // otherwise the button looks enabled but renders no review surface.
      setSelectedId(identity.id);
      setPendingConfirmName("");
      setPendingReason(reviewedReason);
      setPendingCSR("");
      setPending(transition);
      setApprovalNotice(null);
      setApprovalRestart(null);
      setError(null);
      setPendingImpact(emptyBlastRadiusState);
      void reviewTransition(transition, reviewedReason);
      if (destructive) {
        loadBlastRadius(identity);
      }
    },
    [loadBlastRadius, reviewTransition, setSelectedId],
  );

  /** runBulkRevoke sends ONE bulk revocation request for the selected
   * identities (no client-side fan-out); the server reports revoked, skipped,
   * and failed per item. */
  async function runBulkRevoke() {
    const ids = selectedRows.map((identity) => identity.id);
    if (ids.length === 0) return;
    const namesByID = Object.fromEntries(selectedRows.map((identity) => [identity.id, identity.name]));
    setBulkBusy(true);
    setBulkError(null);
    setBulkResult(null);
    setBulkResultNames({});
    try {
      const result = await api.bulkRevokeIdentities(
        { identity_ids: ids, reason: bulkReason },
        bulkCommand.keyFor([...ids].sort().join(",") + "|" + bulkReason),
      );
      bulkCommand.renew();
      setBulkApproval(null);
      // Preserve the exact reviewed ID/name pair. A refresh after the mutation
      // can return a different cursor page, so it cannot label this result.
      setBulkResultNames(namesByID);
      setBulkResult(result);
      setSelectedIds(new Set());
      setBulkConfirmOpen(false);
      await load();
      await loadEvidence();
    } catch (err) {
      const approval = revocationApproval(err);
      setBulkApproval(approval);
      setBulkError(approval ? null : apiProblemMessage(err, "Bulk revoke failed"));
    } finally {
      setBulkBusy(false);
    }
  }

  async function runDecommission(values: DecommissionFormValues) {
    const { signal: type, selector, target: value, reason } = values;
    const signal: NHIDecommissionRequest["signals"][number] =
      type === "vendor_term"
        ? { type: "vendor_term", vendor_name: value, evidence_refs: ["ui:identities/decommission"] }
        : type === "inactivity"
          ? { type: "inactivity", inactive_before: localDateTimeToISO(value), evidence_refs: ["ui:identities/decommission"] }
          : selector === "identity"
            ? { type: "departure", identity_id: value, evidence_refs: ["ui:identities/decommission"] }
            : { type: "departure", subject: value, evidence_refs: ["ui:identities/decommission"] };
    setDecommissionBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await api.decommissionNHI({
        reason: reason || `${type} decommission via UI`,
        signals: [signal],
      });
      setDecommissionResult(result);
      if (result.summary.total_matched > 0) {
        await load();
        await loadEvidence();
        setNotice(
          `NHI decommission accepted: ${result.summary.revoked} revoked, ${result.summary.retired} retired, ${result.summary.refused} refused, ${result.summary.skipped} skipped.`,
        );
      }
    } catch (err) {
      setError(apiProblemContext(err, "NHI decommission failed"));
    } finally {
      setDecommissionBusy(false);
    }
  }

  const identityColumns = useMemo<Array<DataGridColumn<Identity>>>(
    () => [
      {
        id: "name",
        header: "Name",
        sortable: true,
        cell: (identity) => (
          <span className="grid gap-0.5">
            <span className="font-medium">{identity.name}</span>
            <span className="text-xs text-muted-foreground">{identityKindLabel(identity.kind)}</span>
            {identity.install_refusal ? (
              <span className="text-xs font-medium text-foreground">
                {translateNow(identity.install_refusal.renewal ? "identities.renewalNotInstalled" : "identities.notInstalledYet", {
                  detail: identity.install_refusal.detail,
                })}
              </span>
            ) : (
              identity.installed_on && (
                <span className="text-xs text-muted-foreground">
                  {translateNow("identities.installedOn", {
                    place: [identity.installed_on.server, identity.installed_on.destination, identity.installed_on.address].filter(Boolean).join(" · "),
                  })}
                </span>
              )
            )}
            <PlannedRenewal identityId={identity.id} />
          </span>
        ),
      },
      {
        id: "owner",
        header: "Owner",
        cell: (identity) => {
          const owner = ownerByID.get(identity.owner_id);
          const environment = ownerEnvironment(owner);
          return (
            <span className="grid gap-0.5">
              <span className="font-medium">
                {identity.owner_id
                  ? canReadOwners
                    ? ownerLabel(owner)
                    : translateNow("identities.owner.restricted")
                  : translateNow("identities.owner.unassigned")}
              </span>
              {environment && <span className="text-xs text-muted-foreground">{environment}</span>}
            </span>
          );
        },
      },
      {
        id: "state",
        header: "State",
        cell: (identity) =>
          identity.terminal_pending ? (
            <StatusBadge value="pending" label={translateNow("identities.lifecycle.terminalPendingLabel")} tone="warning" />
          ) : (
            <StatusBadge vocabulary="lifecycle" value={identityState(identity)} />
          ),
      },
      {
        id: "delivery",
        header: "Delivery evidence",
        cell: (identity) => (
          <span className="text-muted-foreground">
            {identity.replaced_by_identity_id && <span className="block font-medium text-foreground">{t("identities.replacedByAnother")}</span>}
            {["x509_certificate", "x509"].includes(identity.kind) && identity.inventory_state && !identity.replaced_by_identity_id && (
              <>
                <StatusBadge className="me-2" vocabulary="inventory" value={identity.inventory_state} />{" "}
              </>
            )}
            {evidenceNotice ?? deliverySummary(identity, latestDelivery.get(identity.id), latestRotation.get(identity.id), canReadDeliveries)}
            {identity.installation_check && (
              <span className="block text-xs font-medium text-foreground">{translateNow("identities.installationCheck.row")}</span>
            )}
            {(!canReadDeliveries || !canReadRotations) && (
              <span className="block text-xs text-muted-foreground">{translateNow("identities.evidence.limited")}</span>
            )}
          </span>
        ),
      },
      {
        id: "actions",
        header: "Actions",
        cell: (identity) => (
          <Button type="button" size="sm" variant="outline" onClick={() => openDetail(identity)}>
            {translateNow("source.view.details.d1bf045bb5")}
          </Button>
        ),
      },
    ],
    [canReadOwners, canReadDeliveries, canReadRotations, evidenceNotice, latestDelivery, latestRotation, openDetail, ownerByID, t],
  );

  const observedSigning = transitionPreview.plan?.observed_status ?? pending?.status;
  const signingUnresolved = observedSigning && unresolvedIssuance(observedSigning);
  // A revocation of an identity whose site keeps running asks first what the person wants.
  const choosingEnd = Boolean(pending?.to === "revoked" && transitionPreview.plan?.ready && transitionPreview.plan.served_certificate_id && !endChosen);
  function closeSitesDialog(inDrawer: boolean) {
    if (handingOver && closingInDrawer === inDrawer) {
      return (
        <HandOverDialog
          sites={handingOver}
          onClose={() => setHandingOver(null)}
          onChanged={() => {
            setSelectedIds(new Set());
            void load();
            void loadEvidence();
          }}
        />
      );
    }
    if (!closingSites || closingInDrawer !== inDrawer) return null;
    return (
      <CloseSitesDialog
        sites={closingSites}
        onClose={() => setClosingSites(null)}
        onChanged={() => {
          setSelectedIds(new Set());
          void load();
          void loadEvidence();
        }}
      />
    );
  }

  return (
    <section aria-labelledby="identities-heading">
      <PageHeader
        titleId="identities-heading"
        title={t("identities.page.title")}
        description={t("identities.page.answer")}
        technicalDetails={t("identities.page.details")}
        actions={
          <>
            <a className={buttonVariants()} href="#identity-search">
              {t("identities.find.action")}
            </a>
            <Link className={buttonVariants({ variant: "outline" })} to="/identities/all">
              {t("allIdentities.title")}
            </Link>
            {canIssue ? (
              <Button type="button" variant="outline" onClick={() => setShowForm((visible) => !visible)}>
                {t("identities.add.action")}
              </Button>
            ) : canRequest ? (
              <Link className={buttonVariants({ variant: "outline" })} to="/request">
                {t("nav.item.requestCredential")}
              </Link>
            ) : null}
          </>
        }
      />

      {statusSummary.error ? (
        <ErrorState title={t("identities.health.title")}>
          {t("identities.health.unavailable")}{" "}
          <Button type="button" variant="outline" size="sm" onClick={() => statusSummary.refetch()}>
            {t("identities.health.retry")}
          </Button>
        </ErrorState>
      ) : statusSummary.data ? (
        <IssuancePipeline counts={statusSummary.data.by_status} />
      ) : (
        <LoadingState>{t("identities.health.loading")}</LoadingState>
      )}

      <Can permission="lifecycle:read" fallback={<p className="mb-4 text-sm text-muted-foreground">{t("identities.automation.restricted")}</p>}>
        <LifecycleAutomationPanel
          transitionReason={transitionReason}
          selectionReason={selectionReason}
          onAccepted={async (identity) => {
            await acceptIdentity(identity);
            await Promise.all([load(), loadEvidence()]);
          }}
          failedIssuance={
            items?.find((item) => item.inventory_state === "issuance_failed") ?? filteredItems.find((item) => item.inventory_state === "issuance_failed")
          }
          hasFailedIssuance={(statusSummary.data?.by_status.issuance_failed ?? 0) > 0}
          failedCheck={
            items?.find((item) => item.inventory_state === "verify_failed") ?? filteredItems.find((item) => item.inventory_state === "verify_failed")
          }
          onReviewRenewal={(identity, label, reason) => request(identity, "renewing", label, reason)}
        />
      </Can>

      {showForm && canIssue && (
        <NewIdentityForm
          owners={owners ?? []}
          onDone={async (issued) => {
            await acceptIdentity(issued);
            setShowForm(false);
            setSelectedId(issued.id);
            setNotice(
              issued.status === "issuing"
                ? t("identities.issuance.accepted", { name: issued.name })
                : issued.name.startsWith("*.") && issued.status === "issued"
                  ? `${t("identities.wildcard.issued", { name: issued.name })} ${t("identities.wildcard.issuedNext")}`
                  : null,
            );
            void load();
            void loadEvidence();
          }}
        />
      )}

      {notice && (
        <p role="status" className="mb-3 text-sm text-status-success">
          {notice}
        </p>
      )}

      {selectedRows.length > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-3 rounded-md border border-border bg-muted px-3 py-2 text-sm">
          <span className="font-medium">
            {selectedRows.length} {translateNow("source.selected.d7cbbb688b")}
          </span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => {
              setBulkError(null);
              setBulkConfirmOpen(true);
            }}
          >
            {translateNow("source.bulk.revoke.selected.53f4891ce3")}
          </Button>
          <Can permission="identities:write">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                setClosingInDrawer(false);
                setClosingSites(selectedRows.map((identity) => ({ id: identity.id, name: identity.name })));
              }}
            >
              {t("closeSites.actionMany")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                setClosingInDrawer(false);
                setHandingOver(selectedRows.map((identity) => ({ id: identity.id, name: identity.name })));
              }}
            >
              {t("handOver.actionMany")}
            </Button>
          </Can>
          <Button type="button" size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
            {translateNow("source.clear.selection.cea4d2e010")}
          </Button>
        </div>
      )}

      {closeSitesDialog(false)}

      {bulkConfirmOpen && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setBulkConfirmOpen(false)}
          titleId="bulk-revoke-title"
          descriptionId="bulk-revoke-desc"
          initialFocusRef={bulkConfirmRef}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative w-full max-w-xl rounded-panel border border-destructive/40 bg-card p-4 text-sm shadow-elevation2"
        >
          <h2 id="bulk-revoke-title" className="text-title font-semibold text-destructive">
            {translateNow("source.revoke.87e6d00bbf")} {selectedRows.length} {translateNow("source.selected.identities.a829228e71")}
          </h2>
          <p id="bulk-revoke-desc" className="mt-1 text-destructive">
            {translateNow("source.this.submits.a.single.bulk.revocation.requ.ab3df219e2")} {selectedRows.length} selected identities; the server reports
            revoked, skipped, and failed per item. Connector and downstream delivery still complete asynchronously through the outbox.
          </p>
          <p className="mt-2">{translateNow("identities.revocation.ends.bulk")}</p>
          <label className="mt-3 grid gap-1 text-sm font-medium text-destructive" htmlFor="identity-bulk-revoke-reason">
            {translateNow("source.revocation.reason.b11670420f")}
            <select
              id="identity-bulk-revoke-reason"
              value={bulkReason}
              onChange={(event) => setBulkReason(event.target.value as BulkRevokeRequest["reason"])}
              className="min-h-9 rounded-control border border-destructive/40 bg-background px-3 py-2 text-sm font-normal text-foreground"
            >
              {revocationReasons.map((reason) => (
                <option key={reason} value={reason}>
                  {reason}
                </option>
              ))}
            </select>
          </label>
          {bulkError && <p className="mt-3 text-sm font-medium text-risk-critical">{bulkError}</p>}
          <RevocationApprovalWait
            approval={bulkApproval}
            onAskAgain={() => {
              bulkCommand.renew();
              setBulkApproval(null);
            }}
          />
          <div className="mt-3 flex gap-2">
            <Button ref={bulkConfirmRef} type="button" size="sm" variant="destructive" loading={bulkBusy} onClick={() => void runBulkRevoke()}>
              {bulkApproval && !bulkApproval.closed ? t("revocationApproval.finish") : translateNow("source.confirm.bulk.revoke.d613327838")}
            </Button>
            <Button type="button" size="sm" variant="ghost" disabled={bulkBusy} onClick={() => setBulkConfirmOpen(false)}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
          </div>
        </Dialog>
      )}

      {bulkResult && (
        <div role="status" className="mb-3 rounded-md border border-border p-3 text-sm">
          <p className="font-medium">
            {translateNow("source.revoked.f6f738d043")} {bulkResult.total_revoked} {translateNow("source.of.28391d3bc6")} {bulkResult.total_matched}{" "}
            {translateNow("source.skipped.22a5b0caf3")} {bulkResult.total_skipped}
            {translateNow("source.failed.ff18811f27")} {bulkResult.total_failed})
          </p>
          {bulkResult.items.some((item) => item.status !== "revoked") && (
            <ul className="mt-2 space-y-1">
              {bulkResult.items
                .filter((item) => item.status !== "revoked")
                .map((item) => (
                  <li key={item.id}>
                    {bulkResultNames[item.id] ?? item.id} {item.status}
                    {item.error ? translateNow("source.value1.92dd63d2f3", { value1: item.error }) : ""}
                  </li>
                ))}
            </ul>
          )}
        </div>
      )}

      {!items && !error && <LoadingState>{translateNow("source.loading.identities.45d7e0b5b9")}</LoadingState>}
      {error && !pending && <ErrorState title={translateNow("source.identity.action.failed.5e3283fa66")}>{error}</ErrorState>}

      {items && items.length === 0 && !(showForm && canIssue) && (
        <EmptyState
          title={t("identities.emptyTitle")}
          ctaTo={canIssue ? "/wizard" : canRequest ? "/request" : undefined}
          ctaLabel={canIssue ? "Set up your first certificate" : canRequest ? t("nav.item.requestCredential") : undefined}
        >
          {canIssue
            ? translateNow("source.issue.your.first.certificate.to.start.trac.355cebb739")
            : canRequest
              ? t("identities.issue.requestInstead")
              : t("identities.issue.unavailable")}
        </EmptyState>
      )}

      {items && <OtherIdentitiesNotice shown={items.length} />}

      {items && items.length > 0 && (
        <div id="manual-lifecycle-transitions" className="space-y-3">
          {attentionFilter && (
            <p role="status" className="flex flex-wrap items-center gap-2 rounded-control border border-border bg-muted/30 px-3 py-2 text-sm">
              <span>{t(`identities.attentionFilter.${attentionFilter}` as MessageKey)}</span>
              <Link to="/identities" className="font-medium text-brand-accent underline">
                {t("identities.agentFilter.clear")}
              </Link>
            </p>
          )}
          {agentFilter && (
            <p role="status" className="flex flex-wrap items-center gap-2 rounded-control border border-border bg-muted/30 px-3 py-2 text-sm">
              <span>{t("identities.agentFilter", { agent: agentFilter })}</span>
              <Link to="/identities" className="font-medium text-brand-accent underline">
                {t("identities.agentFilter.clear")}
              </Link>
            </p>
          )}
          <DataGrid
            ariaLabel="Credential identities and their lifecycle state"
            rows={filteredItems}
            columns={identityColumns}
            getRowId={(identity) => identity.id}
            toolbar={
              <div id="identity-search" className="grid w-full gap-3 sm:grid-cols-[minmax(14rem,1fr)_minmax(11rem,14rem)] sm:items-end">
                <label className="grid gap-1 text-sm font-medium" htmlFor="identity-search-input">
                  {t("identities.search.label")}
                  <input
                    id="identity-search-input"
                    type="search"
                    value={query}
                    maxLength={256}
                    onChange={(event) => {
                      setQuery(event.target.value);
                      setPageCursors([""]);
                      setSelectedIds(new Set());
                    }}
                    className="ui-input"
                    placeholder={t("identities.search.placeholder")}
                  />
                </label>
                <label className="grid gap-1 text-sm font-medium" htmlFor="identity-kind-filter">
                  {t("identities.filter.type")}
                  <select
                    id="identity-kind-filter"
                    value={kindFilter}
                    onChange={(event) => {
                      setKindFilter(event.target.value as KindFilter);
                      setPageCursors([""]);
                      setSelectedIds(new Set());
                    }}
                    className="ui-input"
                  >
                    <option value="all">{t("identities.filter.allTypes")}</option>
                    {identityKinds.map((kind) => (
                      <option key={kind} value={kind}>
                        {identityKindLabel(kind)}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            }
            selection={{
              selectedIds,
              onSelectedIdsChange: setSelectedIds,
              getRowLabel: (identity) => identity.name,
            }}
            pagination={
              <div className="flex items-center justify-end gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={pageCursors.length === 1 || searchWaiting || searchPage.loading}
                  onClick={() => {
                    setPageCursors((current) => current.slice(0, -1));
                    setSelectedIds(new Set());
                  }}
                >
                  {t("owners.cockpit.queue.previous")}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={!searchPage.data?.next_cursor || searchWaiting || searchPage.loading}
                  onClick={() => {
                    setPageCursors((current) => [...current, searchPage.data!.next_cursor!]);
                    setSelectedIds(new Set());
                  }}
                >
                  {t("owners.cockpit.queue.next")}
                </Button>
              </div>
            }
            state={searchWaiting || searchPage.loading ? "loading" : searchPage.error ? "error" : filteredItems.length === 0 ? "empty" : "ready"}
            stateTitle={t("identities.search.emptyTitle")}
            stateMessage={searchPage.error ?? t("identities.search.emptyBody")}
          />
        </div>
      )}

      <details className="group mb-4 border-y border-border py-4">
        <summary className="cursor-pointer list-none font-medium text-foreground marker:hidden">
          {t("identities.evidence.open")}
          <span className="ms-2 text-xs font-normal text-muted-foreground group-open:hidden">{t("identities.evidence.openHint")}</span>
          <span className="ms-2 hidden text-xs font-normal text-muted-foreground group-open:inline">{t("identities.evidence.closeHint")}</span>
        </summary>
        <DeliveryEvidencePanel
          identities={items ?? []}
          deliveries={deliveryReceipts}
          rotations={rotationRuns}
          error={evidenceError}
          partial={evidencePartial}
          notice={evidenceNotice}
        />
      </details>

      <section aria-labelledby="decommission-heading" className="mb-3 border-y border-border py-4">
        <div>
          <h2 id="decommission-heading" className="text-title font-semibold">
            {t("identities.decommission.heading")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("identities.decommission.description")}</p>
        </div>
        <details className="group mt-3">
          <summary className="cursor-pointer list-none font-medium text-brand-accent marker:hidden">
            {t("identities.decommission.open")}
            <span aria-hidden="true" className="ms-2 text-muted-foreground group-open:hidden">
              +
            </span>
            <span aria-hidden="true" className="ms-2 hidden text-muted-foreground group-open:inline">
              −
            </span>
          </summary>
          <form
            aria-label={t("identities.decommission.ariaLabel")}
            className="mt-3 grid gap-3 md:grid-cols-2 xl:grid-cols-[minmax(9rem,11rem)_minmax(9rem,11rem)_1fr_1fr_auto]"
            onSubmit={handleDecommissionSubmit((values) => void runDecommission(values))}
          >
            <label className="grid gap-1 text-sm font-medium" htmlFor="nhi-decommission-type">
              {t("identities.decommission.signal")}
              <select
                id="nhi-decommission-type"
                className="ui-input"
                {...registerDecommission("signal", {
                  onChange: () => {
                    setDecommissionValue("target", "");
                    setDecommissionValue("selector", "owner");
                    setDecommissionResult(null);
                  },
                })}
              >
                <option value="departure">{t("identities.decommission.departure")}</option>
                <option value="vendor_term">{t("identities.decommission.vendorTerm")}</option>
                <option value="inactivity">{t("identities.decommission.inactivity")}</option>
              </select>
            </label>
            {decommissionType === "departure" && (
              <label className="grid gap-1 text-sm font-medium" htmlFor="nhi-decommission-selector">
                {t("identities.decommission.findBy")}
                <select
                  id="nhi-decommission-selector"
                  className="ui-input"
                  {...registerDecommission("selector", {
                    onChange: () => {
                      setDecommissionValue("target", "");
                      setDecommissionResult(null);
                    },
                  })}
                >
                  <option value="owner">{t("identities.decommission.ownerSubject")}</option>
                  <option value="identity">{t("identities.decommission.exactIdentity")}</option>
                </select>
              </label>
            )}
            <label className="grid gap-1 text-sm font-medium" htmlFor="nhi-decommission-target">
              {t(decommissionInputLabelKey(decommissionType, decommissionSelector))}
              <input
                id="nhi-decommission-target"
                className="ui-input"
                type={decommissionType === "inactivity" ? "datetime-local" : "text"}
                {...registerDecommission("target")}
                placeholder={
                  decommissionType === "vendor_term"
                    ? translateNow("source.acme.saas.5d97e28912")
                    : decommissionType === "departure" && decommissionSelector === "owner"
                      ? translateNow("source.alice.example.com.ff8d9819fc")
                      : undefined
                }
              />
              {decommissionErrors.target && (
                <span role="alert" className="text-status-danger">
                  {decommissionErrors.target.message}
                </span>
              )}
            </label>
            <label className="grid gap-1 text-sm font-medium" htmlFor="nhi-decommission-reason">
              {translateNow("source.reason.f81ab834de")}
              <input
                id="nhi-decommission-reason"
                className="ui-input"
                {...registerDecommission("reason")}
                placeholder={t("identities.decommission.reasonPlaceholder")}
              />
            </label>
            <div className="flex items-end">
              <Button type="submit" variant="destructive" className="w-full" loading={decommissionBusy}>
                {t("identities.decommission.submit")}
              </Button>
            </div>
          </form>

          {decommissionResult?.summary.total_matched === 0 && (
            <div
              role="alert"
              aria-label={t("identities.decommission.noMatchesTitle")}
              className="mt-3 rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2 text-sm text-status-warning"
            >
              <strong>{t("identities.decommission.noMatchesTitle")}</strong> {t("identities.decommission.noMatchesDetail")}
            </div>
          )}
          {decommissionResult && decommissionResult.summary.total_matched > 0 && (
            <div role="status" className="mt-3 border-s-2 border-status-success ps-3 text-sm">
              <p className="font-medium">
                {translateNow("identities.decommission.summary", {
                  matched: decommissionResult.summary.total_matched,
                  revoked: decommissionResult.summary.revoked,
                  retired: decommissionResult.summary.retired,
                  refused: decommissionResult.summary.refused,
                  failed: decommissionResult.summary.failed,
                })}
              </p>
              <ul className="mt-2 space-y-1">
                {decommissionMore.visible.map((item, index) => (
                  <li key={item.identity_id} {...decommissionMore.itemProps(index)}>
                    {item.name} {item.action} {translateNow("source.via.4d327af41f")} {item.signal_type}
                    {item.error && <span className="ms-1 text-status-warning">{item.error}</span>}
                  </li>
                ))}
              </ul>
              <ShowMore state={decommissionMore} />
            </div>
          )}
        </details>
      </section>

      <HandedOverSites />

      <DetailDrawer
        open={!!selectedId}
        title={translateNow("source.identity.detail.f34a3c7053")}
        description={detail ? `${detail.name} detail fields.` : "Identity detail."}
        onClose={() => setSelectedId(null)}
      >
        <IdentityDetailPanel
          identity={detail}
          identities={items ?? null}
          owner={detail ? ownerByID.get(detail.owner_id) : undefined}
          loading={detailLoading}
          error={detailError}
          busy={busyId === selectedId}
          deniedTransitions={deniedTransitions}
          transitionReason={transitionReason}
          reason={selectedId ? (transitionReasons[selectedId] ?? "") : ""}
          onReasonChange={(value) => {
            if (!selectedId) return;
            setTransitionReasons((current) => ({ ...current, [selectedId]: value }));
          }}
          onCloseSite={() => {
            if (!detail) return;
            setClosingInDrawer(true);
            setClosingSites([{ id: detail.id, name: detail.name }]);
          }}
          onHandOver={() => {
            if (!detail) return;
            setClosingInDrawer(true);
            setHandingOver([{ id: detail.id, name: detail.name }]);
          }}
          onProfileChanged={() => {
            void load();
            void loadEvidence();
          }}
          onTransition={(to, label, returnFocus) => {
            if (!detail) return;
            pendingReturnFocusRef.current = returnFocus ?? null;
            request(detail, to, label, transitionReasons[detail.id]);
          }}
        />
        {closeSitesDialog(true)}
        {pending && (
          <Dialog
            open
            role={pending.destructive ? "alertdialog" : "dialog"}
            onClose={clearPending}
            titleId="confirm-title"
            descriptionId="confirm-desc"
            initialFocusRef={pending.destructive ? pendingConfirmRef : undefined}
            returnFocusRef={pendingReturnFocusRef}
            className="fixed inset-0 z-50 flex items-center justify-center p-4"
            overlayClassName="absolute inset-0 bg-black/55"
            panelClassName={`relative max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border bg-card p-4 shadow-elevation2 ${pending.destructive ? "border-destructive/40" : "border-border"}`}
          >
            <h2 id="confirm-title" className={`text-title font-semibold ${pending.destructive ? "text-destructive" : "text-foreground"}`}>
              {translateNow("identities.lifecycle.reviewTitle", { action: pending.label, identity: pending.name })}
            </h2>
            <p id="confirm-desc" className={`mt-1 text-sm ${pending.destructive ? "text-destructive" : "text-muted-foreground"}`}>
              {pending.to === "revoked"
                ? signingUnresolved
                  ? translateNow("identities.application.revokeUnconfirmed")
                  : translateNow("identities.lifecycle.revokeReview", { identity: pending.name })
                : pending.to === "retired"
                  ? translateNow("source.retiring.value1.discards.the.credential.re.7f368527a3", { value1: pending.name })
                  : translateNow("identities.lifecycle.reviewIntro")}
            </p>

            {transitionPreview.loading && (
              <p role="status" className="mt-4 text-sm text-muted-foreground">
                {translateNow("identities.lifecycle.reviewLoading")}
              </p>
            )}
            {transitionPreview.error && (
              <div role="alert" className="mt-4 rounded-control border border-destructive/30 bg-destructive/5 p-3 text-sm text-destructive">
                <p>{transitionPreview.error}</p>
                <HeldByAgentLink message={transitionPreview.error} />
                <Button type="button" size="sm" variant="outline" className="mt-2" onClick={() => void reviewTransition(pending, pendingReason, pendingCSR)}>
                  {translateNow("identities.lifecycle.reviewRetry")}
                </Button>
              </div>
            )}
            {transitionPreview.plan && (
              <section
                aria-labelledby="lifecycle-preview-heading"
                className="mt-4 grid min-w-0 gap-4 wrap-anywhere rounded-panel border border-border bg-muted/20 p-4 text-sm"
              >
                <RevokeCertificateInstead
                  certificateId={transitionPreview.plan.ready ? transitionPreview.plan.served_certificate_id : undefined}
                  ended={endChosen}
                  onEnd={() => setEndChosen(true)}
                />
                {!choosingEnd && (
                  <>
                    <div>
                      <p className="text-caption font-semibold text-status-success">{translateNow("identities.lifecycle.reviewNoChanges")}</p>
                      <h3 id="lifecycle-preview-heading" className="mt-1 font-semibold">
                        {signingUnresolved ? lifecycleStatus[observedSigning].label : transitionPreview.plan.from} → {transitionPreview.plan.to}
                      </h3>
                      <p className="mt-1 text-muted-foreground">{transitionPreview.plan.guidance}</p>
                    </div>
                    <dl className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <dt className="text-caption text-muted-foreground">{translateNow("identities.lifecycle.reviewOwner")}</dt>
                        <dd className="font-medium">{transitionPreview.plan.owner_name || transitionPreview.plan.owner_id}</dd>
                      </div>
                      <div>
                        <dt className="text-caption text-muted-foreground">{translateNow("identities.lifecycle.reviewEffect")}</dt>
                        <dd className="font-medium">{transitionPreview.plan.side_effect_destination || translateNow("identities.lifecycle.reviewNoEffect")}</dd>
                      </div>
                      <div>
                        <dt className="text-caption text-muted-foreground">{translateNow("identities.lifecycle.reviewVersion")}</dt>
                        <dd className="font-medium">{transitionPreview.plan.expected_version}</dd>
                      </div>
                      <div>
                        <dt className="text-caption text-muted-foreground">{translateNow("identities.lifecycle.reviewPermission")}</dt>
                        <dd className="font-medium">{transitionPreview.plan.required_permission}</dd>
                      </div>
                    </dl>
                    <div className="grid gap-4 sm:grid-cols-2">
                      <div>
                        <h4 className="font-semibold">{translateNow("identities.lifecycle.reviewBefore")}</h4>
                        <ul className="mt-1 list-disc space-y-1 ps-5 text-muted-foreground">
                          {transitionPreview.plan.prerequisites.map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <h4 className="font-semibold">{translateNow("identities.lifecycle.reviewWrites")}</h4>
                        <ul className="mt-1 list-disc space-y-1 ps-5 text-muted-foreground">
                          {transitionPreview.plan.execution_writes.map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                          {transitionPreview.plan.execution_external_effects.map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                        </ul>
                      </div>
                      <div className="sm:col-span-2">
                        <h4 className="font-semibold">{translateNow("identities.lifecycle.reviewProof")}</h4>
                        <ul className="mt-1 list-disc space-y-1 ps-5 text-muted-foreground">
                          {transitionPreview.plan.verification_steps.map((item) => (
                            <li key={item}>{item}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                    {(transitionPreview.plan.warnings ?? []).length > 0 && (
                      <ul className="list-disc space-y-1 rounded-control border border-status-warning/30 bg-status-warning/5 p-3 ps-8 text-status-warning">
                        {(transitionPreview.plan.warnings ?? []).map((warning) => (
                          <li key={warning}>{warning}</li>
                        ))}
                      </ul>
                    )}
                    {pending.to === "revoked" &&
                      pendingReason === "keyCompromise" &&
                      transitionPreview.plan.identity_kind === "x509_certificate" &&
                      !transitionPreview.plan.ready && (
                        <Link
                          to={`/certificates?tab=crlct&identity_id=${encodeURIComponent(pending.id)}`}
                          className={buttonVariants({ variant: "outline", size: "sm" })}
                        >
                          {translateNow("identities.lifecycle.compoundCompromiseAction")}
                        </Link>
                      )}
                  </>
                )}
              </section>
            )}

            {pending.to === "issued" && (
              <div className="mt-3 grid gap-2">
                {transitionPreview.plan?.profile_refused && (
                  <div role="status" className="rounded-control border border-status-warning/30 bg-status-warning/5 p-3 text-sm text-status-warning">
                    <p>{translateNow("identities.lifecycle.profileRefused", { reason: transitionPreview.plan?.profile_refusal ?? "" })}</p>
                    <Link to="/policy" className={`${buttonVariants({ variant: "outline", size: "sm" })} mt-2`}>
                      {translateNow("identities.lifecycle.profilePolicyLink")}
                    </Link>
                  </div>
                )}
                {transitionPreview.plan?.effective_ttl_seconds ? (
                  <p className="text-sm" data-testid="issue-lifetime">
                    {translateNow("identities.lifecycle.lifetime", { effective: lifetimeText(transitionPreview.plan.effective_ttl_seconds) })}
                    {transitionPreview.plan.lifetime_reason
                      ? " " +
                        translateNow("identities.lifecycle.lifetimeShortened", {
                          requested: lifetimeText(transitionPreview.plan.requested_ttl_seconds),
                          reason: transitionPreview.plan.lifetime_reason,
                        })
                      : ""}
                  </p>
                ) : null}
                {transitionPreview.plan?.keygen_refused && (
                  <div role="status" className="rounded-control border border-status-warning/30 bg-status-warning/5 p-3 text-sm text-status-warning">
                    <p>{translateNow("identities.lifecycle.keygenRefused")}</p>
                    <Link to="/platform" className={`${buttonVariants({ variant: "outline", size: "sm" })} mt-2`}>
                      {translateNow("identities.lifecycle.keygenPlatformLink")}
                    </Link>
                  </div>
                )}
                <label className="block text-sm font-medium" htmlFor="issue-subject-csr">
                  {translateNow("identities.lifecycle.csrLabel")}
                </label>
                <textarea
                  id="issue-subject-csr"
                  value={pendingCSR}
                  onChange={(event) => setPendingCSR(event.target.value)}
                  spellCheck={false}
                  className="min-h-24 rounded-control border border-border bg-background px-3 py-2 font-mono text-caption text-foreground"
                />
                <p className="text-caption text-muted-foreground">{translateNow("identities.lifecycle.csrHelp")}</p>
              </div>
            )}

            {pending.destructive && !choosingEnd && (
              <>
                <BlastRadiusImpactPanel state={pendingImpact} />
                <div className="mt-3 grid gap-3">
                  <label className="block text-sm font-medium text-destructive" htmlFor="destructive-confirm-name">
                    {translateNow("source.type.credential.name.to.confirm.cc8d26a179")}
                  </label>
                  <input
                    ref={pendingConfirmRef}
                    id="destructive-confirm-name"
                    value={pendingConfirmName}
                    onChange={(event) => setPendingConfirmName(event.target.value)}
                    className="rounded-control border border-destructive/40 bg-background px-3 py-2 text-sm text-foreground"
                    placeholder={pending.name}
                  />
                  <label className="block text-sm font-medium text-destructive" htmlFor="destructive-reason">
                    {pending.to === "revoked" ? translateNow("source.revocation.reason.b11670420f") : translateNow("source.transition.reason.2b9e603491")}
                  </label>
                  {pending.to === "revoked" ? (
                    <select
                      id="destructive-reason"
                      value={pendingReason}
                      onChange={(event) => {
                        // The review follows the reason; it writes nothing.
                        setPendingReason(event.target.value);
                        void reviewTransition(pending, event.target.value, pendingCSR);
                      }}
                      className="rounded-control border border-destructive/40 bg-background px-3 py-2 text-sm text-foreground"
                    >
                      {revocationReasons.map((reason) => (
                        <option key={reason} value={reason}>
                          {reason}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <textarea
                      id="destructive-reason"
                      value={pendingReason}
                      onChange={(event) => setPendingReason(event.target.value)}
                      className="min-h-20 rounded-control border border-destructive/40 bg-background px-3 py-2 text-sm text-foreground"
                      placeholder={translateNow("source.e.g.record.cleanup.approved.in.cab.1234.8cc38f337d")}
                    />
                  )}
                </div>
              </>
            )}

            {transitionPreview.plan && transitionPreview.key !== transitionPreviewKey(pending.id, pending.to, pendingReason, pendingCSR) && (
              <p role="status" className="mt-3 text-sm text-status-warning">
                {translateNow("identities.lifecycle.reviewChanged")}
              </p>
            )}
            {actionError && (
              <p role="alert" className="mt-3 text-sm text-destructive">
                {actionError}
              </p>
            )}
            <LifecycleApprovalRecovery
              approval={approvalNotice}
              onReviewNew={(requestId) => {
                if (!transitionPreview.plan) return;
                setApprovalRestart({ fingerprint: transitionPreview.plan.request_fingerprint, requestId });
                setApprovalNotice(null);
                setError(null);
                void reviewTransition(pending, pendingReason, pendingCSR);
              }}
            />
            {transitionReason && (
              <p id="transition-access" role="status" className="mt-3 text-sm text-status-warning">
                {transitionReason}
              </p>
            )}
            {!transitionReason &&
              transitionPreview.plan &&
              transitionPreview.key !== transitionPreviewKey(pending.id, pending.to, pendingReason, pendingCSR) && (
                <p id="transition-blocked" role="status" className="mt-3 text-sm text-status-warning">
                  {translateNow("identities.lifecycle.reviewStale")}
                </p>
              )}
            {!transitionReason &&
              transitionPreview.key === transitionPreviewKey(pending.id, pending.to, pendingReason, pendingCSR) &&
              pending.destructive &&
              pendingConfirmName.trim() !== pending.name && (
                <p id="transition-blocked" role="status" className="mt-3 text-sm text-muted-foreground">
                  {translateNow("identities.lifecycle.typeNameToConfirm", { name: pending.name })}
                </p>
              )}
            <div className="mt-3 flex gap-2">
              <Button
                type="button"
                size="sm"
                variant={pending.destructive ? "destructive" : "default"}
                aria-describedby={transitionReason ? "transition-access" : "transition-blocked"}
                disabled={
                  Boolean(transitionReason) ||
                  busyId === pending.id ||
                  !transitionPreview.plan?.ready ||
                  transitionPreview.key !== transitionPreviewKey(pending.id, pending.to, pendingReason, pendingCSR) ||
                  (pending.destructive && pendingConfirmName.trim() !== pending.name)
                }
                onClick={() => {
                  const transition = pending;
                  const plan = transitionPreview.plan;
                  if (!plan) return;
                  void act(transition.id, transition.to, pendingReason, plan, transition.name, pendingCSR).then((succeeded) => {
                    if (succeeded) clearPending();
                  });
                }}
              >
                {pending.destructive
                  ? translateNow("source.yes.value1.0cb667502c", { value1: pending.label.toLowerCase() })
                  : translateNow("identities.lifecycle.reviewRun")}
              </Button>
              {transitionPreview.key !== transitionPreviewKey(pending.id, pending.to, pendingReason, pendingCSR) && (
                <Button type="button" size="sm" variant="outline" onClick={() => void reviewTransition(pending, pendingReason, pendingCSR)}>
                  {translateNow("identities.lifecycle.reviewUpdated")}
                </Button>
              )}
              <Button type="button" size="sm" variant="ghost" onClick={clearPending}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
            </div>
          </Dialog>
        )}
      </DetailDrawer>
    </section>
  );
}

function DeliveryEvidencePanel({
  identities,
  deliveries,
  rotations,
  error,
  partial,
  notice,
}: {
  identities: Identity[];
  deliveries: ConnectorDelivery[] | null;
  rotations: RotationRun[] | null;
  error: string | null;
  partial: boolean;
  notice: string | null;
}) {
  const canReadDeliveries = useCan("connectors:read");
  const canReadRotations = useCan("lifecycle:read");
  const { locale, timeZone } = useTranslation();
  const formatDate = (value?: string) => formatDateTimePolicy(value, { locale, timeZone });
  const loading = (!deliveries || !rotations) && !error;
  const deliveriesMore = useShowMore(deliveries ?? [], 5);
  const rotationsMore = useShowMore(rotations ?? [], 5);
  const loadedDeliveries = deliveriesMore.visible;
  const loadedRotations = rotationsMore.visible;
  const identityByID = new Map(identities.map((identity) => [identity.id, identity]));

  return (
    <section aria-labelledby="delivery-evidence-heading" className="pt-4">
      <div className="mb-3 max-w-3xl">
        <h2 id="delivery-evidence-heading" className="text-title font-semibold">
          {translateNow("source.delivery.and.rotation.evidence.1fc4ef65bb")}
        </h2>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{translateNow("source.the.console.reads.projected.connector.deli.091ecd8115")}</p>
      </div>
      {!canReadDeliveries && <p className="mb-3 text-sm text-muted-foreground">{translateNow("identities.evidence.deliveryRestricted")}</p>}
      {!canReadRotations && <p className="mb-3 text-sm text-muted-foreground">{translateNow("identities.evidence.rotationRestricted")}</p>}
      {partial && (
        <p role="status" className="mb-3 text-sm text-muted-foreground">
          {translateNow("identities.evidence.globalPartial")}
        </p>
      )}
      {loading && <LoadingState>{translateNow("source.loading.delivery.evidence.7f2cdadedd")}</LoadingState>}
      {error && <ErrorState title={translateNow("source.delivery.evidence.failed.to.load.2625e33346")}>{error}</ErrorState>}
      {canReadDeliveries && canReadRotations && !loading && !error && !notice && loadedDeliveries.length === 0 && loadedRotations.length === 0 && (
        <EmptyState title={translateNow("source.no.delivery.or.rotation.receipts.yet.21fb574bf8")}>
          {translateNow("source.issue.deploy.or.renew.an.identity.to.produ.722d26ac6c")}
        </EmptyState>
      )}
      {(loadedDeliveries.length > 0 || loadedRotations.length > 0) && (
        <div className={canReadDeliveries && canReadRotations ? "grid gap-4 xl:grid-cols-2" : "grid gap-4"}>
          {canReadDeliveries && (
            <div className="ui-panel overflow-x-auto">
              <table className="ui-table min-w-2xl">
                <caption className="sr-only">{translateNow("source.recent.connector.delivery.receipts.3a2bf7db18")}</caption>
                <thead>
                  <tr>
                    <th scope="col">{translateNow("source.status.920e413c7d")}</th>
                    <th scope="col">{translateNow("source.connector.8f0d706fff")}</th>
                    <th scope="col">{translateNow("source.target.978354db0c")}</th>
                    <th scope="col">{translateNow("source.fingerprint.ba7af0b704")}</th>
                    <th scope="col">{translateNow("source.reason.f81ab834de")}</th>
                  </tr>
                </thead>
                <tbody>
                  {loadedDeliveries.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="text-muted-foreground">
                        {notice ?? translateNow("source.no.connector.receipts.86d1a1527d")}
                      </td>
                    </tr>
                  ) : (
                    loadedDeliveries.map((receipt, index) => (
                      <tr key={receipt.id} {...deliveriesMore.itemProps(index)} className="align-top">
                        <td className="font-mono text-xs">
                          {connectorReceiptStatus(receipt) === "verify_failed" ? translateNow("operations.status.verificationFailed") : receipt.status}
                        </td>
                        <td>{receipt.connector}</td>
                        <td>{receipt.target}</td>
                        <td className="break-all font-mono text-xs">{shortFingerprint(receipt.fingerprint)}</td>
                        <td>
                          <span>{connectorReasonSummary(receipt.reason, receipt.detail)}</span>
                          {receipt.status === "failed" && receipt.detail && (
                            <p className="mt-1 whitespace-pre-line wrap-break-word text-xs">{receipt.detail}</p>
                          )}
                          {(receipt.reason || receipt.detail) && (
                            <details className="mt-1 text-xs text-muted-foreground">
                              <summary className="cursor-pointer">{translateNow("identities.evidence.showExactReason")}</summary>
                              <code className="break-all">{receipt.reason || receipt.detail}</code>
                            </details>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
              <ShowMore state={deliveriesMore} className="p-3" />
            </div>
          )}
          {canReadRotations && (
            <div className="ui-panel overflow-x-auto">
              <table className="ui-table min-w-2xl">
                <caption className="sr-only">{translateNow("source.recent.lifecycle.rotation.runs.4de11752b6")}</caption>
                <thead>
                  <tr>
                    <th scope="col">{translateNow("identities.evidence.identity")}</th>
                    <th scope="col">{translateNow("source.status.920e413c7d")}</th>
                    <th scope="col">{translateNow("source.trigger.8b9c643731")}</th>
                    <th scope="col">{translateNow("source.successor.d29e68e27e")}</th>
                    <th scope="col">{translateNow("source.rollback.c591f55749")}</th>
                    <th scope="col">{translateNow("source.completed.22a970d2e5")}</th>
                  </tr>
                </thead>
                <tbody>
                  {loadedRotations.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="text-muted-foreground">
                        {notice ?? translateNow("source.no.rotation.runs.cf68af2637")}
                      </td>
                    </tr>
                  ) : (
                    loadedRotations.map((run, index) => (
                      <tr key={run.id} {...rotationsMore.itemProps(index)} className="align-top">
                        <td className="break-all font-medium">{identityByID.get(run.identity_id)?.name || run.identity_id}</td>
                        <td>
                          <StatusBadge value={run.status} />
                        </td>
                        <td>{run.trigger}</td>
                        <td className="break-all font-mono text-xs">{shortFingerprint(run.successor_fingerprint)}</td>
                        <td>{run.rollback_ref || run.error || "-"}</td>
                        <td>{formatDate(run.completed_at || run.updated_at)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
              <ShowMore state={rotationsMore} className="p-3" />
            </div>
          )}
        </div>
      )}
    </section>
  );
}

function BlastRadiusImpactPanel({ state }: { state: BlastRadiusState }) {
  if (state.loading) {
    return (
      <div className="mt-3 rounded-control border border-destructive/30 bg-background/80 p-3 text-sm text-destructive">
        {translateNow("source.loading.blast.radius.impact.from.graph.771409e0df")}
      </div>
    );
  }

  if (state.error) {
    return <div className="mt-3 rounded-control border border-destructive/30 bg-background/80 p-3 text-sm text-destructive">{state.error}</div>;
  }

  if (!state.impact) return null;

  const affected = state.impact.affected.length;
  const byKind = new Map<string, GraphImpact["affected"]>();
  for (const node of state.impact.affected) {
    byKind.set(node.kind, [...(byKind.get(node.kind) ?? []), node]);
  }
  return (
    <section
      aria-labelledby="destructive-blast-radius-heading"
      className="mt-3 rounded-control border border-destructive/30 bg-background/80 p-3 text-sm text-destructive"
    >
      <h3 id="destructive-blast-radius-heading" className="font-semibold">
        {translateNow("source.blast.radius.impact.42dfddadef")}
      </h3>
      <p className="mt-1">
        {translateNow("source.graph.node.8779202b33")} <span className="font-mono text-xs">{state.nodeId}</span> {translateNow("source.reports.7f26104f77")}{" "}
        {affected} {translateNow("source.downstream.affected.node.0dfbe99d70")}
        {affected === 1 ? "" : "s"} {translateNow("source.before.this.destructive.action.b4c45f22e1")}
      </p>
      {byKind.size > 0 && (
        <dl className="mt-2 grid gap-2 sm:grid-cols-2">
          {[...byKind].map(([kind, nodes]) => (
            <div key={kind} className="rounded-control border border-destructive/20 px-2 py-1">
              <dt className="font-medium">{kind}</dt>
              <dd>
                <span>{nodes.length}</span>
                <ul>
                  {nodes.map((node) => (
                    <li key={node.id}>
                      <span>{node.name}</span> <code>{node.id}</code>
                    </li>
                  ))}
                </ul>
              </dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}

function IdentityDetailPanel({
  identity,
  identities,
  owner,
  loading,
  error,
  busy,
  deniedTransitions,
  transitionReason,
  reason,
  onReasonChange,
  onTransition,
  onCloseSite,
  onHandOver,
  onProfileChanged,
}: {
  identity: Identity | null;
  /** The whole list, to tell whether anything has taken a revoked identity's place. */
  identities: Identity[] | null;
  owner?: Owner;
  loading: boolean;
  error: string | null;
  busy: boolean;
  deniedTransitions: Record<string, string>;
  transitionReason?: string;
  reason: string;
  onReasonChange: (value: string) => void;
  onTransition: (to: TransitionTo, label: string, returnFocus?: HTMLButtonElement) => void;
  onCloseSite: () => void;
  onHandOver: () => void;
  onProfileChanged: () => void;
}) {
  const { locale, timeZone } = useTranslation();
  const [changingProfile, setChangingProfile] = useState(false);
  const formatDate = (value?: string) => formatDateTimePolicy(value, { locale, timeZone });
  const state = identity ? identityState(identity) : "";
  const kind = identity?.kind ? kindCopy[identity.kind] : null;
  const terminal = terminalMessage(state);
  const rows = identity ? attributeRows(identity) : [];
  const unconfirmed = Boolean(identity?.installation_check) || (state === "issued" && identity?.inventory_state === "delivery_failed");
  const availableActions = actionsFor(state, unconfirmed);

  return (
    <section aria-labelledby="identity-detail-content-heading" className="text-sm">
      <div className="mb-3 flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium text-muted-foreground">{translateNow("source.identity.detail.f34a3c7053")}</p>
          <h2 id="identity-detail-content-heading" className="text-title font-semibold">
            {translateNow("source.detail.fields.6c69673d46")}
          </h2>
        </div>
        {loading && <p role="status">{translateNow("source.loading.identity.detail.0d1feafcee")}</p>}
        {identity && (
          <a className="shrink-0 text-brand-accent underline" href={`/identities/${encodeURIComponent(identity.id)}`}>
            {translateNow("identities.detail.ownLink")}
          </a>
        )}
      </div>

      {error && (
        <p role="alert" className="mb-3 text-sm text-destructive">
          {error}
        </p>
      )}

      {identity && (
        <>
          <section aria-labelledby="identity-kind-heading" className="mb-4 rounded-md border border-border p-3">
            <h3 id="identity-kind-heading" className="font-semibold">
              {kind?.title ?? translateNow("source.identity.999f23fcd7")}
            </h3>
            <p className="mt-1 text-muted-foreground">{kind?.description ?? translateNow("source.a.non.human.identity.bound.to.this.tenant.f58740df6d")}</p>
            {terminal && <p className="mt-2 rounded-md bg-muted px-3 py-2 text-xs font-medium text-foreground">{terminal}</p>}
            <IdentityInstallationCheck identity={identity} />
            <IdentityRenewalFailure identity={identity} />
            <PlannedRenewal identityId={identity.id} />
          </section>

          <dl className="grid gap-3 md:grid-cols-2">
            <div>
              <dt className="font-medium text-muted-foreground">{translateNow("source.name.dcd1d5223f")}</dt>
              <dd>{identity.name}</dd>
            </div>
            <div>
              <dt className="font-medium text-muted-foreground">{translateNow("source.status.920e413c7d")}</dt>
              <dd>{state || "-"}</dd>
            </div>
            <div>
              <dt className="font-medium text-muted-foreground">{translateNow("source.kind.f5387f9bb6")}</dt>
              <dd>
                <span>{identityKindLabel(identity.kind)}</span>
                <details className="mt-1 text-xs text-muted-foreground">
                  <summary className="cursor-pointer">{translateNow("identities.kind.showExact")}</summary>
                  <code>{identity.kind}</code>
                </details>
              </dd>
            </div>
            {(!["x509_certificate", "x509"].includes(identity.kind) || identity.not_after || identity.not_before) && (
              <>
                <div>
                  <dt className="font-medium text-muted-foreground">{translateNow("source.not.after.577c1c7930")}</dt>
                  <dd>{formatDate(identity.not_after)}</dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">{translateNow("source.not.before.69bf0cd3a1")}</dt>
                  <dd>{formatDate(identity.not_before)}</dd>
                </div>
              </>
            )}
            <div>
              <dt className="font-medium text-muted-foreground">{translateNow("source.owner.4b1b8aa360")}</dt>
              <dd>
                <Can permission="owners:read" fallback={translateNow("identities.owner.restricted")}>
                  <a className="text-primary underline" href={`/owners?owner=${encodeURIComponent(identity.owner_id)}`}>
                    {ownerLabel(owner)}
                  </a>
                  {ownerEnvironment(owner) && <span className="ms-2 text-xs text-muted-foreground">{ownerEnvironment(owner)}</span>}
                  <details className="mt-1 text-xs text-muted-foreground">
                    <summary className="cursor-pointer">{translateNow("identities.owner.showId")}</summary>
                    <code className="break-all">{identity.owner_id}</code>
                  </details>
                </Can>
              </dd>
            </div>
            <IdentityIssuerEvidence identity={identity} />
            <div>
              <dt className="font-medium text-muted-foreground">{translateNow("source.identity.id.2f8124d39c")}</dt>
              <dd className="break-all font-mono text-xs">{identity.id}</dd>
            </div>
          </dl>

          {["x509_certificate", "x509"].includes(identity.kind) && <IdentityCertificateEvidence key={`certificate-${identity.id}`} identityId={identity.id} />}
          {["x509_certificate", "x509"].includes(identity.kind) && <IdentityApplicationPanel key={`application-${identity.id}`} identityId={identity.id} />}
          {["x509_certificate", "x509"].includes(identity.kind) && ["revoked", "retired"].includes(identity.status) && (
            <IdentityRevocationReport key={`revocation-${identity.id}`} identity={identity} identities={identities} />
          )}

          <section aria-labelledby="identity-attributes-heading" className="mt-4">
            <h3 id="identity-attributes-heading" className="font-semibold">
              {translateNow("source.kind.attributes.9505322c06")}
            </h3>
            {rows.length > 0 ? (
              <dl className="mt-2 grid gap-2 md:grid-cols-2">
                {rows.map(([key, value]) => (
                  <div key={key}>
                    <dt className="font-medium text-muted-foreground">{key}</dt>
                    <dd className="break-all font-mono text-xs">{value}</dd>
                  </div>
                ))}
              </dl>
            ) : (
              <p className="mt-1 text-muted-foreground">{translateNow("source.no.extra.kind.attributes.were.returned.9f899e73ae")}</p>
            )}
          </section>

          <IdentityRenewalHold key={`renewal-hold-${identity.id}`} identity={identity} />

          <IdentityActivityEvidence key={`activity-${identity.id}`} identity={identity} />

          <section aria-labelledby="identity-lifecycle-heading" className="mt-5 border-t border-border pt-4">
            <h3 id="identity-lifecycle-heading" className="font-semibold">
              {translateNow("identities.lifecycle.nextHeading")}
            </h3>
            <p className="mt-1 text-muted-foreground">{translateNow("identities.lifecycle.nextDescription")}</p>
            <label htmlFor="transition-reason" className="mt-3 block text-sm font-medium">
              {translateNow("source.transition.reason.2b9e603491")}
            </label>
            <textarea
              id="transition-reason"
              value={reason}
              onChange={(e) => onReasonChange(e.target.value)}
              className="mt-1 min-h-20 w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
              placeholder={translateNow("source.e.g.change.approved.in.cab.1234.6a0cc1f9e3")}
            />
            {availableActions.length > 0 ? (
              <div className="mt-3 flex flex-wrap gap-2">
                {availableActions.map((action) => {
                  const denied =
                    transitionReason || deniedTransitions[deniedKey(identity.id, action.to)] || (busy && translateNow("identities.lifecycle.busy"));
                  return (
                    <div key={action.to} className="max-w-xs space-y-1">
                      <Button
                        type="button"
                        size="sm"
                        variant={isDestructive(action.to) ? "outline" : "default"}
                        disabled={busy || Boolean(denied)}
                        aria-describedby={denied ? `next-${identity.id}-${action.to}-reason` : undefined}
                        onClick={(event) => onTransition(action.to, action.label, event.currentTarget)}
                      >
                        {action.label}
                      </Button>
                      {denied ? (
                        <p id={`next-${identity.id}-${action.to}-reason`} className="text-xs text-status-warning">
                          {denied}
                        </p>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            ) : null}
            {["x509_certificate", "x509"].includes(identity.kind) && state !== "retired" && (
              <Can permission="identities:write">
                <div className="mt-3">
                  <Button type="button" size="sm" variant="outline" onClick={onCloseSite}>
                    {translateNow("closeSites.action")}
                  </Button>
                  <p className="mt-1 max-w-xs text-xs text-muted-foreground">{translateNow("closeSites.actionHelp")}</p>
                </div>
                <div className="mt-3">
                  <Button type="button" size="sm" variant="outline" onClick={onHandOver}>
                    {translateNow("handOver.action")}
                  </Button>
                  <p className="mt-1 max-w-xs text-xs text-muted-foreground">{translateNow("handOver.actionHelp")}</p>
                </div>
                <div className="mt-3">
                  <Button type="button" size="sm" variant="outline" onClick={() => setChangingProfile(true)}>
                    {translateNow("identityProfile.action")}
                  </Button>
                  {changingProfile && <ChangeProfileDialog identity={identity} onClose={() => setChangingProfile(false)} onChanged={onProfileChanged} />}
                </div>
              </Can>
            )}

            <details className="group mt-4 border-t border-border pt-3">
              <summary className="cursor-pointer text-sm font-medium text-muted-foreground marker:text-muted-foreground">
                {translateNow("identities.lifecycle.rulesSummary")}
              </summary>
              <p className="mt-2 text-xs text-muted-foreground">{translateNow("source.only.valid.next.states.are.enabled.disable.643c38f3f4")}</p>
              <div className="mt-3 flex flex-wrap gap-2">
                {lifecycleTargets.map((target) => {
                  const action = actionForTarget(state, target, unconfirmed);
                  const denied =
                    deniedTransitions[deniedKey(identity.id, target)] || (action && (transitionReason || (busy && translateNow("identities.lifecycle.busy"))));
                  const disabled = busy || !action || Boolean(denied);
                  const reasonId = `state-machine-${identity.id}-${target}-reason`;
                  return (
                    <div key={target} className="max-w-xs space-y-1">
                      <Button
                        type="button"
                        size="sm"
                        variant={isDestructive(target) ? "outline" : "default"}
                        disabled={disabled}
                        aria-describedby={reasonId}
                        onClick={(event) => action && onTransition(target, action.label, event.currentTarget)}
                      >
                        {translateNow("source.move.to.beb8194bc4")} {target}
                      </Button>
                      <p id={reasonId} className="text-xs text-muted-foreground">
                        {denied ||
                          (action
                            ? translateNow("source.valid.from.value1.ae82fe20dd", { value1: state })
                            : target === state
                              ? translateNow("source.already.in.this.state.f32a2089a5")
                              : translateNow("source.invalid.from.value1.26f942026d", { value1: state || "unknown" }))}
                      </p>
                    </div>
                  );
                })}
              </div>
            </details>
          </section>
        </>
      )}
    </section>
  );
}

function NewIdentityForm({ owners, onDone }: { owners: Owner[]; onDone: (issued: Identity) => void }) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [ownerId, setOwnerId] = useState("");
  const [wildcardAck, setWildcardAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const serviceName = name.trim() || "new-service";
  const isWildcard = serviceName.startsWith("*.");
  const readyOwners = owners
    .filter((owner) => owner.ownership_complete === true && owner.ownership_current === true)
    .sort((left, right) => ownerLabel(left).localeCompare(ownerLabel(right)));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const issued = await api.issueCertificate({
        name: serviceName,
        ownerId,
        ...(isWildcard ? { wildcardBlastRadiusAcknowledged: wildcardAck } : {}),
      });
      onDone(issued);
    } catch (err) {
      setError(isWildcard ? apiProblemContext(err, t("identities.wildcard.issueFailed")) : apiProblemContext(err, t("identities.issue.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="mb-4 grid gap-3 rounded-md border border-border p-4 md:grid-cols-[minmax(0,1fr)_auto] md:items-end">
      <div className="min-w-0 space-y-1">
        <label htmlFor="new-identity-name" className="block text-sm font-medium">
          {translateNow("source.service.name.1bb8870cc0")}
        </label>
        <input
          id="new-identity-name"
          value={name}
          onChange={(e) => {
            setName(e.target.value);
            if (!e.target.value.trim().startsWith("*.")) setWildcardAck(false);
          }}
          className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
          placeholder={translateNow("source.e.g.payments.api.b39781a2b3")}
        />
        <label htmlFor="new-identity-owner" className="mt-3 block text-sm font-medium">
          {t("identities.issue.ownerLabel")}
        </label>
        <select
          id="new-identity-owner"
          value={ownerId}
          onChange={(event) => setOwnerId(event.target.value)}
          className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
        >
          <option value="">{t("identities.issue.ownerPlaceholder")}</option>
          {readyOwners.map((owner) => {
            const label = ownerLabel(owner);
            return (
              <option key={owner.id} value={owner.id}>
                {owner.environment
                  ? t("identities.issue.ownerOption", {
                      owner: label,
                      environment: titleCaseMachineValue(owner.environment) ?? owner.environment,
                    })
                  : label}
              </option>
            );
          })}
        </select>
        <p className="text-xs text-muted-foreground">{t("identities.issue.ownerHelp")}</p>
        {readyOwners.length === 0 && (
          <p className="text-sm text-risk-warning">
            {t("identities.issue.noReadyOwners")}{" "}
            <Link className="font-medium underline underline-offset-2" to="/owners">
              {t("identities.issue.manageOwners")}
            </Link>
          </p>
        )}
        {isWildcard && (
          <section aria-labelledby="wildcard-safety-heading" className="mt-3 rounded-control border border-status-warning/30 bg-status-warning/5 p-3">
            <h3 id="wildcard-safety-heading" className="text-sm font-semibold">
              {t("identities.wildcard.safetyHeading")}
            </h3>
            <ol className="mt-2 grid gap-2 text-xs text-muted-foreground sm:grid-cols-3">
              <li className="border-s-2 border-border ps-2">{t("identities.wildcard.dnsOnly")}</li>
              <li className="border-s-2 border-border ps-2">{t("identities.wildcard.policy")}</li>
              <li className="border-s-2 border-border ps-2">{t("identities.wildcard.renewal")}</li>
            </ol>
            <label className="mt-3 flex items-start gap-2 text-sm font-medium" htmlFor="wildcard-ack">
              <input
                id="wildcard-ack"
                type="checkbox"
                checked={wildcardAck}
                onChange={(e) => setWildcardAck(e.target.checked)}
                className="mt-1 h-4 w-4 rounded-sm border-border"
              />
              <span>
                {translateNow("source.acknowledge.wildcard.blast.radius.868520eb71")}
                <span className="block text-xs font-normal text-muted-foreground">{t("identities.wildcard.ackHelp")}</span>
              </span>
            </label>
          </section>
        )}
      </div>
      <Button type="submit" className="w-full md:w-auto" disabled={busy || !ownerId || (isWildcard && !wildcardAck)}>
        {translateNow("source.issue.48dc76dfa2")}
      </Button>
      {error && (
        <div role="alert" className="text-sm text-destructive md:col-span-2">
          <p className="font-medium">{error}</p>
          {isWildcard && (
            <p className="mt-1">
              <a className="font-medium underline underline-offset-2" href="/protocols#dns-config-heading">
                {t("identities.wildcard.recoveryAction")}
              </a>{" "}
              {t("identities.wildcard.recoveryBoundary")}
            </p>
          )}
        </div>
      )}
    </form>
  );
}
