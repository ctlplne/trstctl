import { useSecretChangeDraft } from "./secrets/useSecretChangeDraft";
import { CapabilityTag } from "@/components/CapabilityTag";
import { readRows } from "@/lib/countAcrossPages";
import { lazy, Suspense, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { SecretChangePolicy } from "@/components/SecretChangePolicy";
import { Eyebrow } from "@/components/typography";
import { Link, Navigate, useLocation, useSearchParams } from "react-router-dom";
import { AlertTriangle, Clock3, Copy, Eye, KeyRound, Loader2, MoreHorizontal, RefreshCw, RotateCw, Send, Trash2, UserRoundX } from "lucide-react";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { DataGridToolbar } from "@/components/DataGridToolbar";
import { DetailDrawer } from "@/components/DetailDrawer";
import { AccessKeyLedger } from "@/components/AccessKeyLedger";
import { Dialog } from "@/components/Dialog";
import { PageHeader } from "@/components/PageHeader";
import { ProgressiveTaskList } from "@/components/ProgressiveTaskList";
import { ScrollableTableRegion } from "@/components/ScrollableTableRegion";
import { useCan } from "@/components/rbac";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { SecretRotationHistory } from "./secrets/SecretRotationHistory";
import { ErrorState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { ValueFormChangeNotice, isValueFormBlocker, type ValueFormFacts, valueFormRefusal } from "@/pages/secrets/ValueFormChange";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { SecretTree, ReferenceResolver, EnvDiffPanel, VersionHistory } from "@/components/secrets";
import { formatDateTime as formatDate } from "@/i18n/format";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import {
  ApiError,
  api,
  type PendingApprovalRequest,
  type APITokenList,
  type EphemeralCredential,
  type MachineAuthMethod,
  type MachineSession as MachineSessionRecord,
  type SecretApprovalAction,
  type SecretAccessPreview,
  type SecretMeta,
  type SecretStoreCreatePreview,
  type SecretRotation,
  type SecretRotationPreview,
  type SecretRotationRequest,
  type SecretRotationSchedule,
  type SecretRotationScheduleRun,
  type SecretValue,
} from "@/lib/api";
import {
  formatCommandArgv,
  parseSecretRotationPartialReceipt,
  RevealPanel,
  SecretApprovalQueue,
  Snippet,
  mergeMeta,
  NativeSecretCreateForm,
  SecretStoreNotice,
  GrantSecretVerification,
  secretApprovalActionLabel,
  secretApprovalQueueID,
  secretRotationDeferredReasonKeys,
  secretRotationDueEvidenceHasClosedErrors,
  type SecretApprovalQueueItem,
  type SecretRotationDeferredEvidence,
  type SecretRotationDueEvidence,
} from "./secrets/SecretsPageParts";
import { apiProblemMessage } from "@/lib/apiProblem";
import { forgetCommand, recallCommand, rememberCommand, settleRefused } from "@/lib/openCommands";
import { pendingScope } from "@/lib/pendingEndpointBindings";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useCapabilities, useCapabilityExecution, useRuntimeOperationExecution } from "@/lib/capabilities";
import { invalidateAppQueryKeys } from "@/lib/query";
import { useSecretPosture } from "./secrets/useSecretPosture";
import { SecretSyncWorkloadIdentityPanel } from "./secrets/SecretSyncWorkloadIdentityPanel";
import { SecretDeliveriesPanel } from "./secrets/SecretDeliveriesPanel";
import { PKISecretWorkflow } from "./secrets/PKISecretWorkflow";
import { MachineAuthWorkflow } from "./secrets/MachineAuthWorkflow";
import { SecretScanningWorkflow } from "./secrets/SecretScanningWorkflow";
import { DynamicSecretWorkflow } from "./secrets/DynamicSecretWorkflow";
import { hasShareToken, shareTokenFrom } from "./secrets/shareLink";
import { fragmentWasLost } from "@/auth/keptFragment";
import { who } from "@/lib/people";

const SecretImport = lazy(() => import("@/components/secrets/SecretImport").then((module) => ({ default: module.SecretImport })));
const SecretRotationScheduleTable = lazy(() =>
  import("./secrets/SecretRotationScheduleTableParts").then((module) => ({ default: module.SecretRotationScheduleTable })),
);
const SecretSharingWorkflow = lazy(() => import("./secrets/SecretSharingWorkflow"));
const EphemeralAPIKeyWorkflow = lazy(() => import("./secrets/EphemeralAPIKeyWorkflow"));
const HoneyTokenWorkflow = lazy(() => import("./secrets/HoneyTokenWorkflow").then((module) => ({ default: module.HoneyTokenWorkflow })));
const AWSHoneyTokenWorkflow = lazy(() => import("./secrets/AWSHoneyTokenWorkflow").then((module) => ({ default: module.AWSHoneyTokenWorkflow })));
const DecoySecretWorkflow = lazy(() => import("./secrets/DecoySecretWorkflow").then((module) => ({ default: module.DecoySecretWorkflow })));
const DeletedSecrets = lazy(() => import("./secrets/DeletedSecrets").then((module) => ({ default: module.DeletedSecrets })));
const SecretProjectsWorkflow = lazy(() => import("./secrets/SecretProjectsWorkflow").then((module) => ({ default: module.SecretProjectsWorkflow })));
const DecoyDatabaseWorkflow = lazy(() => import("./secrets/DecoyDatabaseWorkflow").then((module) => ({ default: module.DecoyDatabaseWorkflow })));
const DecoyFileWorkflow = lazy(() => import("./secrets/DecoyFileWorkflow").then((module) => ({ default: module.DecoyFileWorkflow })));
const DecoyKubernetesWorkflow = lazy(() => import("./secrets/DecoyKubernetesWorkflow").then((module) => ({ default: module.DecoyKubernetesWorkflow })));
const TransitOperations = lazy(() => import("./secrets/TransitOperations").then((module) => ({ default: module.TransitOperations })));
const SecretSyncWorkflow = lazy(() => import("./secrets/SecretSyncWorkflow").then((module) => ({ default: module.SecretSyncWorkflow })));
const CloudFootprintPanel = lazy(() => import("./secrets/CloudFootprintPanel").then((module) => ({ default: module.CloudFootprintPanel })));
const ScopedSyncsWorkflow = lazy(() => import("./secrets/ScopedSyncsWorkflow").then((module) => ({ default: module.ScopedSyncsWorkflow })));

function SecretsWorkflowFallback() {
  return <div className="min-h-24 animate-pulse rounded-md bg-muted" aria-hidden="true" />;
}

/** The store (tree + table + lifecycle) renders at /secrets; every other
 * workflow is its own route in the Secrets space sidebar (S-C2) instead of
 * stacking into a ~6,800px scroll (audit P0: mega-page pattern) or hiding
 * behind an in-page tab strip. The historical `?tab=` deep links redirect
 * permanently to the routes, mirroring the C-A1 /platform precedent. */
type SecretsTab = "store" | "projects" | "access" | "developer" | "sharing" | "engines" | "scanning" | "sync";
const secretsTabIds: readonly SecretsTab[] = ["store", "projects", "access", "developer", "sharing", "engines", "scanning", "sync"];

function secretsTabFromSearchParam(value: string | null): SecretsTab {
  return secretsTabIds.includes(value as SecretsTab) ? (value as SecretsTab) : "store";
}

/** Route → workspace: /secrets is the store; /secrets/<id> selects the rest. */
function secretsTabFromPath(pathname: string): SecretsTab {
  const segment = pathname.split("/")[2] ?? "";
  return segment !== "store" && secretsTabIds.includes(segment as SecretsTab) ? (segment as SecretsTab) : "store";
}

/** One plain-language question and one next action per workspace. The action
 * either focuses the first safe field on this page or opens the existing setup
 * surface that owns the required configuration. */
const secretsRouteUX = {
  store: {
    titleKey: "secrets.route.store",
    answerKey: "secrets.route.storeAnswer",
    detailKey: "secrets.route.storeDetails",
    actionKey: "secrets.route.storeAction",
    focusID: "secret-create-name",
  },
  projects: {
    titleKey: "secrets.route.projects",
    answerKey: "secrets.route.projectsAnswer",
    detailKey: "secrets.route.projectsDetails",
    actionKey: "secrets.route.projectsAction",
    focusID: "secret-projects-heading",
  },
  access: {
    titleKey: "secrets.route.access",
    answerKey: "secrets.route.accessAnswer",
    detailKey: "secrets.route.accessDetails",
    actionKey: "secrets.route.accessAction",
    focusID: "grant-subject",
  },
  developer: {
    titleKey: "secrets.route.developer",
    answerKey: "secrets.route.developerAnswer",
    detailKey: "secrets.route.developerDetails",
    actionKey: "secrets.route.developerAction",
    focusID: "developer-secret-name",
  },
  sharing: {
    titleKey: "secrets.route.sharing",
    answerKey: "secrets.route.sharingAnswer",
    detailKey: "secrets.route.sharingDetails",
    actionKey: "secrets.route.sharingAction",
    focusID: "share-value",
  },
  engines: {
    titleKey: "secrets.route.engines",
    answerKey: "secrets.route.enginesAnswer",
    detailKey: "secrets.route.enginesDetails",
    actionKey: "secrets.route.enginesAction",
    focusID: "source-setup-heading",
  },
  scanning: {
    titleKey: "secrets.tabs.scanning",
    answerKey: "secrets.route.scanningAnswer",
    detailKey: "secrets.route.scanningDetails",
    actionKey: "secrets.route.scanningAction",
    focusID: "secret-scan-path",
  },
  sync: {
    titleKey: "secrets.route.sync",
    answerKey: "secrets.route.syncAnswer",
    detailKey: "secrets.route.syncDetails",
    actionKey: "secrets.route.syncAction",
    focusID: "secret-sync-setup",
  },
} as const;

// The served schema exposes queued connector delivery. Keep this guard while
// generated clients are refreshed from OpenAPI so source tests remain type-safe.
function secretRotationQueued(rotation: SecretRotation): boolean {
  return "queued" in rotation && rotation.queued === true;
}

function SecretsHealthLink({ to, label, urgent, icon }: { to: string; label: string; urgent: boolean; icon: ReactNode }) {
  return (
    <li>
      <Link to={to} className="ui-panel flex min-h-20 items-center gap-3 p-4 hover:border-brand-accent/50">
        <span className={urgent ? "text-risk-critical" : "text-brand-accent"}>{icon}</span>
        <span className="text-sm font-semibold">{label}</span>
      </Link>
    </li>
  );
}

const rotationWatchMs = 5000;

/** What to say when a rotation that waited will never be carried out; a request that may still be approved has none. */
function endedRotationKey(request: PendingApprovalRequest): MessageKey | undefined {
  if (request.ended_reason === "withdrawn_by_requester") return "secrets.approvals.rotateWithdrawn";
  if (request.status === "denied") return "secrets.approvals.rotateDenied";
  if (request.status === "expired") return "secrets.approvals.rotateExpired";
  if (request.status === "superseded") return "secrets.approvals.rotateSuperseded";
  return undefined;
}

export function Secrets() {
  const { user } = useAuth();
  const { pathname } = useLocation();
  const { t } = useTranslation();
  const storeRead = useCan("secrets:read");
  const decoyRead = useCan("decoys:read");
  // A responder can inspect decoys without reading a single secret. Do this
  // before mounting the store, its posture queries or any sibling engines.
  if (!storeRead || (user && !hasPermission(user, "secrets:read"))) {
    if (pathname !== "/secrets/engines" || !user?.tenant_id || !user.subject || !decoyRead || !hasPermission(user, "decoys:read")) {
      return (
        <div className="grid gap-3">
          <h1 className="text-title font-semibold">{t("nav.item.secrets")}</h1>
          <p role="alert">{t("secrets.awsHoney.accessDenied")}</p>
        </div>
      );
    }
    return (
      <Suspense fallback={<SecretsWorkflowFallback />}>
        <h1 className="text-title font-semibold">{t("secrets.route.engines")}</h1>
        <p className="text-sm text-muted-foreground">{t("secrets.awsHoney.limited")}</p>
        <AWSHoneyTokenWorkflow />
      </Suspense>
    );
  }
  return <SecretsWorkspace />;
}

function SecretsWorkspace() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const { error: capabilityError, refetch: refreshCapabilities } = useCapabilities();
  const nativeStoreList = useCapabilityExecution("F63", "listSecrets");
  const canListStore = nativeStoreList.runnable && !capabilityError;
  const writeStore = useCan("secrets:write");
  const createAccess = useRuntimeOperationExecution("createSecret");
  const previewAccess = useRuntimeOperationExecution("previewSecretCreate");
  const importAccess = useRuntimeOperationExecution("importSecrets");
  const canCreate = writeStore && createAccess.runnable && previewAccess.runnable && !capabilityError;
  const canImport = writeStore && importAccess.runnable && !capabilityError;
  const loadGeneration = useRef<symbol | null>(null);
  const rotationScheduleList = useCapabilityExecution("F37", "listSecretRotationSchedules");
  const machineAuthMethodList = useCapabilityExecution("F58", "listMachineAuthMethods");
  const machineSessionList = useCapabilityExecution("F58", "listMachineSessions");
  const [overviewNow] = useState(() => Date.now());
  const location = useLocation();
  const [searchParams] = useSearchParams();
  // S-C2: the route decides the workspace; ?tab= is legacy-redirect input only.
  const tab = secretsTabFromPath(location.pathname);
  const routeUX = secretsRouteUX[tab];
  const legacyTab = location.pathname === "/secrets" ? secretsTabFromSearchParam(searchParams.get("tab")) : "store";
  const [storedItems, setItems] = useState<SecretMeta[]>([]);
  const items = useMemo(() => (canListStore ? storedItems : []), [canListStore, storedItems]);
  const [reviewRequired, setReviewRequired] = useState<boolean>();
  // A236-L4: bumped after a deletion so the deleted secrets panel lists it.
  const [deletedRefresh, setDeletedRefresh] = useState(0);
  const [nextCursor, setNextCursor] = useState<string | undefined>();
  const [loading, setLoading] = useState(true);
  const [storeProblem, setStoreProblem] = useState<{ status: number; message: string } | null>(null);
  const loadError = !canListStore || storeProblem !== null;
  const readStore = useCan("secrets:read");
  const previewOperation = useRuntimeOperationExecution("previewSecretAccess");
  const valueOperation = useRuntimeOperationExecution("getSecret");
  const canPlan = !loadError && readStore && previewOperation.runnable;
  const canTestValue = canPlan && valueOperation.runnable;
  const [notice, setNotice] = useState<string | null>(null);
  const [secretSearch, setSecretSearch] = useState("");
  const [detailSecretName, setDetailSecretName] = useState<string | null>(null);
  const [secretMenuName, setSecretMenuName] = useState<string | null>(null);

  const [createName, setCreateName] = useState("");
  const [createValue, setCreateValue] = useState("");
  const [createOwnerID, setCreateOwnerID] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const createNameRef = useRef<HTMLInputElement>(null);
  const [createBusy, setCreateBusy] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [createPreview, setCreatePreview] = useState<SecretStoreCreatePreview | null>(null);
  const [createPreviewBusy, setCreatePreviewBusy] = useState(false);
  const [createPreviewError, setCreatePreviewError] = useState<string | null>(null);
  const [createPreviewStale, setCreatePreviewStale] = useState(false);

  useEffect(() => {
    if (createOpen) createNameRef.current?.focus();
  }, [createOpen]);

  const [revealed, setRevealed] = useState<SecretValue | null>(null);
  const [revealBusy, setRevealBusy] = useState<string | null>(null);
  const [revealError, setRevealError] = useState<string | null>(null);

  const {
    name: rotateName,
    setName: setRotateName,
    entry: rotateValue,
    setEntry: setRotateValue,
    error: rotateError,
    setError: setRotateError,
    field: replacementField,
    prepare: prepareRotation,
  } = useSecretChangeDraft();
  // The version of the secret that the person chose to rotate, so that a second rotation
  // made meanwhile is not replaced without a word.
  const rotateBase = useRef<string | undefined>(undefined);
  const rotateRecord = items.find((item) => item.name === rotateName)?.edit_revision;
  useEffect(() => {
    rotateBase.current = rotateRecord;
    // Only choosing another secret moves the base.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rotateName]);
  const [rotateBusy, setRotateBusy] = useState(false);
  const {
    name: deleteName,
    setName: setDeleteName,
    entry: deleteConfirm,
    setEntry: setDeleteConfirm,
    error: deleteError,
    setError: setDeleteError,
    field: confirmationField,
    prepare: prepareDeletion,
  } = useSecretChangeDraft();
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [rotateWaiting, setRotateWaiting] = useState<string | null>(null);
  const [approvalQueue, setApprovalQueue] = useState<SecretApprovalQueueItem[]>([]);
  const [approvalBusy, setApprovalBusy] = useState<string | null>(null);

  const [accessName, setAccessName] = useState("");
  const accessAttempt = useRef<symbol | null>(null);
  const [accessEnvVar, setAccessEnvVar] = useState("DB_PASSWORD");
  const [accessResolve, setAccessResolve] = useState(false);
  const [accessReview, setAccessReview] = useState<{ requestKey: string; plan: SecretAccessPreview } | null>(null);
  const [accessReviewBusy, setAccessReviewBusy] = useState(false);
  const [accessReviewError, setAccessReviewError] = useState<string | null>(null);
  const [accessReviewStale, setAccessReviewStale] = useState(false);
  const [accessResult, setAccessResult] = useState<{ name: string; version?: number; fingerprint: string } | null>(null);
  const [accessBusy, setAccessBusy] = useState(false);
  const [accessError, setAccessError] = useState<string | null>(null);

  // C-S1 (DA-02 interim): grant console state — Job 2's grant step over the
  // existing idempotent /access and /ephemeral endpoints.
  const canGrant = useCan("access:write");
  const canReadTokens = useCan("access:read");
  const grantSubject = user?.subject ?? "";
  const [grantScopes, setGrantScopes] = useState("secrets:read");
  const [grantEphemeral, setGrantEphemeral] = useState(true);
  const [grantTTL, setGrantTTL] = useState("3600");
  const [grantBusy, setGrantBusy] = useState(false);
  const [grantError, setGrantError] = useState<string | null>(null);
  const [grantResult, setGrantResult] = useState<{ id: string; token: string; subject: string; expiresAt?: string } | null>(null);
  const [tokenRows, setTokenRows] = useState<APITokenList | null>(null);
  // C-S4 (DA-02 faithful): auth-method console state over the C-S2/C-S3
  // endpoints — methods projection + overlay, and the issued-session ledger.
  const canAdminMethods = useCan("secrets:write");
  const [authMethods, setAuthMethods] = useState<MachineAuthMethod[] | null>(null);
  const [machineSessions, setMachineSessions] = useState<MachineSessionRecord[] | null>(null);
  const [methodBusy, setMethodBusy] = useState<string | null>(null);
  const [methodError, setMethodError] = useState<string | null>(null);
  const [sessionBusy, setSessionBusy] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);

  const [sharingTask, setSharingTask] = useState<"share" | "machine" | null>(null);
  const [shareLinkToken, setShareLinkToken] = useState("");
  const [sourceSetup, setSourceSetup] = useState(0);
  const [engineTask, setEngineTask] = useState<"dynamic" | "honeytokens" | "transit" | "pki" | null>(null);

  const { owners, ownersAvailable, repoScanPosture, thirdPartyPosture, cloudManagers, operatorPosture, workloadInjection, unvaultedPosture, syncCatalog } =
    useSecretPosture();

  const [rotationRunKey, setRotationRunKey] = useState("");
  const [rotationRunOldRef, setRotationRunOldRef] = useState("");
  const [rotationRunProvider, setRotationRunProvider] = useState("");
  const [rotationRunTarget, setRotationRunTarget] = useState("");
  const [rotationRunRemoteKey, setRotationRunRemoteKey] = useState("");
  const [rotationRunTTL, setRotationRunTTL] = useState("");
  const rotationKeyInput = useRef<HTMLInputElement>(null);
  const draftEmpty = ![rotationRunKey, rotationRunOldRef, rotationRunProvider, rotationRunTarget, rotationRunRemoteKey, rotationRunTTL].some(Boolean);
  const [applicationLabels, setApplicationLabels] = useState("");
  const [retirementDelay, setRetirementDelay] = useState("");
  const [acceptedTerms, setAcceptedTerms] = useState<string | null>(null);
  const staticProvider = !!rotationRunProvider.trim() && !/^(connector:|dynamic-lease:)/.test(rotationRunProvider.trim());
  // Consent belongs to the displayed terms and the current operator only.
  const termsKey = JSON.stringify([
    user?.tenant_id,
    user?.subject,
    rotationRunProvider,
    rotationRunKey,
    rotationRunOldRef,
    rotationRunTarget,
    rotationRunRemoteKey,
    rotationRunTTL,
    applicationLabels,
    retirementDelay,
  ]);
  const acceptedSinglePhase = staticProvider && termsKey === acceptedTerms;
  const [acceptedFormTerms, setAcceptedFormTerms] = useState<string | null>(null);
  const acceptedFormChange = staticProvider && termsKey === acceptedFormTerms;
  const [rotationRunBusy, setRotationRunBusy] = useState(false);
  const [rotationRunError, setRotationRunError] = useState<{ stage: "review" | "rejected" | "unknown"; message: string } | null>(null);
  const uncertainRotation = rotationRunError?.stage === "unknown";
  const [rotationRun, setRotationRun] = useState<SecretRotation | null>(null);
  const [rotationPreview, setRotationPreview] = useState<{
    requestKey: string;
    request: SecretRotationRequest;
    plan: SecretRotationPreview;
    termsKey: string;
    idempotencyKey: string;
  } | null>(null);
  const rotationRequest = useMemo<SecretRotationRequest>(() => {
    const ttlSeconds = Number(rotationRunTTL.trim());
    const consumers = staticProvider
      ? applicationLabels
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean)
      : [];
    return {
      ...(consumers.length ? { consumers } : {}),
      ...(staticProvider && retirementDelay ? { retire_after_seconds: Number(retirementDelay) } : {}),
      ...(acceptedSinglePhase ? { acknowledge_single_phase: true } : {}),
      ...(acceptedFormChange ? { accept_value_form_change: true } : {}),
      key: rotationRunKey.trim(),
      old_ref: rotationRunOldRef.trim(),
      provider: rotationRunProvider.trim(),
      ...(rotationRunTarget.trim() ? { target: rotationRunTarget.trim() } : {}),
      ...(rotationRunRemoteKey.trim() ? { remote_key: rotationRunRemoteKey.trim() } : {}),
      ...(rotationRunTTL.trim() && Number.isInteger(ttlSeconds) && ttlSeconds > 0 ? { ttl_seconds: ttlSeconds } : {}),
    };
  }, [
    rotationRunKey,
    rotationRunOldRef,
    rotationRunProvider,
    rotationRunRemoteKey,
    rotationRunTarget,
    rotationRunTTL,
    staticProvider,
    applicationLabels,
    retirementDelay,
    acceptedSinglePhase,
    acceptedFormChange,
  ]);
  const rotationRequestKey = JSON.stringify([termsKey, rotationRequest]);
  const canRotate = writeStore && !loadError && !capabilityError;
  const reviewedRotation = canRotate && rotationPreview?.requestKey === rotationRequestKey ? rotationPreview : null;
  const showConsent = canRotate && staticProvider && rotationPreview?.termsKey === termsKey && rotationPreview.plan.rotation_phase === "single_phase";
  // The preview answers with the forms of the current and the new value; the
  // generated type does not list them yet.
  const formFacts: ValueFormFacts & { value_form_change?: boolean } = (rotationPreview?.plan ?? {}) as ValueFormFacts & { value_form_change?: boolean };
  const showFormConsent = canRotate && staticProvider && rotationPreview?.termsKey === termsKey && formFacts.value_form_change === true;

  const [rotationSchedules, setRotationSchedules] = useState<SecretRotationSchedule[] | null>(null);
  // The attention board looks at every stored secret, not the page the list
  // shows: with more pages behind it, every page is read (up to a cap).
  const [fullItems, setFullItems] = useState<SecretMeta[] | null>(null);
  const [fullItemsCapped, setFullItemsCapped] = useState(false);
  const [scheduleDialogOpen, setScheduleDialogOpen] = useState(false);
  const [scheduleName, setScheduleName] = useState("");
  const [scheduleKey, setScheduleKey] = useState("");
  const [scheduleOldRef, setScheduleOldRef] = useState("");
  const [scheduleProvider, setScheduleProvider] = useState("");
  // The server refuses a destination that nobody configured; the form says so before it is sent.
  const scheduleTarget = scheduleProvider.trim().startsWith("connector:") ? scheduleProvider.trim().slice("connector:".length).trim() : "";
  const unknownScheduleTarget = !!scheduleTarget && !!syncCatalog && !syncCatalog.configured_targets.includes(scheduleTarget);
  const [scheduleInterval, setScheduleInterval] = useState("86400");
  // A201-L1: the lease lifetime each scheduled dynamic-lease rotation issues.
  const [scheduleTTL, setScheduleTTL] = useState("");
  const [scheduleNextRunAt, setScheduleNextRunAt] = useState("");
  const [scheduleEnabled, setScheduleEnabled] = useState(true);
  const [scheduleBusy, setScheduleBusy] = useState(false);
  const [scheduleError, setScheduleError] = useState<string | null>(null);
  // Set when the server refuses a static schedule because it would change the
  // form of the stored value; the operator may then accept the change.
  const [scheduleFormChange, setScheduleFormChange] = useState<ValueFormFacts | null>(null);
  const [scheduleAcceptForm, setScheduleAcceptForm] = useState(false);
  const [runDueBusy, setRunDueBusy] = useState(false);
  const [runDueError, setRunDueError] = useState<string | null>(null);
  const [dueRuns, setDueRuns] = useState<SecretRotationScheduleRun[] | null>(null);
  const [dueDeferred, setDueDeferred] = useState<SecretRotationDeferredEvidence[]>([]);
  const [dueLimits, setDueLimits] = useState<{ run: boolean; scan: boolean } | null>(null);

  const [credentialRequestID, setCredentialRequestID] = useState("");
  const [credentialMethod, setCredentialMethod] = useState("");
  const [credentialPayload, setCredentialPayload] = useState("");
  const [credentialPublicKey, setCredentialPublicKey] = useState("");
  const [credentialTTL, setCredentialTTL] = useState("");
  const [credentialBusy, setCredentialBusy] = useState(false);
  const [credentialError, setCredentialError] = useState<string | null>(null);
  const [credential, setCredential] = useState<EphemeralCredential | null>(null);
  const [credentialCopied, setCredentialCopied] = useState<"request_id" | "certificate" | null>(null);

  async function load(cursor?: string) {
    if (nativeStoreList.checking) return;
    const generation = Symbol();
    loadGeneration.current = generation;
    // Clear previously visible metadata as soon as access changes, even if
    // a slow, independent posture check is still running.
    if (!canListStore) {
      setItems([]);
      setAccessName("");
      setDetailSecretName(null);
      setNextCursor(undefined);
      setReviewRequired(undefined);
      setStoreProblem(null);
    }
    setLoading(true);
    try {
      const page = canListStore ? await api.secretPage({ limit: 20, cursor }) : null;
      if (generation !== loadGeneration.current) return;
      if (canListStore && !page) throw new Error(t("secrets.store.unknown"));
      setStoreProblem(null);
      setReviewRequired(page?.secret_change_approval_required);
      if (page) {
        setItems((current) => (cursor ? mergeMeta(current, page.items) : page.items));
        setNextCursor(page.next_cursor);
        setAccessName((current) => current || page.items[0]?.name || "");
      }
    } catch (err) {
      if (generation !== loadGeneration.current) return;
      const status = err instanceof ApiError ? err.status : 0;
      if (status === 401 || status === 403) {
        setItems([]);
        setAccessName("");
        setDetailSecretName(null);
        setNextCursor(undefined);
      }
      setReviewRequired(undefined);
      setStoreProblem({ status, message: apiProblemMessage(err, t("secrets.store.unknown")) });
    } finally {
      if (generation === loadGeneration.current) setLoading(false);
    }
  }

  useEffect(() => {
    if (!nativeStoreList.checking) void load();
    return () => {
      loadGeneration.current = null;
    };
    // The primitive posture fields intentionally retrigger the first read when
    // the live capability projection finishes loading or changes at runtime.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nativeStoreList.checking, canListStore, nativeStoreList.state, nativeStoreList.unavailable?.detail]);

  const refreshRotationSchedules = () => {
    if (rotationScheduleList.checking) return Promise.resolve();
    if (!rotationScheduleList.runnable) {
      setRotationSchedules(null);
      return Promise.resolve();
    }
    return Promise.resolve()
      .then(() => readRows(api.secretRotationSchedules, 10))
      .then((page) => setRotationSchedules(page.items))
      .catch(() => undefined);
  };

  // Further pages are read once, when the list first shows that it has them,
  // and not again on each refresh. A list longer than the cap is said to be
  // the first rows only.
  const fullRead = useRef(false);
  useEffect(() => {
    if (loading || !nextCursor || fullRead.current) return;
    fullRead.current = true;
    void readRows(api.secretPage).then(
      (page) => {
        setFullItems(page.items);
        setFullItemsCapped(page.more);
      },
      () => {
        fullRead.current = false;
      },
    );
  }, [loading, nextCursor]);
  const overviewItems = nextCursor ? fullItems : items;

  useEffect(() => {
    if (!rotationScheduleList.checking) void refreshRotationSchedules();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rotationScheduleList.checking, rotationScheduleList.runnable]);

  const selectedMeta = useMemo(() => items.find((item) => item.name === accessName) ?? items[0] ?? null, [items, accessName]);
  const accessRequest = useMemo(
    () => ({ name: accessName.trim() || selectedMeta?.name || "", env_var: accessEnvVar.trim(), resolve: accessResolve }),
    [accessEnvVar, accessName, accessResolve, selectedMeta?.name],
  );
  const accessRequestKey = JSON.stringify(accessRequest);
  const reviewedAccess = canPlan && accessReview?.requestKey === accessRequestKey ? accessReview : null;
  const readyToTest = reviewedAccess?.plan.ready && canTestValue;
  const ownerByID = useMemo(() => new Map(owners.map((owner) => [owner.id, owner])), [owners]);
  const filteredItems = useMemo(() => {
    const needle = secretSearch.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((item) =>
      [
        item.name,
        ownerByID.get(item.owner_id ?? "")?.name ?? (item.owner_id && !ownersAvailable ? "" : "unassigned"),
        item.environment ?? ownerByID.get(item.owner_id ?? "")?.environment ?? "",
        String(item.version ?? ""),
        item.created_at ?? "",
        item.updated_at ?? "",
        "native store",
      ]
        .join(" ")
        .toLowerCase()
        .includes(needle),
    );
  }, [items, ownerByID, ownersAvailable, secretSearch]);
  const detailSecret = useMemo(() => items.find((item) => item.name === detailSecretName) ?? null, [detailSecretName, items]);
  const unownedSecrets = useMemo(
    () => (overviewItems ?? items).filter((item) => !item.owner_id || (ownersAvailable && !ownerByID.has(item.owner_id))),
    [items, overviewItems, ownerByID, ownersAvailable],
  );
  const overdueSchedules = useMemo(
    () =>
      (rotationSchedules ?? []).filter((schedule) => {
        const nextRun = new Date(schedule.next_run_at).getTime();
        return schedule.enabled && Number.isFinite(nextRun) && nextRun <= overviewNow;
      }),
    [overviewNow, rotationSchedules],
  );
  const failedSchedules = useMemo(
    () => (rotationSchedules ?? []).filter((schedule) => ["failed", "delivery_failed", "rollback_failed", "unsupported"].includes(schedule.last_run_status)),
    [rotationSchedules],
  );
  const leakedFindings = unvaultedPosture?.summary.leaked_secret_findings ?? 0;
  const independentChecksLive = Boolean(
    unvaultedPosture && repoScanPosture && thirdPartyPosture && cloudManagers && operatorPosture && workloadInjection && syncCatalog,
  );
  const nativeStoreUnavailable =
    independentChecksLive && !capabilityError && !nativeStoreList.checking && nativeStoreList.unavailable?.code === "dependency_not_configured";
  const secretOverviewComplete =
    !loading && !loadError && rotationSchedules !== null && overviewItems !== null && unvaultedPosture !== null && ownersAvailable === true;
  const secretAttention = useMemo(() => {
    const rows: Array<{ id: string; name: string; detail: string; consequence: string; to: string; action: string }> = [];
    const failed = new Set<string>();
    for (const schedule of failedSchedules) {
      failed.add(schedule.id);
      rows.push({
        id: `failed:${schedule.id}`,
        name: schedule.name,
        detail: schedule.last_error || t("secrets.overview.deliveryFailureFallback"),
        consequence: t("secrets.overview.deliveryFailureConsequence"),
        to: "/secrets/sync",
        action: t("secrets.overview.repairDelivery"),
      });
    }
    for (const schedule of overdueSchedules) {
      if (failed.has(schedule.id)) continue;
      rows.push({
        id: `overdue:${schedule.id}`,
        name: schedule.name,
        detail: t("secrets.overview.rotationOverdue"),
        consequence: t("secrets.overview.rotationConsequence"),
        to: "/secrets?focus=rotation",
        action: t("secrets.overview.reviewRotation"),
      });
    }
    if (leakedFindings > 0) {
      rows.push({
        id: "leaks",
        name: t("secrets.overview.leakName"),
        detail: t("secrets.overview.leakDetail", { count: String(leakedFindings) }),
        consequence: t("secrets.overview.leakConsequence"),
        to: "/secrets/scanning",
        action: t("secrets.overview.reviewLeaks"),
      });
    }
    for (const secret of unownedSecrets) {
      rows.push({
        id: `owner:${secret.name}`,
        name: secret.name,
        detail: t("secrets.overview.ownerMissing"),
        consequence: t("secrets.overview.ownerConsequence"),
        to: "/secrets?owner=missing",
        action: t("secrets.overview.assignOwner"),
      });
    }
    return rows;
  }, [failedSchedules, leakedFindings, overdueSchedules, t, unownedSecrets]);
  // Keep independent findings actionable during an inventory outage without
  // presenting their count as the full scope of the incident.
  const attentionMore = useShowMore(secretAttention, 8);
  const showAttentionCount = secretAttention.length > 0 && !storeProblem;

  const secretColumns = useMemo<Array<DataGridColumn<SecretMeta>>>(
    () => [
      {
        id: "name",
        header: "Secret",
        sortable: true,
        cell: (item) => (
          <button
            type="button"
            aria-label={t("secrets.store.viewMetadataFor", { name: item.name })}
            className="break-all text-start font-medium underline decoration-border underline-offset-4 hover:decoration-foreground"
            onClick={() => setDetailSecretName(item.name)}
          >
            {item.name}
          </button>
        ),
      },
      {
        id: "owner",
        header: translateNow("source.owner.4b1b8aa360"),
        cell: (item) =>
          ownerByID.get(item.owner_id ?? "")?.name ?? t(item.owner_id && !ownersAvailable ? "secrets.projects.ownerUnknown" : "secrets.store.unassignedOwner"),
      },
      {
        id: "environment",
        header: t("owners.readiness.environment"),
        cell: (item) => item.environment || ownerByID.get(item.owner_id ?? "")?.environment || "—",
      },
      { id: "updated", header: "Updated", cell: (item) => formatDate(item.updated_at) },
      {
        id: "actions",
        header: "Action",
        cell: (item) => (
          <div className="relative flex flex-wrap items-start gap-1.5">
            <Button type="button" size="sm" variant="outline" onClick={() => void revealSecret(item.name)} disabled={revealBusy === item.name}>
              {revealBusy === item.name ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Eye className="h-4 w-4" aria-hidden="true" />}
              {t("secrets.store.revealValue")}
            </Button>
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={t("secrets.store.moreActionsFor", { name: item.name })}
              aria-expanded={secretMenuName === item.name}
              className="h-9 w-9"
              onClick={() => setSecretMenuName((openName) => (openName === item.name ? null : item.name))}
            >
              <MoreHorizontal className="h-4 w-4" aria-hidden="true" />
            </Button>
            {secretMenuName === item.name && (
              <div
                role="group"
                aria-label={t("secrets.store.actionsFor", { name: item.name })}
                className="basis-full rounded-panel border border-border bg-card p-1 shadow-elevation1"
              >
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="w-full justify-start"
                  onClick={() => {
                    setSecretMenuName(null);
                    prepareRotation(item.name);
                  }}
                >
                  <RotateCw className="h-4 w-4" aria-hidden="true" />
                  {translateNow("source.prepare.rotate.9534e0ec7e")}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="w-full justify-start text-risk-critical"
                  onClick={() => {
                    setSecretMenuName(null);
                    prepareDeletion(item.name);
                  }}
                >
                  <Trash2 className="h-4 w-4" aria-hidden="true" />
                  {translateNow("source.prepare.delete.6d0f9a0ea2")}
                </Button>
              </div>
            )}
          </div>
        ),
      },
    ],
    [ownerByID, ownersAvailable, prepareDeletion, prepareRotation, revealBusy, secretMenuName, t],
  );

  function queueSecretApproval(action: SecretApprovalAction, name: string, idempotencyKey: string, err: unknown): boolean {
    const message = apiProblemMessage(err, t("secrets.approvals.requiredFallback"));
    if (!(err instanceof ApiError) || err.status !== 403 || !/dual control/i.test(message)) return false;
    // The approval is bound to one AN-5 command. A name/action match could
    // select another pending request after an edit or a previous retry.
    const match = /request_id=([0-9a-f-]{36}) intent_digest=(sha256:[0-9a-f]{64})/i.exec(message);
    if (!match) return false;
    const id = secretApprovalQueueID(action, name);
    setApprovalQueue((current) => {
      const existing = current.find((item) => item.id === id);
      return [
        {
          ...existing,
          id,
          name,
          action,
          requestId: match[1],
          intentDigest: match[2],
          idempotencyKey,
          openedAt: existing?.openedAt ?? new Date().toISOString(),
          versionAtRequest: existing?.versionAtRequest ?? items.find((secret) => secret.name === name)?.version,
          status: "pending",
          error: action === "rotate" ? undefined : message,
        },
        ...current.filter((item) => item.id !== id),
      ];
    });
    return true;
  }

  function updateApprovalQueueItem(id: string, patch: Partial<SecretApprovalQueueItem>) {
    setApprovalQueue((current) => current.map((item) => (item.id === id ? { ...item, ...patch } : item)));
  }

  function canRetryApproval(item: SecretApprovalQueueItem): boolean {
    if (item.status === "completed") return false;
    if (item.action === "rotate") return rotateName === item.name && rotateValue.trim() !== "";
    if (item.action === "delete") return deleteName === item.name && deleteConfirm === item.name;
    return false;
  }

  async function approveSecretApproval(item: SecretApprovalQueueItem) {
    const busyKey = `${item.id}:approve`;
    setApprovalBusy(busyKey);
    try {
      const requests = await api.approvalRequests();
      const exactRequest = requests.find(
        (request) =>
          request.id === item.requestId &&
          request.intent_digest === item.intentDigest &&
          request.resource_kind === "secret" &&
          request.resource_id === `secret:${item.name}` &&
          request.action === item.action &&
          request.status === "pending",
      );
      if (!exactRequest) throw new Error(t("source.no.pending.approvals.261de9be5f"));
      const approval = await api.approveSecretChange(item.name, {
        action: item.action,
        request_id: exactRequest.id,
        intent_digest: exactRequest.intent_digest,
      });
      updateApprovalQueueItem(item.id, {
        status: "approved",
        approvals: approval.approvals,
        approver: approval.approver,
        approver_person: approval.approver_person,
        error: undefined,
      });
      setNotice(
        t("secrets.approvals.approvedNotice", {
          approver: who(approval.approver, approval.approver_person),
          action: secretApprovalActionLabel(item.action, t),
          name: item.name,
        }),
      );
    } catch (err) {
      updateApprovalQueueItem(item.id, { error: apiProblemMessage(err, t("secrets.approvals.approveFailed")) });
    } finally {
      setApprovalBusy(null);
    }
  }

  async function retrySecretApproval(item: SecretApprovalQueueItem) {
    const busyKey = `${item.id}:retry`;
    setApprovalBusy(busyKey);
    try {
      if (item.action === "rotate") {
        if (rotateName !== item.name || rotateValue.trim() === "") {
          throw new Error(t("secrets.approvals.rotateRetryNeedsForm", { name: item.name }));
        }
        const meta = await api.rotateSecret(item.name, { value: rotateValue, edit_revision: rotateBase.current }, item.idempotencyKey);
        setItems((current) => mergeMeta(current, [meta]));
        setRotateName("");
        setRotateValue("");
        setRotateError(null);
        updateApprovalQueueItem(item.id, { status: "completed", error: undefined });
        setNotice(t("secrets.approvals.rotatedAfterApproval", { name: meta.name, version: meta.version ?? "" }));
        return;
      }
      if (item.action === "delete") {
        if (deleteName !== item.name || deleteConfirm !== item.name) {
          throw new Error(t("secrets.approvals.deleteRetryNeedsForm", { name: item.name }));
        }
        await api.deleteSecret(item.name, item.idempotencyKey);
        forgetCommand(pendingScope(user), ["delete-secret", item.name]);
        setItems((current) => current.filter((secret) => secret.name !== item.name));
        setDeletedRefresh((n) => n + 1);
        setDeleteName("");
        setDeleteConfirm("");
        setDeleteError(null);
        updateApprovalQueueItem(item.id, { status: "completed", error: undefined });
        setNotice(t("secrets.approvals.deletedAfterApproval", { name: item.name }));
        return;
      }
      throw new Error(t("secrets.approvals.recoverRetryUnsupported"));
    } catch (err) {
      if (!queueSecretApproval(item.action, item.name, item.idempotencyKey, err)) {
        updateApprovalQueueItem(item.id, { error: apiProblemMessage(err, t("secrets.approvals.retryFailed")) });
      }
    } finally {
      setApprovalBusy(null);
    }
  }

  function invalidateCreatePreview() {
    if (createPreview) setCreatePreviewStale(true);
    setCreatePreview(null);
    setCreatePreviewError(null);
  }

  async function reviewCreate() {
    setCreateError(null);
    setCreatePreviewError(null);
    setNotice(null);
    setCreatePreviewBusy(true);
    try {
      const plan = await api.previewSecretCreate({ name: createName, owner_id: createOwnerID || undefined, value: createValue });
      setCreatePreview(plan);
      setCreatePreviewStale(false);
    } catch (err) {
      setCreatePreview(null);
      setCreatePreviewError(apiProblemMessage(err, t("secrets.store.previewFailed")));
    } finally {
      setCreatePreviewBusy(false);
    }
  }

  async function submitCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCreateError(null);
    setNotice(null);
    if (!createPreview?.ready) {
      setCreateError(t("secrets.store.reviewRequired"));
      return;
    }
    setCreateBusy(true);
    try {
      const meta = await api.createSecret({ name: createName, owner_id: createOwnerID || undefined, value: createValue });
      setItems((current) => mergeMeta(current, [meta]));
      setCreateName("");
      setCreateValue("");
      setCreateOwnerID("");
      setCreatePreview(null);
      setCreatePreviewStale(false);
      setCreateOpen(false);
      setNotice(`Secret ${meta.name} stored as version ${meta.version}. The value was sealed and is not shown after submit.`);
    } catch (err) {
      setCreateError(apiProblemMessage(err, "Could not create secret"));
    } finally {
      setCreateBusy(false);
    }
  }

  function closeCreateForm() {
    // A canceled secret value should leave React state immediately, just as a
    // submitted value does. Names and ownership are cleared too so reopening
    // cannot look like a half-finished mutation.
    setCreateName("");
    setCreateValue("");
    setCreateOwnerID("");
    setCreateError(null);
    setCreatePreview(null);
    setCreatePreviewError(null);
    setCreatePreviewStale(false);
    setCreateOpen(false);
  }

  useEffect(() => {
    if (!canCreate && createOpen) closeCreateForm();
  }, [canCreate, createOpen]);

  async function revealSecret(name: string) {
    setRevealError(null);
    setRevealed(null);
    setRevealBusy(name);
    try {
      setRevealed(await api.getSecret(name));
    } catch (err) {
      setRevealError(apiProblemMessage(err, "Could not reveal secret"));
    } finally {
      setRevealBusy(null);
    }
  }

  // The server writes an approved rotation by itself; watch the version instead of asking the person to press anything.
  const waitingRotations = approvalQueue.filter((item) => item.action === "rotate" && item.status !== "completed" && item.status !== "closed");
  const waitingRotationKey = waitingRotations.map((item) => item.name).join("\n");
  useEffect(() => {
    if (waitingRotationKey === "") return;
    const timer = window.setInterval(() => {
      // A request that was turned down writes nothing, so the version alone would wait for ever.
      void api
        .approvalRequestHistory({ cursor: "", limit: 100 })
        .then((page) => {
          for (const item of waitingRotations) {
            const request = page.items.find((candidate) => candidate.id === item.requestId);
            const key = request && endedRotationKey(request);
            if (!key) continue;
            const ended = t(key, { name: item.name });
            updateApprovalQueueItem(item.id, { status: "closed", ended, error: undefined });
            setRotateWaiting((current) => (current === item.name ? null : current));
            setNotice(ended);
          }
        })
        // A person who may not read the requests keeps the waiting message.
        .catch(() => undefined);
      for (const item of waitingRotations) {
        void api
          .secretPage({ limit: 20, query: item.name })
          .then((page) => {
            const meta = page.items.find((secret) => secret.name === item.name);
            if (!meta || item.versionAtRequest === undefined || meta.version <= item.versionAtRequest) return;
            setItems((current) => mergeMeta(current, [meta]));
            updateApprovalQueueItem(item.id, { status: "completed", error: undefined });
            setRotateWaiting((current) => (current === item.name ? null : current));
            setNotice(t("secrets.approvals.rotatedAfterApproval", { name: meta.name, version: meta.version }));
          })
          .catch(() => undefined);
      }
    }, rotationWatchMs);
    return () => window.clearInterval(timer);
    // The list of waiting names is the dependency: a re-render with the same names keeps one timer.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [waitingRotationKey]);

  async function submitRotate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setRotateError(null);
    setRotateWaiting(null);
    setNotice(null);
    setRotateBusy(true);
    const pendingName = rotateName;
    const idempotencyKey = newIdempotencyKey();
    try {
      const meta = await api.rotateSecret(pendingName, { value: rotateValue, edit_revision: rotateBase.current }, idempotencyKey);
      setItems((current) => mergeMeta(current, [meta]));
      setRotateName("");
      setRotateValue("");
      setNotice(`Secret ${meta.name} rotated to version ${meta.version}. The replacement value was not rendered.`);
    } catch (err) {
      if (queueSecretApproval("rotate", pendingName, idempotencyKey, err)) {
        // The server keeps the new value with the request and writes it once the change is approved.
        setRotateWaiting(pendingName);
        setRotateName("");
        setRotateValue("");
      } else {
        setRotateError(apiProblemMessage(err, "Could not rotate secret"));
      }
    } finally {
      setRotateBusy(false);
    }
  }

  async function submitDelete(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setDeleteError(null);
    setNotice(null);
    setDeleteBusy(true);
    const pendingName = deleteName;
    const command = ["delete-secret", pendingName];
    const idempotencyKey = recallCommand(pendingScope(user), command)?.key ?? newIdempotencyKey();
    rememberCommand(pendingScope(user), command, { key: idempotencyKey });
    try {
      await api.deleteSecret(pendingName, idempotencyKey);
      forgetCommand(pendingScope(user), command);
      setItems((current) => current.filter((item) => item.name !== pendingName));
      setDeletedRefresh((n) => n + 1);
      setNotice(`Secret ${pendingName} deleted from the native store.`);
      setDeleteName("");
      setDeleteConfirm("");
    } catch (err) {
      if (queueSecretApproval("delete", pendingName, idempotencyKey, err)) {
        setDeleteError(t("secrets.approvals.deletePending"));
      } else {
        settleRefused(pendingScope(user), command, err);
        setDeleteError(apiProblemMessage(err, "Could not delete secret"));
      }
    } finally {
      setDeleteBusy(false);
    }
  }

  // If the operator or operation changes, a late reply cannot restore the
  // previous plan or attach an old successful read to a new review.
  useEffect(() => {
    accessAttempt.current = null;
    setAccessReviewBusy(false);
    setAccessBusy(false);
    setAccessReview(null);
    setAccessReviewError(null);
    setAccessReviewStale(false);
    setAccessError(null);
    setAccessResult(null);
  }, [canPlan, canTestValue, previewOperation.state, valueOperation.state, user?.tenant_id, user?.subject]);

  function invalidateAccessReview() {
    accessAttempt.current = null;
    setAccessReviewBusy(false);
    setAccessBusy(false);
    if (accessReview) setAccessReviewStale(true);
    setAccessReview(null);
    setAccessReviewError(null);
    setAccessError(null);
    setAccessResult(null);
  }

  async function reviewAccess(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canPlan || accessReviewBusy || accessBusy || !accessRequest.name || !accessRequest.env_var) return;
    const attempt = Symbol();
    accessAttempt.current = attempt;
    setAccessReview(null);
    setAccessReviewError(null);
    setAccessError(null);
    setAccessResult(null);
    setAccessReviewBusy(true);
    try {
      const plan = await api.previewSecretAccess(accessRequest);
      if (accessAttempt.current !== attempt) return;
      if (
        plan.capability !== "F64" ||
        plan.operation !== "read_for_process" ||
        !plan.effect_free ||
        plan.name !== accessRequest.name ||
        plan.env_var !== accessRequest.env_var ||
        plan.resolve_references !== accessRequest.resolve
      ) {
        throw new Error(t("secrets.developer.contractMismatch"));
      }
      setAccessReview({ requestKey: accessRequestKey, plan });
      setAccessReviewStale(false);
    } catch (err) {
      if (accessAttempt.current !== attempt) return;
      setAccessReview(null);
      setAccessReviewError(apiProblemMessage(err, t("secrets.developer.reviewFailed")));
    } finally {
      if (accessAttempt.current === attempt) setAccessReviewBusy(false);
    }
  }

  async function runAccessTest() {
    if (!canTestValue || accessReviewBusy || accessBusy) return;
    if (!reviewedAccess?.plan.ready) {
      setAccessError(t("secrets.developer.reviewRequired"));
      return;
    }
    const plan = reviewedAccess.plan;
    const attempt = Symbol();
    accessAttempt.current = attempt;
    setAccessError(null);
    setAccessResult(null);
    setAccessBusy(true);
    try {
      const value = await api.getSecret(plan.name, { resolve: plan.resolve_references });
      if (accessAttempt.current !== attempt) return;
      if (value.name !== plan.name || (plan.version != null && value.version !== plan.version)) {
        setAccessReview(null);
        setAccessReviewStale(true);
        setAccessError(t("secrets.developer.versionChanged"));
        return;
      }
      setAccessResult({ name: value.name, version: value.version, fingerprint: plan.request_fingerprint });
    } catch (err) {
      if (accessAttempt.current !== attempt) return;
      setAccessError(apiProblemMessage(err, t("secrets.developer.testFailed")));
    } finally {
      if (accessAttempt.current === attempt) setAccessBusy(false);
    }
  }

  /* ------------------------------------------------------------- C-S1 ---- */

  /** Best-effort roster/ledger reads: grant suggestions and the token table
   * are never load-bearing for the rest of the Secrets page. */
  async function readGrantRoster<T>(load: () => Promise<T>): Promise<T | null> {
    try {
      return (await load()) ?? null;
    } catch {
      return null;
    }
  }

  async function refreshTokenLedger() {
    const page = await readGrantRoster(() => api.apiTokens({ includeRevoked: true, limit: 50 }));
    setTokenRows(page?.items ? page : null);
  }

  async function refreshAuthMethods() {
    if (!machineAuthMethodList.runnable) {
      setAuthMethods(null);
      return;
    }
    const page = await readGrantRoster(() => api.machineAuthMethods());
    setAuthMethods(page?.items ?? null);
  }

  async function refreshMachineSessions() {
    if (!machineSessionList.runnable) {
      setMachineSessions(null);
      return;
    }
    const page = await readGrantRoster(() => api.machineSessions({ limit: 50 }));
    setMachineSessions(page?.items ?? null);
  }

  async function toggleAuthMethod(name: string, disable: boolean) {
    setMethodBusy(name);
    setMethodError(null);
    try {
      if (disable) {
        await api.disableMachineAuthMethod(name);
      } else {
        await api.enableMachineAuthMethod(name);
      }
      await refreshAuthMethods();
    } catch (err) {
      setMethodError(apiProblemMessage(err, t("secrets.methods.failedTitle")));
    } finally {
      setMethodBusy(null);
    }
  }

  async function revokeMachineSessionRow(id: string) {
    setSessionBusy(id);
    setSessionError(null);
    try {
      await api.revokeMachineSession(id);
      await refreshMachineSessions();
    } catch (err) {
      setSessionError(apiProblemMessage(err, t("secrets.sessions.failedTitle")));
    } finally {
      setSessionBusy(null);
    }
  }

  useEffect(() => {
    let active = true;
    if (canReadTokens) {
      void readGrantRoster(() => api.apiTokens({ includeRevoked: true, limit: 50 })).then((page) => {
        if (active) setTokenRows(page?.items ? page : null);
      });
    }
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    let active = true;
    if (!machineAuthMethodList.checking) {
      if (machineAuthMethodList.runnable) {
        void readGrantRoster(() => api.machineAuthMethods()).then((page) => {
          if (active) setAuthMethods(page?.items ?? null);
        });
      } else {
        setAuthMethods(null);
      }
    }
    if (!machineSessionList.checking) {
      if (machineSessionList.runnable) {
        void readGrantRoster(() => api.machineSessions({ limit: 50 })).then((page) => {
          if (active) setMachineSessions(page?.items ?? null);
        });
      } else {
        setMachineSessions(null);
      }
    }
    return () => {
      active = false;
    };
  }, [machineAuthMethodList.checking, machineAuthMethodList.runnable, machineSessionList.checking, machineSessionList.runnable]);

  async function submitGrant(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setGrantError(null);
    setGrantResult(null);
    setGrantBusy(true);
    try {
      const subject = grantSubject.trim();
      const scopes = grantScopes
        .split(",")
        .map((scope) => scope.trim())
        .filter(Boolean);
      if (subject !== user?.subject) {
        setGrantError(t("secrets.grant.selfOnly"));
        return;
      }
      if (grantEphemeral) {
        const ttl = Number(grantTTL.trim());
        const key = await api.issueEphemeralAPIKey({ subject, scopes, ttl_seconds: Number.isFinite(ttl) && ttl > 0 ? Math.floor(ttl) : 3600 });
        setGrantResult({ id: key.id, token: key.token, subject: key.subject, expiresAt: key.expires_at });
      } else {
        const created = await api.createAPIToken({ subject, scopes });
        setGrantResult({ id: created.id, token: created.token, subject: created.subject, expiresAt: created.expires_at });
      }
      await refreshTokenLedger();
    } catch (err) {
      setGrantError(apiProblemMessage(err, t("secrets.grant.failedTitle")));
    } finally {
      setGrantBusy(false);
    }
  }

  async function submitRollbackRotation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    // Keep the original request key available when a submitted command lost its response.
    if (!canRotate || rotationRunBusy || (uncertainRotation && reviewedRotation)) return;
    setRotationRunError(null);
    setRotationRun(null);
    setRotationPreview(null);
    setRotationRunBusy(true);
    try {
      if (!rotationRequest.key) throw new Error("Key is required");
      if (!rotationRequest.old_ref) throw new Error("Old reference is required");
      if (!rotationRequest.provider) throw new Error("Provider is required");
      const labels = rotationRequest.consumers ?? [];
      if (labels.length > 32 || new Set(labels).size !== labels.length || labels.some((label) => !/^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/.test(label)))
        throw new Error(t("secrets.rotationTerms.badApps"));
      const seconds = rotationRequest.retire_after_seconds ?? 0;
      if (staticProvider && (retirementDelay || labels.length) && (!Number.isSafeInteger(seconds) || seconds < 1 || seconds > 2592000))
        throw new Error(t("secrets.rotationTerms.badDeadline"));
      const plan = await api.previewSecretRotation(rotationRequest);
      if (
        plan.capability !== "F37" ||
        !plan.effect_free ||
        !plan.request_fingerprint ||
        plan.provider !== rotationRequest.provider ||
        plan.key !== rotationRequest.key ||
        plan.old_ref !== rotationRequest.old_ref ||
        plan.required_permission !== "secrets:write" ||
        (plan.ready && plan.rotation_phase === "single_phase" && !acceptedSinglePhase)
      )
        throw new Error(t("secrets.rotationTerms.mismatch"));
      const idempotencyKey = reviewedRotation?.idempotencyKey ?? newIdempotencyKey();
      setRotationPreview({ requestKey: rotationRequestKey, request: rotationRequest, plan, termsKey, idempotencyKey });
    } catch (err) {
      setRotationRunError({ stage: "review", message: apiProblemMessage(err, "Could not preview secret rotation") });
    } finally {
      setRotationRunBusy(false);
    }
  }

  async function runReviewedRollbackRotation() {
    if (!reviewedRotation?.plan.ready || rotationRunBusy) return;
    setRotationRunError(null);
    setRotationRun(null);
    setRotationRunBusy(true);
    try {
      setRotationRun(await api.runSecretRotation(reviewedRotation.request, reviewedRotation.idempotencyKey));
      setAcceptedTerms(null);
      setAcceptedFormTerms(null);
      setRotationPreview(null);
    } catch (err) {
      const rejected = err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 408;
      setRotationRunError({ stage: rejected ? "rejected" : "unknown", message: apiProblemMessage(err, "Could not run reviewed secret rotation") });
    } finally {
      setRotationRunBusy(false);
    }
  }

  function closeScheduleDialog() {
    setScheduleDialogOpen(false);
    setScheduleError(null);
    setScheduleFormChange(null);
    setScheduleAcceptForm(false);
  }

  async function submitRotationSchedule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setScheduleError(null);
    setScheduleBusy(true);
    try {
      const name = scheduleName.trim();
      const key = scheduleKey.trim();
      const oldRef = scheduleOldRef.trim();
      const provider = scheduleProvider.trim();
      if (!name) throw new Error("Schedule name is required");
      if (!key) throw new Error("Key is required");
      if (!oldRef) throw new Error("Old reference is required");
      if (!provider) throw new Error("Provider is required");
      // connector:<target>, configured static providers (A15) and
      // dynamic-lease:<provider> with a lease TTL (A201-L1) are scheduled by the
      // control plane; a bare connector: or dynamic-lease: is refused here,
      // before any request, with the served scope message.
      const dynamicLease = provider.startsWith("dynamic-lease:");
      if (
        (provider.startsWith("connector:") && provider.slice("connector:".length).trim() === "") ||
        (dynamicLease && provider.slice("dynamic-lease:".length).trim() === "")
      ) {
        throw new Error(t("secrets.rotation.scheduleConnectorOnly"));
      }
      const ttlSeconds = Number(scheduleTTL.trim());
      if (dynamicLease && (!scheduleTTL.trim() || !Number.isInteger(ttlSeconds) || ttlSeconds <= 0)) {
        throw new Error(t("secrets.rotation.scheduleLeaseTTLRequired"));
      }
      const interval = Number(scheduleInterval);
      if (!Number.isFinite(interval) || interval <= 0) throw new Error("Interval seconds must be a positive number");
      let nextRunAt: string | undefined;
      if (scheduleNextRunAt) {
        const parsed = new Date(scheduleNextRunAt);
        if (Number.isNaN(parsed.getTime())) throw new Error("First run must be a valid date and time");
        nextRunAt = parsed.toISOString();
      }
      const created = await api.createSecretRotationSchedule({
        name,
        key,
        old_ref: oldRef,
        provider,
        interval_seconds: Math.round(interval),
        enabled: scheduleEnabled,
        ...(nextRunAt ? { next_run_at: nextRunAt } : {}),
        ...(dynamicLease ? { ttl_seconds: ttlSeconds } : {}),
        ...(scheduleAcceptForm && scheduleFormChange ? { accept_value_form_change: true } : {}),
      });
      setScheduleFormChange(null);
      setScheduleAcceptForm(false);
      setScheduleDialogOpen(false);
      setScheduleName("");
      setScheduleKey("");
      setScheduleOldRef("");
      setScheduleNextRunAt("");
      setScheduleTTL("");
      setNotice(`Rotation schedule ${created.name} created; next run ${formatDate(created.next_run_at)}.`);
      await refreshRotationSchedules();
    } catch (err) {
      const change = valueFormRefusal(err);
      if (change) {
        // The notice below says it in full; do not repeat the server's sentence.
        setScheduleFormChange(change);
        setScheduleAcceptForm(false);
        setScheduleError(null);
        return;
      }
      setScheduleError(apiProblemMessage(err, "Could not create rotation schedule"));
    } finally {
      setScheduleBusy(false);
    }
  }

  async function runDueRotationsNow() {
    setRunDueError(null);
    setNotice(null);
    setDueRuns(null);
    setDueDeferred([]);
    setDueLimits(null);
    setRunDueBusy(true);
    try {
      const result = (await api.runDueSecretRotations()) as SecretRotationDueEvidence;
      if (!secretRotationDueEvidenceHasClosedErrors(result)) {
        throw new Error("Could not run due rotations");
      }
      setDueRuns(result.runs ?? []);
      setDueDeferred(result.deferred ?? []);
      setDueLimits({ run: result.run_limit_reached === true, scan: result.scan_limit_reached === true });
      setNotice(
        t("secrets.rotation.dueNotice", {
          ran: String(result.ran),
          deferred: String(result.deferred?.length ?? 0),
          scanned: String(result.scanned ?? result.ran),
        }),
      );
      await refreshRotationSchedules();
    } catch (err) {
      const partialReceipt = parseSecretRotationPartialReceipt(err);
      if (partialReceipt) {
        // The scheduler's cached 503 body is itself the immutable receipt for
        // this tick. Keep only its fresh evidence; a same-key replay returns
        // these exact rows without executing any child command again.
        setDueRuns(partialReceipt.runs);
        setDueDeferred(partialReceipt.deferred);
        setDueLimits({ run: partialReceipt.run_limit_reached, scan: partialReceipt.scan_limit_reached });
        setRunDueError(partialReceipt.system_error);
        await refreshRotationSchedules();
      } else {
        // Generic and malformed failures carry no fresh scheduler receipt.
        // Clear the last tick so stale evidence cannot be mistaken for now.
        setDueRuns(null);
        setDueDeferred([]);
        setDueLimits(null);
        // A malformed scheduler 503 is outside the closed wire contract. Do
        // not fall back to its problem detail: a corrupted proxy/cache could
        // otherwise reintroduce the exact provider text this decoder rejected.
        setRunDueError(err instanceof ApiError && err.status === 503 ? "Could not run due rotations" : apiProblemMessage(err, "Could not run due rotations"));
      }
    } finally {
      setRunDueBusy(false);
    }
  }

  async function submitEphemeralCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCredentialError(null);
    setCredential(null);
    setCredentialCopied(null);
    setCredentialBusy(true);
    try {
      const requestID = credentialRequestID.trim();
      const method = credentialMethod.trim();
      const payload = credentialPayload.trim();
      const publicKey = credentialPublicKey.trim();
      if (!requestID) throw new Error("Request ID is required");
      if (!method) throw new Error("Attestation method is required");
      if (!payload) throw new Error("Attestation payload is required");
      if (!publicKey.includes("BEGIN")) throw new Error("Public key must be a PEM block including a BEGIN header");
      const ttl = Number(credentialTTL);
      if (credentialTTL.trim() && (!Number.isFinite(ttl) || ttl <= 0)) throw new Error("TTL seconds must be a positive number");
      setCredential(
        await api.requestEphemeralCredential({
          request_id: requestID,
          method,
          payload_base64: payload,
          public_key_pem: publicKey,
          ...(credentialTTL.trim() ? { ttl_seconds: Math.round(ttl) } : {}),
        }),
      );
    } catch (err) {
      setCredentialError(apiProblemMessage(err, "Could not request ephemeral credential"));
    } finally {
      setCredentialBusy(false);
    }
  }

  async function copyCredentialField(kind: "request_id" | "certificate", value: string) {
    try {
      await navigator.clipboard?.writeText(value);
      setCredentialCopied(kind);
    } catch {
      setCredentialCopied(kind);
    }
  }

  // A sign-in at another site brings the person back without the token of the link.
  const shareLinkLost = tab === "sharing" && !shareLinkToken && fragmentWasLost(searchParams);
  useEffect(() => {
    if (shareLinkLost) setSharingTask("share");
  }, [shareLinkLost]);

  // A share link carries the token in its fragment. Open the form with it and remove it
  // from the address, so that the history does not keep it.
  useEffect(() => {
    if (tab !== "sharing" || !hasShareToken(window.location.hash)) return;
    setShareLinkToken(shareTokenFrom(window.location.hash));
    setSharingTask("share");
    window.history.replaceState(window.history.state, "", window.location.pathname + window.location.search);
  }, [tab, location]);

  // C-A1 precedent: historical /secrets?tab=<id> deep links redirect
  // permanently to the sub-routes; any other query params survive the hop.
  if (legacyTab !== "store") {
    const preserved = new URLSearchParams(searchParams);
    preserved.delete("tab");
    const suffix = preserved.toString();
    return <Navigate to={`/secrets/${legacyTab}${suffix ? `?${suffix}` : ""}`} replace />;
  }

  return (
    <section aria-labelledby="secrets-heading" className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-6">
      <PageHeader
        titleId="secrets-heading"
        title={t(routeUX.titleKey)}
        description={t(routeUX.answerKey)}
        technicalDetails={t(routeUX.detailKey)}
        actions={
          <>
            <Button
              type="button"
              disabled={(tab === "store" && (loadError || !canCreate)) || (tab === "developer" && !canPlan)}
              onClick={() => {
                if (tab === "store") {
                  if (createOpen) createNameRef.current?.focus();
                  else setCreateOpen(true);
                  return;
                }
                if (tab === "sharing") {
                  setSharingTask("share");
                  return;
                }
                if (tab === "engines") {
                  setEngineTask("dynamic");
                  setSourceSetup((sequence) => sequence + 1);
                  return;
                }
                document.getElementById(routeUX.focusID)?.focus();
              }}
            >
              {t(routeUX.actionKey)}
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                refreshCapabilities();
                invalidateAppQueryKeys([["secret-posture"]]);
                void load();
              }}
              disabled={loading || nativeStoreList.checking}
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-4 w-4" aria-hidden="true" />}
              {translateNow("source.refresh.0e91610117")}
            </Button>
          </>
        }
      />

      {notice && (
        <p role="status" className="rounded-control border border-status-success/30 bg-status-success/10 px-3 py-2 text-sm text-status-success">
          {notice}
        </p>
      )}

      <SecretStoreNotice access={nativeStoreList} checkFailed={capabilityError} problem={storeProblem} />

      {tab === "store" && (
        <div className="grid gap-6">
          <section aria-labelledby="secrets-attention-heading" className="ui-panel space-y-4 p-comfortable">
            <div>
              <h2 id="secrets-attention-heading" className="text-title font-semibold">
                {showAttentionCount
                  ? t("secrets.overview.attentionTitle", { count: String(secretAttention.length) })
                  : t(
                      secretOverviewComplete
                        ? "secrets.overview.attentionHealthy"
                        : nativeStoreUnavailable
                          ? "secrets.overview.attentionDependencyUnavailable"
                          : "secrets.overview.attentionUnknown",
                    )}
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">
                {showAttentionCount
                  ? t(
                      secretOverviewComplete
                        ? "secrets.overview.attentionHelp"
                        : nativeStoreUnavailable
                          ? "secrets.overview.attentionDependencyPartialHelp"
                          : "secrets.overview.attentionPartialHelp",
                    )
                  : t(
                      secretOverviewComplete
                        ? "secrets.overview.attentionHealthyHelp"
                        : nativeStoreUnavailable
                          ? "secrets.overview.attentionDependencyUnavailableHelp"
                          : "secrets.overview.attentionUnknownHelp",
                    )}
              </p>
            </div>
            {secretAttention.length > 0 ? (
              <ul aria-label={t("secrets.overview.attentionLabel")} className="divide-y divide-border">
                {attentionMore.visible.map((row, index) => (
                  <li
                    key={row.id}
                    {...attentionMore.itemProps(index)}
                    className="grid gap-3 py-4 first:pt-0 last:pb-0 lg:grid-cols-[minmax(14rem,1fr)_minmax(14rem,1fr)_auto] lg:items-center"
                  >
                    <strong className="min-w-0 break-all text-body">{row.name}</strong>
                    <div className="text-sm">
                      <p>{row.detail}</p>
                      <p className="mt-1 text-muted-foreground">{row.consequence}</p>
                    </div>
                    <Link to={row.to} className="text-sm font-semibold text-brand-accent hover:underline">
                      {row.action}
                    </Link>
                  </li>
                ))}
              </ul>
            ) : null}
            <ShowMore state={attentionMore} />
          </section>

          {secretOverviewComplete ? (
            <section aria-labelledby="secrets-health-heading" className="space-y-3">
              <div>
                <h2 id="secrets-health-heading" className="text-title font-semibold">
                  {t("secrets.overview.healthTitle")}
                </h2>
                <p className="mt-1 text-sm text-muted-foreground">
                  {t(nextCursor && fullItemsCapped ? "secrets.overview.healthHelpFirst" : "secrets.overview.healthHelp", {
                    count: String((overviewItems ?? items).length),
                  })}
                </p>
              </div>
              <ul aria-label={t("secrets.overview.healthLabel")} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                <SecretsHealthLink
                  to="/secrets/scanning"
                  icon={<AlertTriangle className="h-4 w-4" aria-hidden="true" />}
                  label={t(leakedFindings === 1 ? "secrets.overview.leaksOne" : "secrets.overview.leaksMany", { count: String(leakedFindings) })}
                  urgent={leakedFindings > 0}
                />
                <SecretsHealthLink
                  to="/secrets?focus=rotation"
                  icon={<Clock3 className="h-4 w-4" aria-hidden="true" />}
                  label={t(overdueSchedules.length === 1 ? "secrets.overview.overdueOne" : "secrets.overview.overdueMany", {
                    count: String(overdueSchedules.length),
                  })}
                  urgent={overdueSchedules.length > 0}
                />
                <SecretsHealthLink
                  to="/secrets/sync"
                  icon={<Send className="h-4 w-4" aria-hidden="true" />}
                  label={t(failedSchedules.length === 1 ? "secrets.overview.failuresOne" : "secrets.overview.failuresMany", {
                    count: String(failedSchedules.length),
                  })}
                  urgent={failedSchedules.length > 0}
                />
                <SecretsHealthLink
                  to="/secrets?owner=missing"
                  icon={<UserRoundX className="h-4 w-4" aria-hidden="true" />}
                  label={t(unownedSecrets.length === 1 ? "secrets.overview.unownedOne" : "secrets.overview.unownedMany", {
                    count: String(unownedSecrets.length),
                  })}
                  urgent={unownedSecrets.length > 0}
                />
              </ul>
            </section>
          ) : null}
          <details className="ui-panel group p-comfortable">
            <summary className="cursor-pointer font-medium text-foreground">
              {t("secrets.store.exploreTools")}
              <span className="ms-2 text-sm font-normal text-muted-foreground">{t("secrets.store.exploreToolsHelp")}</span>
            </summary>
            <div className="mt-4 grid gap-4">
              <SecretTree secrets={items} />
              <div className="grid gap-4 lg:grid-cols-2">
                <ReferenceResolver />
                <EnvDiffPanel secrets={items} />
              </div>
            </div>
          </details>

          <section aria-labelledby="store-heading" className="grid gap-4 border-y border-border py-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 id="store-heading" className="text-title font-semibold">
                  {translateNow("source.native.secret.store.174d71834e")}
                </h2>
                <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{translateNow("source.the.native.store.returns.names.and.version.6f88143feb")}</p>
              </div>
            </div>

            {!loading && !loadError && <SecretChangePolicy required={reviewRequired} />}
            {canImport && (
              <Suspense fallback={<SecretsWorkflowFallback />}>
                <SecretImport onImported={() => void load()} />
              </Suspense>
            )}

            {canCreate && createOpen && (
              <NativeSecretCreateForm
                name={createName}
                value={createValue}
                ownerID={createOwnerID}
                owners={owners}
                busy={createBusy}
                previewBusy={createPreviewBusy}
                loadBlocked={Boolean(loadError)}
                preview={createPreview}
                previewError={createPreviewError}
                previewStale={createPreviewStale}
                nameRef={createNameRef}
                onNameChange={(next) => {
                  invalidateCreatePreview();
                  setCreateName(next);
                }}
                onValueChange={(next) => {
                  invalidateCreatePreview();
                  setCreateValue(next);
                }}
                onOwnerChange={(next) => {
                  invalidateCreatePreview();
                  setCreateOwnerID(next);
                }}
                onReview={reviewCreate}
                onCancel={closeCreateForm}
                onSubmit={(event) => void submitCreate(event)}
              />
            )}
            {createError && <ErrorState title={translateNow("source.secret.create.failed.885c3ecf7c")}>{createError}</ErrorState>}

            {!loadError && (
              <DataGrid
                ariaLabel="Native secret metadata"
                rows={filteredItems}
                columns={secretColumns}
                getRowId={(item) => item.name}
                state={loading ? "loading" : filteredItems.length === 0 ? "empty" : "ready"}
                stateTitle={items.length === 0 ? "No secrets stored yet" : "No matching secret metadata"}
                stateMessage={
                  items.length === 0
                    ? "Create a tenant-scoped native-store secret. Only the name and version return to the metadata table."
                    : "No secret metadata matches the current search."
                }
                showColumnChooser
                toolbar={({ columnChooser }) => (
                  <DataGridToolbar
                    searchLabel="Search native secret metadata"
                    searchPlaceholder="Search names or metadata"
                    searchValue={secretSearch}
                    onSearchChange={setSecretSearch}
                    filters={
                      <span className="rounded-control border border-border px-2.5 py-2 text-sm text-muted-foreground">
                        {translateNow("source.engine.native.store.d6b23ebfdb")}
                      </span>
                    }
                    columnChooser={columnChooser}
                  />
                )}
              />
            )}
            {nextCursor && (
              <Button type="button" variant="outline" onClick={() => void load(nextCursor)} disabled={loading}>
                {translateNow("source.load.next.metadata.page.8cd7685eed")}
              </Button>
            )}
            {!loadError && (
              <Suspense fallback={<SecretsWorkflowFallback />}>
                <DeletedSecrets refreshKey={deletedRefresh} onRestored={() => void load()} />
              </Suspense>
            )}
            {revealError && <ErrorState title={translateNow("source.reveal.failed.f00b1b5ba6")}>{revealError}</ErrorState>}
            {revealed && (
              <RevealPanel title={t("secrets.store.revealTitle", { name: revealed.name })} onDismiss={() => setRevealed(null)} value={revealed.value}>
                {t("secrets.store.revealHelp", { version: String(revealed.version ?? translateNow("source.latest.5e1e2bcac3")) })}
              </RevealPanel>
            )}
            <DetailDrawer
              open={!!detailSecret}
              title={translateNow("source.secret.metadata.ad1b1e1608")}
              description={t("secrets.store.detailIntro")}
              onClose={() => setDetailSecretName(null)}
            >
              {detailSecret && (
                <dl className="grid gap-3 text-sm md:grid-cols-2">
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.name.dcd1d5223f")}</dt>
                    <dd className="break-all">{detailSecret.name}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.engine.8e75ebbdb2")}</dt>
                    <dd>{translateNow("source.native.store.f4e7459e0a")}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.version.dd167905de")}</dt>
                    <dd className="font-mono text-xs">v{detailSecret.version}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.owner.4b1b8aa360")}</dt>
                    <dd>
                      {ownerByID.get(detailSecret.owner_id ?? "")?.name ??
                        t(detailSecret.owner_id && !ownersAvailable ? "secrets.projects.ownerUnknown" : "secrets.store.unassignedOwner")}
                    </dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted-foreground">{t("owners.readiness.environment")}</dt>
                    <dd>{detailSecret.environment || ownerByID.get(detailSecret.owner_id ?? "")?.environment || "—"}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.updated.3a5ecca188")}</dt>
                    <dd>{formatDate(detailSecret.updated_at)}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.created.d70b9e24bc")}</dt>
                    <dd>{formatDate(detailSecret.created_at)}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted-foreground">{translateNow("source.value.handling.f20f0a6806")}</dt>
                    <dd>{t("secrets.store.metadataValueHandling")}</dd>
                  </div>
                </dl>
              )}
              {detailSecret && <SecretDeliveriesPanel name={detailSecret.name} version={detailSecret.version} />}
              {detailSecret && (
                <VersionHistory
                  name={detailSecret.name}
                  latestVersion={detailSecret.version}
                  onRecovered={(meta) => setItems((current) => current.map((item) => (item.name === meta.name ? { ...item, ...meta } : item)))}
                />
              )}
            </DetailDrawer>
          </section>

          <details className="group border-y border-border py-4">
            <summary className="cursor-pointer text-title font-semibold text-foreground">
              {t("secrets.store.lifecycleSummary")}
              <span className="ms-2 text-sm font-normal text-muted-foreground">{t("secrets.store.lifecycleSummaryHelp")}</span>
            </summary>
            <section aria-labelledby="rotate-heading" className="mt-4 grid gap-4">
              <div>
                <h2 id="rotate-heading" className="text-title font-semibold">
                  {translateNow("source.manual.rotation.and.delete.1aee4da261")}
                </h2>
                <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.rotation.scopeDescription")}</p>
              </div>
              <div className="ui-panel grid gap-3 p-comfortable">
                <div>
                  <h3 className="text-title font-semibold">{t("parity.rollbackSafeRotation_267d4a")}</h3>
                  <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("parity.rotateAProviderBackedCredentialBy_ec7a8f")}</p>
                </div>
                <form
                  aria-label={t("parity.runRollbackSafeRotation_5a7f2d")}
                  onChange={(e) => {
                    if (!uncertainRotation) setRotationRunError(null);
                    if (!(e.target instanceof HTMLInputElement && e.target.type === "checkbox")) setAcceptedTerms(null);
                  }}
                  onSubmit={(event) => void submitRollbackRotation(event)}
                  className="grid gap-3 md:grid-cols-2 xl:grid-cols-3"
                >
                  <Field className="content-start" label={translateNow("source.key.99a52df3ff")} required>
                    {(control) => (
                      <Input
                        {...control}
                        ref={rotationKeyInput}
                        value={rotationRunKey}
                        onChange={(event) => setRotationRunKey(event.target.value)}
                        placeholder={t("parity.paymentsDbPassword_50e8d6")}
                        required
                      />
                    )}
                  </Field>
                  <Field className="content-start" label={t("parity.oldReference_69d1f6")} required>
                    {(control) => (
                      <Input
                        {...control}
                        value={rotationRunOldRef}
                        onChange={(event) => setRotationRunOldRef(event.target.value)}
                        placeholder="ref:v3"
                        required
                      />
                    )}
                  </Field>
                  <Field className="content-start" label={translateNow("source.provider.472590ae97")} required>
                    {(control) => (
                      <Input
                        {...control}
                        value={rotationRunProvider}
                        onChange={(event) => {
                          setRotationRunProvider(event.target.value);
                          setApplicationLabels("");
                          setRetirementDelay("");
                        }}
                        placeholder={t("secrets.rotation.scheduleProviderPlaceholder")}
                        required
                      />
                    )}
                  </Field>
                  <Field className="content-start" label={t("parity.syncTargetOptional_189fc7")}>
                    {(control) => (
                      <Input
                        {...control}
                        value={rotationRunTarget}
                        onChange={(event) => setRotationRunTarget(event.target.value)}
                        placeholder={translateNow("source.kubernetes.prod.16a7f7e17a")}
                      />
                    )}
                  </Field>
                  <Field className="content-start" label={t("parity.remoteKeyOptional_b6dff8")}>
                    {(control) => (
                      <Input
                        {...control}
                        value={rotationRunRemoteKey}
                        onChange={(event) => setRotationRunRemoteKey(event.target.value)}
                        placeholder={translateNow("source.secret.payments.db.password.cf46ca15a9")}
                      />
                    )}
                  </Field>
                  <Field className="content-start" label={t("secrets.rotation.leaseTTLLabel")}>
                    {(control) => (
                      <Input
                        {...control}
                        type="number"
                        min={1}
                        step={1}
                        inputMode="numeric"
                        value={rotationRunTTL}
                        onChange={(event) => setRotationRunTTL(event.target.value)}
                      />
                    )}
                  </Field>
                  {staticProvider && (
                    <>
                      <Field className="content-start md:col-span-2" label={t("secrets.rotationTerms.apps")} description={t("secrets.rotationTerms.appHint")}>
                        {(control) => (
                          <Textarea
                            {...control}
                            className="min-h-20"
                            rows={3}
                            value={applicationLabels}
                            onChange={(e) => setApplicationLabels(e.target.value)}
                          />
                        )}
                      </Field>
                      <Field className="content-start" label={t("secrets.rotationTerms.deadline")} description={t("secrets.rotationTerms.deadlineHint")}>
                        {(control) => (
                          <Input
                            {...control}
                            type="number"
                            min={1}
                            max={2592000}
                            step={1}
                            value={retirementDelay}
                            onChange={(e) => setRetirementDelay(e.target.value)}
                          />
                        )}
                      </Field>
                      {showFormConsent && (
                        <ValueFormChangeNotice
                          className="md:col-span-2 xl:col-span-3"
                          facts={formFacts}
                          checked={acceptedFormChange}
                          onChange={(accepted) => setAcceptedFormTerms(accepted ? termsKey : null)}
                        />
                      )}
                      {showConsent && (
                        <label className="flex items-start gap-3 p-3 rounded-control border border-status-warning/50 text-sm font-medium md:col-span-2 xl:col-span-3">
                          <Checkbox checked={acceptedSinglePhase} onChange={(e) => setAcceptedTerms(e.target.checked ? termsKey : null)} />
                          {t("secrets.rotationTerms.agree")}
                        </label>
                      )}
                    </>
                  )}
                  <div className="md:col-span-2 xl:col-span-3">
                    <Button type="submit" disabled={rotationRunBusy || !canRotate || (uncertainRotation && !!reviewedRotation)}>
                      {rotationRunBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Eye className="h-4 w-4" aria-hidden="true" />}
                      {t("secrets.rotation.previewAction")}
                    </Button>
                  </div>
                </form>
                {rotationPreview && !reviewedRotation && (
                  <p role="status" className="rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2 text-sm text-status-warning">
                    {t("secrets.rotation.previewStale")}
                  </p>
                )}
                {reviewedRotation && (
                  <section aria-label={t("secrets.rotation.previewLabel")} className="grid gap-4 rounded-control border border-border bg-background p-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <h4 className="font-semibold text-foreground">
                          {reviewedRotation.plan.ready ? t("secrets.rotation.previewReady") : t("secrets.rotation.previewBlocked")}
                        </h4>
                        <p className="mt-1 text-sm text-muted-foreground">{t("secrets.rotation.previewNoEffects")}</p>
                      </div>
                      <span
                        className={
                          reviewedRotation.plan.ready
                            ? "rounded-full bg-status-success/10 px-2.5 py-1 text-xs font-semibold text-status-success"
                            : "rounded-full bg-risk-critical/10 px-2.5 py-1 text-xs font-semibold text-risk-critical"
                        }
                      >
                        {reviewedRotation.plan.ready ? t("secrets.rotation.ready") : t("secrets.rotation.blocked")}
                      </span>
                    </div>
                    <dl className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-3">
                      <div>
                        <dt className="font-medium text-muted-foreground">{t("secrets.rotation.versionChange")}</dt>
                        <dd className="font-mono text-xs">
                          {t("secrets.rotation.versionTransition", {
                            current: reviewedRotation.plan.current_version ?? "—",
                            next: reviewedRotation.plan.next_version ?? "—",
                          })}
                        </dd>
                      </div>
                      <div>
                        <dt className="font-medium text-muted-foreground">{translateNow("source.provider.472590ae97")}</dt>
                        <dd className="break-all font-mono text-xs">{reviewedRotation.plan.provider}</dd>
                      </div>
                      <div>
                        <dt className="font-medium text-muted-foreground">{t("secrets.rotation.destination")}</dt>
                        <dd className="break-all font-mono text-xs">
                          {reviewedRotation.plan.target || "—"} / {reviewedRotation.plan.remote_key || "—"}
                        </dd>
                      </div>
                      <div>
                        <dt className="font-medium text-muted-foreground">{t("secrets.rotation.permission")}</dt>
                        <dd className="font-mono text-xs">{reviewedRotation.plan.required_permission}</dd>
                      </div>
                      <div className="sm:col-span-2">
                        <dt className="font-medium text-muted-foreground">{t("secrets.rotation.fingerprint")}</dt>
                        <dd className="break-all font-mono text-xs">{reviewedRotation.plan.request_fingerprint}</dd>
                      </div>
                    </dl>
                    <p className="rounded-control border border-status-info/30 bg-status-info/10 px-3 py-2 text-sm text-status-info">
                      {reviewedRotation.plan.secret_data_handling}
                    </p>
                    {reviewedRotation.plan.blockers.filter((blocker) => !isValueFormBlocker(blocker)).length > 0 && (
                      <div>
                        <h5 className="text-sm font-semibold text-risk-critical">{t("secrets.rotation.blockersHeading")}</h5>
                        <ul className="mt-1 list-disc space-y-1 ps-5 text-sm text-risk-critical">
                          {reviewedRotation.plan.blockers
                            .filter((blocker) => !isValueFormBlocker(blocker))
                            .map((blocker) => (
                              <li key={blocker}>{blocker}</li>
                            ))}
                        </ul>
                      </div>
                    )}
                    <div className="grid gap-4 md:grid-cols-2">
                      <div>
                        <h5 className="text-sm font-semibold text-foreground">{t("secrets.rotation.executionChanges")}</h5>
                        <ul className="mt-1 list-disc space-y-1 ps-5 text-sm text-muted-foreground">
                          {[...reviewedRotation.plan.execute_writes, ...reviewedRotation.plan.execute_external_effects].map((effect) => (
                            <li key={effect}>{effect}</li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <h5 className="text-sm font-semibold text-foreground">{t("secrets.rotation.recoveryHeading")}</h5>
                        <ol className="mt-1 list-decimal space-y-1 ps-5 text-sm text-muted-foreground">
                          {reviewedRotation.plan.recovery_steps.map((step) => (
                            <li key={step}>{step}</li>
                          ))}
                        </ol>
                      </div>
                    </div>
                    {reviewedRotation.plan.rotation_phase === "single_phase" && <p className="text-risk-critical">{t("secrets.rotationTerms.single")}</p>}
                    {reviewedRotation.plan.ready && (
                      <div>
                        <Button type="button" onClick={() => void runReviewedRollbackRotation()} disabled={rotationRunBusy}>
                          {rotationRunBusy ? (
                            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                          ) : (
                            <RotateCw className="h-4 w-4" aria-hidden="true" />
                          )}
                          {t("secrets.rotation.executeReviewed")}
                        </Button>
                      </div>
                    )}
                  </section>
                )}
                {rotationRunError && (
                  <ErrorState
                    title={
                      rotationRunError.stage === "review"
                        ? t("secrets.rotationTerms.reviewError")
                        : uncertainRotation
                          ? t("secrets.rotationTerms.unknown")
                          : t("parity.rollbackSafeRotationFailed_5f1a57")
                    }
                  >
                    {rotationRunError.message}
                    {uncertainRotation && <p>{reviewedRotation ? t("secrets.rotationTerms.retryHelp") : t("secrets.rotationTerms.edited")}</p>}
                  </ErrorState>
                )}
                {readStore && !loadError && (
                  <SecretRotationHistory
                    onPrepare={
                      canRotate && draftEmpty && !rotationRunBusy && !uncertainRotation
                        ? (job) => {
                            setRotationRunKey(job.key);
                            setRotationRunProvider(job.provider);
                            setRotationRunOldRef(job.new_ref);
                            setApplicationLabels(job.consumers?.join("\n") ?? "");
                            setRetirementDelay(job.retire_after_seconds ? String(job.retire_after_seconds) : "");
                            setAcceptedTerms(null);
                            setRotationPreview(null);
                            setRotationRun(null);
                            setRotationRunError(null);
                            rotationKeyInput.current?.focus();
                          }
                        : undefined
                    }
                    key={JSON.stringify([user?.tenant_id, user?.subject, rotationRun?.command_id])}
                    submitted={rotationRun?.command_id ? { id: rotationRun.command_id, key: rotationRun.key } : undefined}
                  />
                )}
                {rotationRun && (
                  <div role="status" className="grid gap-2 rounded-control border border-border bg-background p-3 text-sm">
                    <h4 className="font-medium">{t("secrets.rotationTerms.receipt")}</h4>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge
                        vocabulary="lifecycle"
                        value={secretRotationQueued(rotationRun) ? "pending" : rotationRun.completed ? "completed" : "failed"}
                        label={
                          secretRotationQueued(rotationRun)
                            ? t("secrets.rotation.queued")
                            : rotationRun.completed
                              ? t("secrets.rotation.completed")
                              : t("secrets.rotation.failed")
                        }
                        tone={secretRotationQueued(rotationRun) ? "warning" : rotationRun.completed ? "success" : "critical"}
                      />
                      <span className="break-all font-mono text-xs">{rotationRun.key}</span>
                    </div>
                    {rotationRun.completed || secretRotationQueued(rotationRun) ? (
                      <>
                        <p className="break-all font-mono text-xs">
                          {rotationRun.old_ref} → {rotationRun.new_ref}
                        </p>
                        {rotationRun.command_id ? (
                          <p className="break-all text-xs text-muted-foreground">{t("secrets.rotation.commandFollow", { id: rotationRun.command_id })}</p>
                        ) : null}
                      </>
                    ) : (
                      <div className="grid gap-2">
                        <p>
                          {t("parity.failedPhase_49b14a")}{" "}
                          <span className="font-mono text-xs">{rotationRun.failed_phase ?? translateNow("source.unknown.b23a6a8439")}</span>
                          {rotationRun.error ? translateNow("source.value1.ed27296cce", { value1: rotationRun.error }) : ""}
                        </p>
                        {rotationRun.rollback_failed ? (
                          <p className="rounded-control border border-risk-critical/30 bg-risk-critical/10 px-3 py-2 text-risk-critical">
                            {translateNow("source.rollback.failed.manual.intervention.requir.113a558395")}
                            {rotationRun.rollback_error ? translateNow("source.value1.eff53e36f5", { value1: rotationRun.rollback_error }) : ""}
                          </p>
                        ) : rotationRun.rolled_back ? (
                          <p className="rounded-control border border-status-info/30 bg-status-info/10 px-3 py-2 text-status-info">
                            {t("parity.theProviderWasRolledBackCleanly_3c888a")} <span className="font-mono text-xs">{rotationRun.old_ref}</span>.
                          </p>
                        ) : rotationRun.rollback_attempted ? (
                          <p className="text-muted-foreground">Rollback was attempted; check the provider state before retrying.</p>
                        ) : null}
                      </div>
                    )}
                  </div>
                )}
              </div>
              <div className="ui-panel grid gap-3 p-comfortable">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 className="text-title font-semibold">{t("parity.scheduledRotations_1a0452")}</h3>
                    <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("parity.recurringRollbackSafeRotationsRunBy_06c343")}</p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      type="button"
                      onClick={() => {
                        setScheduleError(null);
                        setScheduleDialogOpen(true);
                      }}
                    >
                      {t("parity.newSchedule_729465")}
                    </Button>
                    <Button type="button" variant="outline" onClick={() => void runDueRotationsNow()} disabled={runDueBusy}>
                      {runDueBusy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                      {translateNow("source.run.due.now.06b5403e4c")}
                    </Button>
                  </div>
                </div>
                {runDueError && <ErrorState title={t("parity.runDueRotationsFailed_b9c511")}>{runDueError}</ErrorState>}
                {dueLimits && (dueLimits.run || dueLimits.scan) && (
                  <div
                    role="status"
                    aria-label={t("secrets.rotation.limitNoticeLabel")}
                    className="grid gap-1 rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2 text-sm text-status-warning"
                  >
                    {dueLimits.run && <p>{t("secrets.rotation.runLimitNotice")}</p>}
                    {dueLimits.scan && <p>{t("secrets.rotation.scanLimitNotice")}</p>}
                  </div>
                )}
                {rotationSchedules && (
                  <Suspense fallback={<SecretsWorkflowFallback />}>
                    <SecretRotationScheduleTable
                      schedules={rotationSchedules}
                      canWrite={canAdminMethods}
                      onUpdated={(updated) => setRotationSchedules((current) => current?.map((item) => (item.id === updated.id ? updated : item)) ?? null)}
                      onRefresh={refreshRotationSchedules}
                      onNotice={setNotice}
                    />
                  </Suspense>
                )}
                {dueDeferred.length > 0 && (
                  <div
                    role="status"
                    className="grid gap-2 rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2 text-sm text-status-warning"
                  >
                    <p>{t("secrets.rotation.deferredSummary", { count: String(dueDeferred.length) })}</p>
                    <ul aria-label={t("secrets.rotation.deferredListLabel")} className="grid gap-1">
                      {dueDeferred.map((deferred) => (
                        <li
                          key={`${deferred.schedule_id}:${deferred.due_at}`}
                          className="grid gap-1 rounded-control border border-status-warning/20 px-2 py-1 md:grid-cols-[minmax(0,1fr)_auto_auto] md:items-center md:gap-3"
                        >
                          <span className="break-all font-mono text-xs">{deferred.schedule_id}</span>
                          <span>{t(secretRotationDeferredReasonKeys[deferred.reason])}</span>
                          <span>{t("secrets.rotation.deferredDueAt", { time: formatDate(deferred.due_at) })}</span>
                          {deferred.error && <span className="md:col-span-3 text-xs">{deferred.error}</span>}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {dueRuns && dueRuns.length > 0 && (
                  <ul aria-label={t("parity.latestDueRotationRuns_ac4710")} className="grid gap-2">
                    {dueRuns.map((run) => (
                      <li key={run.run_id} className="flex flex-wrap items-center gap-2 rounded-control border border-border px-3 py-2 text-sm">
                        <StatusBadge vocabulary="lifecycle" value={run.status} />
                        <span className="break-all font-mono text-xs">{run.rotation.key}</span>
                        <span className="text-muted-foreground">{formatDate(run.ran_at)}</span>
                        {run.error && <span className="text-destructive">{run.error}</span>}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              {/* Known names autocomplete from the loaded store — no copy-pasting
            out of the metadata table above. */}
              <datalist id="secret-name-options">
                {items.map((item) => (
                  <option key={item.name} value={item.name} />
                ))}
              </datalist>
              {!loading && !loadError && <SecretChangePolicy required={reviewRequired} />}
              <form
                aria-label={translateNow("source.rotate.secret.4405518d27")}
                onSubmit={(event) => void submitRotate(event)}
                className="grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]"
              >
                <label className="grid gap-1 text-sm" htmlFor="developer-secret-env-var">
                  <span className="font-medium">{translateNow("source.secret.to.rotate.4e6aab975e")}</span>
                  <input
                    id="developer-secret-env-var"
                    className="rounded-md border border-border bg-background px-3 py-2"
                    value={rotateName}
                    onChange={(event) => setRotateName(event.target.value)}
                    placeholder={selectedMeta?.name ?? translateNow("source.app.db.password.917cb98f9d")}
                    list="secret-name-options"
                    required
                  />
                </label>
                <label className="grid gap-1 text-sm">
                  <span className="font-medium">{translateNow("source.replacement.value.81858184c6")}</span>
                  <input
                    className="rounded-md border border-border bg-background px-3 py-2"
                    type="password"
                    ref={replacementField}
                    value={rotateValue}
                    onChange={(event) => setRotateValue(event.target.value)}
                    required
                  />
                </label>
                <Button type="submit" className="self-end" loading={rotateBusy} disabled={Boolean(loadError)}>
                  {translateNow("source.rotate.secret.4405518d27")}
                </Button>
              </form>
              {rotateError && <ErrorState title={translateNow("source.rotation.failed.2d3e7bd0f1")}>{rotateError}</ErrorState>}
              {rotateWaiting ? (
                <p role="status" className="rounded-control border border-border bg-muted/30 px-3 py-2 text-sm">
                  <span className="font-medium">{t("secrets.approvals.rotateWaitingTitle", { name: rotateWaiting })}</span> {t("secrets.approvals.rotateWaits")}
                </p>
              ) : null}

              <form
                aria-label={translateNow("source.delete.secret.1a48c8c830")}
                onSubmit={(event) => void submitDelete(event)}
                className="grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]"
              >
                <label className="grid gap-1 text-sm">
                  <span className="font-medium">{translateNow("source.secret.to.delete.6abd642165")}</span>
                  <input
                    className="rounded-md border border-border bg-background px-3 py-2"
                    value={deleteName}
                    onChange={(event) => setDeleteName(event.target.value)}
                    placeholder={selectedMeta?.name ?? translateNow("source.app.db.password.917cb98f9d")}
                    list="secret-name-options"
                    required
                  />
                </label>
                <label className="grid gap-1 text-sm">
                  <span className="font-medium">{translateNow("source.type.the.exact.secret.name.8106c6efde")}</span>
                  <input
                    className="rounded-md border border-border bg-background px-3 py-2"
                    ref={confirmationField}
                    value={deleteConfirm}
                    onChange={(event) => setDeleteConfirm(event.target.value)}
                    required
                  />
                </label>
                <Button
                  type="submit"
                  variant="destructive"
                  className="self-end"
                  loading={deleteBusy}
                  disabled={!deleteName || deleteConfirm !== deleteName || Boolean(loadError)}
                >
                  {translateNow("source.delete.secret.1a48c8c830")}
                </Button>
              </form>
              {deleteError && <ErrorState title={translateNow("source.delete.failed.8727e2ba36")}>{deleteError}</ErrorState>}
              <SecretApprovalQueue
                items={approvalQueue}
                busyKey={approvalBusy}
                canRetry={canRetryApproval}
                onApprove={(item) => void approveSecretApproval(item)}
                onRetry={(item) => void retrySecretApproval(item)}
              />
            </section>
          </details>
        </div>
      )}

      {tab === "access" && (
        <div className="grid gap-6">
          {/* C-S1 (DA-02 interim): Job 2's grant step, in-console, over the
              existing idempotent /access/api-tokens and /ephemeral/api-keys
              mutations. Create (Store tab) → grant (here) → verify the
              selected secret with that exact reveal-once bearer credential. */}
          {canGrant && (
            <section aria-labelledby="grant-access-heading" className="grid gap-4 border-y border-border py-4">
              <div>
                <h2 id="grant-access-heading" className="text-title font-semibold">
                  {t("secrets.grant.heading")}
                </h2>
                <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.grant.description")}</p>
              </div>
              <form aria-labelledby="grant-access-heading" onSubmit={(event) => void submitGrant(event)} className="grid gap-3 md:grid-cols-2">
                <label className="grid gap-1 text-sm" htmlFor="grant-subject">
                  <span className="font-medium">{t("secrets.grant.subject")}</span>
                  <input
                    id="grant-subject"
                    value={grantSubject}
                    readOnly
                    required
                    className="rounded-md border border-border bg-background px-3 py-2 font-mono text-sm"
                  />
                </label>
                <label className="grid gap-1 text-sm">
                  <span className="font-medium">{t("secrets.grant.scopes")}</span>
                  <input
                    className="rounded-md border border-border bg-background px-3 py-2 font-mono"
                    value={grantScopes}
                    onChange={(event) => setGrantScopes(event.target.value)}
                    required
                  />
                </label>
                <label className="flex items-center gap-2 text-sm font-medium">
                  <input type="checkbox" checked={grantEphemeral} onChange={(event) => setGrantEphemeral(event.target.checked)} />
                  {t("secrets.grant.ephemeral")}
                </label>
                {grantEphemeral && (
                  <label className="grid gap-1 text-sm">
                    <span className="font-medium">{t("secrets.grant.ttl")}</span>
                    <input
                      className="rounded-md border border-border bg-background px-3 py-2"
                      type="number"
                      min={1}
                      value={grantTTL}
                      onChange={(event) => setGrantTTL(event.target.value)}
                    />
                  </label>
                )}
                <div className="md:col-span-2">
                  <Button type="submit" disabled={grantBusy || !grantSubject.trim() || !grantScopes.trim()}>
                    {grantBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <KeyRound className="h-4 w-4" aria-hidden="true" />}
                    {t("secrets.grant.submit")}
                  </Button>
                </div>
              </form>
              {grantError && <ErrorState title={t("secrets.grant.failedTitle")}>{grantError}</ErrorState>}
              {grantResult && (
                <>
                  <p className="text-sm">
                    {t("admin.access.keyId")} <code className="break-all">{grantResult.id}</code>
                  </p>
                  <GrantSecretVerification token={grantResult.token} secretNames={items.map((item) => item.name)} onDismiss={() => setGrantResult(null)} />
                </>
              )}
              {canReadTokens && tokenRows && (
                <AccessKeyLedger
                  key={JSON.stringify([user?.tenant_id, user?.subject])}
                  page={tokenRows}
                  renderRegion={(table) => <ScrollableTableRegion label={t("secrets.grant.ledgerCaption")}>{table}</ScrollableTableRegion>}
                  canRevoke={canGrant}
                  onRefresh={setTokenRows}
                  onAccepted={(id) => setGrantResult((old) => (old?.id === id ? null : old))}
                />
              )}
            </section>
          )}
          <details className="group border-y border-border py-4">
            <summary className="cursor-pointer text-title font-semibold text-foreground">{t("secrets.access.machineAdministration")}</summary>
            <div className="grid gap-6 pt-4">
              <section aria-labelledby="machine-login-heading" className="grid gap-4">
                <div>
                  <h2 id="machine-login-heading" className="text-title font-semibold">
                    {translateNow("source.machine.login.e25f8c4843")}
                  </h2>
                  <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{translateNow("source.exchange.a.machine.credential.for.a.scoped.db8919fe53")}</p>
                </div>
                <MachineAuthWorkflow methods={authMethods} loadBlocked={Boolean(loadError)} onSessionIssued={refreshMachineSessions} />
              </section>

              {/* C-S4 (DA-02 faithful): the auth-method console over the C-S2/C-S3
              endpoints. The DA-02 dead-end placeholder is dead —
              methods (with the per-tenant disable overlay) and the issued-
              session ledger are served surfaces now. Methods stay declared in
              server config: the console projects and overlays, it never edits
              config. */}
              <section aria-labelledby="auth-methods-heading" className="grid gap-4 border-t border-border pt-4">
                <div>
                  <h2 id="auth-methods-heading" className="text-title font-semibold">
                    {t("secrets.methods.heading")}
                  </h2>
                  <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.methods.description")}</p>
                </div>
                {methodError && <ErrorState title={t("secrets.methods.failedTitle")}>{methodError}</ErrorState>}
                {authMethods === null ? (
                  <p className="text-sm text-muted-foreground">{machineAuthMethodList.unavailable?.detail ?? t("secrets.methods.unavailable")}</p>
                ) : (
                  <ScrollableTableRegion className="rounded-panel" label={t("grid.scrollableColumns", { label: t("secrets.methods.heading") })}>
                    <table className="ui-table min-w-208">
                      <caption className="sr-only">{t("secrets.methods.heading")}</caption>
                      <thead>
                        <tr>
                          <th scope="col">{t("secrets.methods.name")}</th>
                          <th scope="col">{t("secrets.methods.type")}</th>
                          <th scope="col">{t("secrets.methods.issuer")}</th>
                          <th scope="col">{t("secrets.methods.audience")}</th>
                          <th scope="col">{t("secrets.methods.scopes")}</th>
                          <th scope="col">{t("secrets.methods.source")}</th>
                          <th scope="col">{t("secrets.methods.status")}</th>
                          {canAdminMethods && <th scope="col">{t("secrets.methods.actions")}</th>}
                        </tr>
                      </thead>
                      <tbody>
                        {authMethods.map((method) => (
                          <tr key={method.name} className="align-top">
                            <td className="font-medium">{method.name}</td>
                            <td className="font-mono text-xs">{method.type}</td>
                            <td className="break-all font-mono text-xs">{method.issuer || "—"}</td>
                            <td className="break-all font-mono text-xs">{method.audience || "—"}</td>
                            <td className="font-mono text-xs">
                              {method.scopes?.length
                                ? method.scopes.join(", ")
                                : method.scopes_by_principal
                                  ? t("secrets.methods.perPrincipal", { count: String(Object.keys(method.scopes_by_principal).length) })
                                  : "—"}
                            </td>
                            <td>{method.source}</td>
                            <td>
                              {method.disabled ? t("secrets.methods.disabled") : t("secrets.methods.enabled")}
                              {method.allow_token_reuse ? <p className="mt-1 text-xs text-status-warning">{t("secrets.methods.tokenReuse")}</p> : null}
                              {method.exchange_uses ? (
                                <p className="mt-1 text-xs text-muted-foreground">
                                  {t("secrets.methods.exchangeUses", { count: String(method.exchange_uses) })}
                                </p>
                              ) : null}
                              <ExchangeAudiences method={method} />
                            </td>
                            {canAdminMethods && (
                              <td>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="outline"
                                  disabled={methodBusy === method.name}
                                  onClick={() => void toggleAuthMethod(method.name, !method.disabled)}
                                >
                                  {method.disabled ? t("secrets.methods.enable") : t("secrets.methods.disable")}
                                </Button>
                              </td>
                            )}
                          </tr>
                        ))}
                        {authMethods.length === 0 && (
                          <tr>
                            <td colSpan={canAdminMethods ? 8 : 7} className="text-muted-foreground">
                              {t("secrets.methods.empty")}
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </ScrollableTableRegion>
                )}
              </section>

              <section aria-labelledby="machine-sessions-heading" className="grid gap-4 border-t border-border pt-4">
                <div>
                  <h2 id="machine-sessions-heading" className="text-title font-semibold">
                    {t("secrets.sessions.heading")}
                  </h2>
                  <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.sessions.description")}</p>
                </div>
                {sessionError && <ErrorState title={t("secrets.sessions.failedTitle")}>{sessionError}</ErrorState>}
                {machineSessions === null ? (
                  <p className="text-sm text-muted-foreground">{machineSessionList.unavailable?.detail ?? t("secrets.sessions.unavailable")}</p>
                ) : (
                  <ScrollableTableRegion className="rounded-panel" label={t("grid.scrollableColumns", { label: t("secrets.sessions.heading") })}>
                    <table className="ui-table min-w-208">
                      <caption className="sr-only">{t("secrets.sessions.heading")}</caption>
                      <thead>
                        <tr>
                          <th scope="col">{t("secrets.sessions.principal")}</th>
                          <th scope="col">{t("secrets.sessions.method")}</th>
                          <th scope="col">{t("secrets.sessions.scopes")}</th>
                          <th scope="col">{t("secrets.sessions.status")}</th>
                          <th scope="col">{t("secrets.sessions.issued")}</th>
                          <th scope="col">{t("secrets.sessions.expires")}</th>
                          {canAdminMethods && <th scope="col">{t("secrets.sessions.actions")}</th>}
                        </tr>
                      </thead>
                      <tbody>
                        {machineSessions.map((row) => (
                          <tr key={row.id} className="align-top">
                            <td className="font-medium">{row.principal}</td>
                            <td className="font-mono text-xs">{row.method}</td>
                            <td className="font-mono text-xs">{row.scopes?.join(", ") || "—"}</td>
                            <td>
                              {row.status}
                              {row.status === "revoked" && row.revoked_by && (
                                <span className="block text-xs text-muted-foreground">
                                  {row.revoked_by === row.principal
                                    ? t("secrets.sessions.endedItself")
                                    : t("secrets.sessions.revokedBy", { subject: who(row.revoked_by, row.revoked_by_person) })}
                                </span>
                              )}
                            </td>
                            <td>{formatDate(row.issued_at)}</td>
                            <td>{formatDate(row.expires_at)}</td>
                            {canAdminMethods && (
                              <td>
                                {row.status === "active" && (
                                  <Button
                                    type="button"
                                    size="sm"
                                    variant="outline"
                                    disabled={sessionBusy === row.id}
                                    onClick={() => void revokeMachineSessionRow(row.id)}
                                  >
                                    <Trash2 className="h-4 w-4" aria-hidden="true" />
                                    {t("secrets.sessions.revoke")}
                                  </Button>
                                )}
                              </td>
                            )}
                          </tr>
                        ))}
                        {machineSessions.length === 0 && (
                          <tr>
                            <td colSpan={canAdminMethods ? 7 : 6} className="text-muted-foreground">
                              {t("secrets.sessions.empty")}
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </ScrollableTableRegion>
                )}
              </section>
            </div>
          </details>
        </div>
      )}

      {tab === "developer" && (
        <div className="grid gap-6">
          <section aria-labelledby="developer-heading" className="grid gap-5 border-y border-border py-4">
            <div>
              <h2 id="developer-heading" className="text-title font-semibold">
                {t("secrets.developer.heading")}
              </h2>
              <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.developer.description")}</p>
            </div>

            <form aria-label={t("secrets.developer.reviewForm")} onSubmit={(event) => void reviewAccess(event)} className="ui-panel grid gap-4 p-comfortable">
              <div className="grid gap-4 md:grid-cols-2">
                <label className="grid gap-1 text-sm" htmlFor="developer-secret-name">
                  <span className="font-medium">{t("secrets.developer.secretName")}</span>
                  <input
                    id="developer-secret-name"
                    disabled={!canPlan}
                    className="min-h-10 rounded-control border border-border bg-background px-3 py-2"
                    value={accessName}
                    onChange={(event) => {
                      invalidateAccessReview();
                      setAccessName(event.target.value);
                    }}
                    placeholder={translateNow("source.app.db.password.917cb98f9d")}
                    list="developer-secret-options"
                    required
                  />
                </label>
                <label className="grid gap-1 text-sm">
                  <span className="font-medium">{t("secrets.developer.envVar")}</span>
                  <input
                    className="min-h-10 rounded-control border border-border bg-background px-3 py-2 font-mono"
                    value={accessEnvVar}
                    disabled={!canPlan}
                    onChange={(event) => {
                      invalidateAccessReview();
                      setAccessEnvVar(event.target.value);
                    }}
                    placeholder={t("secrets.developer.envVarPlaceholder")}
                    required
                  />
                </label>
              </div>
              <datalist id="developer-secret-options">
                {items.map((item) => (
                  <option key={item.name} value={item.name} />
                ))}
              </datalist>
              <div className="flex items-start gap-2 text-sm">
                <input
                  id="developer-secret-resolve"
                  disabled={!canPlan}
                  type="checkbox"
                  aria-labelledby="developer-secret-resolve-label"
                  aria-describedby="developer-secret-resolve-help"
                  checked={accessResolve}
                  onChange={(event) => {
                    invalidateAccessReview();
                    setAccessResolve(event.target.checked);
                  }}
                />
                <span>
                  <strong id="developer-secret-resolve-label" className="block">
                    {t("secrets.developer.resolve")}
                  </strong>
                  <span id="developer-secret-resolve-help" className="text-muted-foreground">
                    {t("secrets.developer.resolveHelp")}
                  </span>
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <Button type="submit" disabled={accessReviewBusy || accessBusy || !canPlan || !accessRequest.name || !accessRequest.env_var}>
                  {accessReviewBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Eye className="h-4 w-4" aria-hidden="true" />}
                  {t("secrets.developer.reviewAction")}
                </Button>
                <p className="text-sm text-muted-foreground">{canPlan ? t("secrets.developer.reviewHelp") : t("secrets.developer.planUnavailable")}</p>
              </div>
            </form>

            {accessReviewStale && !reviewedAccess && (
              <p role="status" className="rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2 text-sm text-status-warning">
                {t("secrets.developer.stale")}
              </p>
            )}
            {accessReviewError && <ErrorState title={t("secrets.developer.reviewFailed")}>{accessReviewError}</ErrorState>}

            {reviewedAccess && (
              <section aria-label={t("secrets.developer.reviewedPlan")} className="ui-panel grid gap-5 p-comfortable">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h3 className="text-title font-semibold">{t(readyToTest ? "secrets.developer.ready" : "secrets.developer.blocked")}</h3>
                    {!canTestValue && <p role="status">{t("secrets.developer.testUnavailable")}</p>}
                    <p className="mt-1 text-sm text-muted-foreground">{t("secrets.developer.noEffects")}</p>
                  </div>
                  <StatusBadge
                    value={readyToTest ? "ready" : "blocked"}
                    label={t(readyToTest ? "secrets.developer.readyBadge" : "secrets.developer.blockedBadge")}
                    tone={readyToTest ? "success" : "warning"}
                  />
                </div>
                <dl className="grid gap-3 text-sm sm:grid-cols-2 xl:grid-cols-4">
                  <div>
                    <dt className="text-muted-foreground">{t("secrets.developer.secretName")}</dt>
                    <dd className="break-all font-medium">{reviewedAccess.plan.name}</dd>
                  </div>
                  <div>
                    <dt className="text-muted-foreground">{t("secrets.developer.version")}</dt>
                    <dd>{reviewedAccess.plan.version ?? t("secrets.developer.notAvailable")}</dd>
                  </div>
                  <div>
                    <dt className="text-muted-foreground">{t("secrets.developer.permission")}</dt>
                    <dd className="font-mono text-xs">{reviewedAccess.plan.required_permission}</dd>
                  </div>
                  <div>
                    <dt className="text-muted-foreground">{t("secrets.developer.references")}</dt>
                    <dd>{t(reviewedAccess.plan.resolve_references ? "secrets.developer.enabled" : "secrets.developer.disabled")}</dd>
                  </div>
                </dl>
                {reviewedAccess.plan.blockers.length > 0 && (
                  <ul aria-label={t("secrets.developer.blockers")} className="list-disc space-y-1 pl-5 text-sm text-destructive">
                    {reviewedAccess.plan.blockers.map((blocker) => (
                      <li key={blocker}>{blocker}</li>
                    ))}
                  </ul>
                )}
                <div className="grid gap-3 xl:grid-cols-3">
                  <Snippet title={t("secrets.developer.cli")} text={formatCommandArgv(reviewedAccess.plan.cli_argv)} />
                  <Snippet title={t("secrets.developer.typescript")} text={reviewedAccess.plan.typescript} />
                  <Snippet title={t("secrets.developer.http")} text={`${reviewedAccess.plan.api_request.method} ${reviewedAccess.plan.api_request.path}`} />
                </div>
                <p className="text-sm text-muted-foreground">{reviewedAccess.plan.secret_data_handling}</p>
                <details className="rounded-control border border-border px-3 py-2">
                  <summary className="cursor-pointer text-sm font-medium">{t("secrets.developer.technicalDetails")}</summary>
                  <div className="mt-3 grid gap-3 text-sm md:grid-cols-3">
                    <div>
                      <h4 className="font-medium">{t("secrets.developer.executeReads")}</h4>
                      <ul className="mt-1 list-disc space-y-1 pl-5 text-muted-foreground">
                        {reviewedAccess.plan.execute_reads.map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <h4 className="font-medium">{t("secrets.developer.recovery")}</h4>
                      <ul className="mt-1 list-disc space-y-1 pl-5 text-muted-foreground">
                        {reviewedAccess.plan.recovery_steps.map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <h4 className="font-medium">{t("secrets.developer.verification")}</h4>
                      <ul className="mt-1 list-disc space-y-1 pl-5 text-muted-foreground">
                        {reviewedAccess.plan.verification_steps.map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </details>
                {accessError && <ErrorState title={t("secrets.developer.testFailed")}>{accessError}</ErrorState>}
                {readyToTest && (
                  <Button type="button" className="w-fit" onClick={() => void runAccessTest()} disabled={accessBusy}>
                    {accessBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <KeyRound className="h-4 w-4" aria-hidden="true" />}
                    {t(accessError ? "secrets.developer.retryAction" : "secrets.developer.runAction")}
                  </Button>
                )}
              </section>
            )}

            {canTestValue && accessResult && (
              <div
                role="status"
                className="grid gap-1 rounded-control border border-status-success/30 bg-status-success/10 px-3 py-2 text-sm text-status-success"
              >
                <strong>{t("secrets.developer.verified", { name: accessResult.name, version: String(accessResult.version ?? "latest") })}</strong>
                <span>{t("secrets.developer.verifiedHelp")}</span>
                <code className="break-all text-xs">{accessResult.fingerprint}</code>
              </div>
            )}

            {canImport && (
              <Suspense fallback={<SecretsWorkflowFallback />}>
                <SecretImport
                  reason={reviewedAccess?.plan.bulk_import.reason}
                  safePath={reviewedAccess?.plan.bulk_import.safe_path}
                  onImported={() => void load()}
                />
              </Suspense>
            )}
          </section>
        </div>
      )}

      {tab === "sharing" && (
        <div className="grid gap-6">
          <ProgressiveTaskList
            heading={t("progressiveTasks.heading")}
            description={t("progressiveTasks.description")}
            activeTask={sharingTask}
            closeLabel={t("progressiveTasks.close")}
            onTaskChange={(task) => setSharingTask(task as typeof sharingTask)}
            tasks={[
              {
                id: "share",
                title: t("secrets.tasks.share.title"),
                description: t("secrets.tasks.share.description"),
                actionLabel: t("secrets.tasks.share.action"),
              },
              {
                id: "machine",
                title: t("secrets.tasks.machineCredential.title"),
                description: t("secrets.tasks.machineCredential.description"),
                actionLabel: t("secrets.tasks.machineCredential.action"),
              },
            ]}
          />

          {shareLinkLost && (
            <p role="status" className="rounded-control border border-border bg-muted/30 px-3 py-2 text-sm">
              {t("secrets.share.openLinkAgain")}
            </p>
          )}

          {sharingTask === "share" && (
            <Suspense fallback={<div className="min-h-24 animate-pulse rounded-md bg-muted" aria-hidden="true" />}>
              <SecretSharingWorkflow
                key={shareLinkToken}
                linkToken={shareLinkToken}
                approvalItems={approvalQueue}
                approvalBusyKey={approvalBusy}
                canRetryApproval={canRetryApproval}
                onApprove={(item) => void approveSecretApproval(item)}
                onRetryApproval={(item) => void retrySecretApproval(item)}
                blocked={Boolean(loadError)}
              />
            </Suspense>
          )}

          {sharingTask === "machine" && (
            <Suspense fallback={<div className="min-h-24 animate-pulse rounded-md bg-muted" aria-hidden="true" />}>
              <EphemeralAPIKeyWorkflow canGrant={canGrant} nativeStoreUnavailable={Boolean(loadError)} />
            </Suspense>
          )}

          {sharingTask === "machine" && (
            <section className="grid gap-4">
              <div className="grid gap-4 border-t border-border pt-4 xl:grid-cols-[minmax(0,1fr)_minmax(18rem,0.7fr)]">
                <form
                  aria-label={t("parity.requestAttestationGatedEphemeralCredential_4ce3ce")}
                  onSubmit={(event) => void submitEphemeralCredential(event)}
                  className="grid content-start gap-3"
                >
                  <label className="grid gap-1 text-body font-medium">
                    {t("parity.requestId_63aa59")}
                    <input
                      className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                      value={credentialRequestID}
                      onChange={(event) => setCredentialRequestID(event.target.value)}
                      placeholder={t("parity.req7c2f9a_03dd4e")}
                      required
                    />
                  </label>
                  <label className="grid gap-1 text-body font-medium">
                    {translateNow("source.attestation.method.1f0610be7c")}
                    <input
                      className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                      value={credentialMethod}
                      onChange={(event) => setCredentialMethod(event.target.value)}
                      placeholder={t("parity.tpmQuote_f72300")}
                      required
                    />
                  </label>
                  <label className="grid gap-1 text-body font-medium">
                    {t("parity.attestationPayloadBase64_b7cf3a")}
                    <textarea
                      className="min-h-24 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs"
                      value={credentialPayload}
                      onChange={(event) => setCredentialPayload(event.target.value)}
                      required
                    />
                  </label>
                  <label className="grid gap-1 text-body font-medium">
                    {t("parity.publicKeyPem_10749e")}
                    <textarea
                      className="min-h-24 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs"
                      value={credentialPublicKey}
                      onChange={(event) => setCredentialPublicKey(event.target.value)}
                      placeholder={translateNow("source.begin.public.key.59a58325e8")}
                      required
                    />
                  </label>
                  <label className="grid gap-1 text-body font-medium">
                    {t("parity.ttlSecondsOptional_68f1c5")}
                    <input
                      className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                      type="number"
                      min="60"
                      value={credentialTTL}
                      onChange={(event) => setCredentialTTL(event.target.value)}
                    />
                  </label>
                  <Button type="submit" disabled={credentialBusy || Boolean(loadError)}>
                    {credentialBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <KeyRound className="h-4 w-4" aria-hidden="true" />}
                    {translateNow("source.request.credential.014a4a64ca")}
                  </Button>
                  {credentialError && <ErrorState title={t("parity.ephemeralCredentialRequestFailed_12be63")}>{credentialError}</ErrorState>}
                </form>
                <div className="ui-panel grid content-start gap-2 p-comfortable text-sm">
                  <h3 className="text-title font-semibold">{t("parity.attestationGatedCredentials_2887bd")}</h3>
                  <p className="text-muted-foreground">
                    Submit workload attestation and a public key to mint a just-in-time credential. When approval quorum applies, the request waits for
                    approvers; share the request ID with an approver to finish issuance.
                  </p>
                </div>
              </div>
              {credential && (
                <div className="ui-panel grid gap-3 p-comfortable text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    {credential.state === "issued" ? (
                      <StatusBadge vocabulary="lifecycle" value="issued" label="Issued" tone="success" />
                    ) : (
                      <StatusBadge
                        vocabulary="lifecycle"
                        value="awaiting_approval"
                        label={`Awaiting approval — ${credential.approvals} of ${credential.required_approvals} approvals`}
                        tone="warning"
                      />
                    )}
                    <span className="text-muted-foreground">
                      {translateNow("source.subject.6897128384")} <span className="font-medium text-foreground">{credential.subject}</span>{" "}
                      {translateNow("source.expires.1de5fe01e9")} {formatDate(credential.expires_at)}
                    </span>
                  </div>
                  {credential.state === "awaiting_approval" && (
                    <div className="grid gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded-control border border-border bg-muted px-2.5 py-1.5 font-mono text-xs">{credential.request_id}</span>
                        <Button type="button" size="sm" variant="outline" onClick={() => void copyCredentialField("request_id", credential.request_id)}>
                          <Copy className="h-4 w-4" aria-hidden="true" />
                          {t("parity.copyRequestId_a53908")}
                        </Button>
                        {credentialCopied === "request_id" && <span className="text-xs text-muted-foreground">{t("parity.copied_dd2ce2")}</span>}
                      </div>
                      <p className="text-muted-foreground">{t("parity.approversCanIssueThisFromThe_33b073")}</p>
                    </div>
                  )}
                  {credential.state === "issued" && credential.certificate_pem && (
                    <div className="grid gap-2">
                      <pre className="max-h-48 overflow-auto rounded-sm bg-muted px-3 py-2 font-mono text-xs">{credential.certificate_pem}</pre>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          onClick={() => void copyCredentialField("certificate", credential.certificate_pem ?? "")}
                        >
                          <Copy className="h-4 w-4" aria-hidden="true" />
                          {t("parity.copyCertificate_59db8a")}
                        </Button>
                        {credentialCopied === "certificate" && <span className="text-xs text-muted-foreground">{t("parity.copied_dd2ce2")}</span>}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </section>
          )}
        </div>
      )}

      {tab === "scanning" && (
        <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-6">
          <SecretScanningWorkflow repoPosture={repoScanPosture} thirdPartyPosture={thirdPartyPosture} loadingBlocked={Boolean(loadError)} />
        </div>
      )}

      {tab === "engines" && (
        <div className="grid gap-6">
          <ProgressiveTaskList
            heading={t("progressiveTasks.heading")}
            description={t("progressiveTasks.description")}
            activeTask={engineTask}
            closeLabel={t("progressiveTasks.close")}
            onTaskChange={(task) => {
              setSourceSetup(0);
              setEngineTask(task as typeof engineTask);
            }}
            tasks={[
              {
                id: "dynamic",
                title: t("secrets.tasks.dynamic.title"),
                description: t("secrets.tasks.dynamic.description"),
                actionLabel: t("secrets.tasks.dynamic.action"),
              },
              {
                id: "honeytokens",
                title: t("secrets.tasks.honeytokens.title"),
                description: t("secrets.tasks.honeytokens.description"),
                actionLabel: t("secrets.tasks.honeytokens.action"),
              },
              {
                id: "transit",
                title: t("secrets.tasks.transit.title"),
                description: t("secrets.tasks.transit.description"),
                actionLabel: t("secrets.tasks.transit.action"),
              },
              {
                id: "pki",
                title: t("secrets.tasks.pki.title"),
                description: t("secrets.tasks.pki.description"),
                actionLabel: t("secrets.tasks.pki.action"),
              },
            ]}
          />

          {engineTask === "dynamic" && (
            <div id="task-panel-dynamic" className="border-y border-border py-4">
              {/* TRACE-005 served contract: dynamic secret leases are served by
                  POST /api/v1/secrets/leases and require secrets:read. The
                  workflow below renders the effect-free review, one-time
                  credential reveal, durable metadata, renewal, and revocation. */}
              <DynamicSecretWorkflow loadBlocked={Boolean(loadError)} setupRequest={sourceSetup} closeSetup={() => setSourceSetup(0)} />
            </div>
          )}

          {engineTask === "honeytokens" && (
            <Suspense fallback={<SecretsWorkflowFallback />}>
              <HoneyTokenWorkflow />
              <DecoySecretWorkflow />
              <DecoyDatabaseWorkflow />
              <DecoyFileWorkflow />
              <DecoyKubernetesWorkflow />
              <AWSHoneyTokenWorkflow />
            </Suspense>
          )}

          {engineTask === "transit" && (
            <Suspense fallback={<SecretsWorkflowFallback />}>
              <TransitOperations nativeStoreUnavailable={Boolean(loadError)} />
            </Suspense>
          )}

          {engineTask === "pki" && (
            <section id="task-panel-pki" aria-labelledby="pki-heading" className="grid gap-4 border-y border-border py-4">
              <div>
                <h2 id="pki-heading" className="text-title font-semibold">
                  {translateNow("source.pki.as.a.secret.e349ae9d0f")}
                </h2>
                <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{translateNow("source.issue.a.short.lived.certificate.bundle.and.68b22cee4d")}</p>
              </div>
              <PKISecretWorkflow loadBlocked={Boolean(loadError)} />
            </section>
          )}
        </div>
      )}

      {tab === "projects" && (
        <Suspense fallback={<SecretsWorkflowFallback />}>
          <SecretProjectsWorkflow />
        </Suspense>
      )}

      {tab === "sync" && (
        <div className="grid gap-6">
          <section aria-labelledby="secret-sync-heading" className="grid gap-4 border-y border-border py-4">
            <div>
              <h2 id="secret-sync-heading" className="text-title font-semibold">
                {translateNow("source.secret.sync.and.platform.integrations.90c8c57a01")}
              </h2>
              <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
                Push a stored secret to a configured target. The browser sends the secret name and remote key only; the stored value is never rendered here.
              </p>
            </div>
            <details className="ui-panel group order-1 p-comfortable">
              <summary className="cursor-pointer font-medium text-foreground">
                {t("secrets.sync.evidenceSummary")}
                <span className="ms-2 text-sm font-normal text-muted-foreground">{t("secrets.sync.evidenceSummaryHelp")}</span>
              </summary>
              <div className="mt-4 grid gap-4">
                {cloudManagers && (
                  <div className="ui-panel grid gap-3 p-comfortable text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <CapabilityTag
                        value={cloudManagers.capability}
                        className="rounded-control border border-border px-2 py-1 font-mono text-xs text-muted-foreground"
                      />
                      <span className="text-muted-foreground">
                        {t("secrets.cloudManagers.coverage", {
                          discovery: cloudManagers.summary.discovery_configured,
                          sync: cloudManagers.summary.sync_configured,
                        })}
                      </span>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="ui-table min-w-232">
                        <caption className="sr-only">{t("secrets.cloudManagers.caption")}</caption>
                        <thead>
                          <tr>
                            <th scope="col">{t("secrets.cloudManagers.provider")}</th>
                            <th scope="col">{t("secrets.cloudManagers.discovery")}</th>
                            <th scope="col">{t("secrets.cloudManagers.sync")}</th>
                            <th scope="col">{t("secrets.cloudManagers.handling")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {cloudManagers.providers.map((provider) => (
                            <tr key={provider.id}>
                              <td>
                                <span className="font-medium">{provider.name}</span>
                                <span className="block font-mono text-xs text-muted-foreground">{provider.id}</span>
                              </td>
                              <td>
                                {provider.discovery_configured
                                  ? t("secrets.cloudManagers.discoveryConfigured", { count: provider.discovery_source_count })
                                  : provider.discovery_supported
                                    ? t("secrets.cloudManagers.discoveryAvailable")
                                    : t("secrets.cloudManagers.notSupported")}
                              </td>
                              <td>
                                {provider.sync_configured
                                  ? t("secrets.cloudManagers.syncConfigured")
                                  : provider.sync_supported
                                    ? t("secrets.cloudManagers.syncAvailable")
                                    : t("secrets.cloudManagers.notSupported")}
                              </td>
                              <td>{provider.secret_handling}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    {cloudManagers.residuals.length > 0 && (
                      <ul className="grid gap-1 text-xs text-muted-foreground">
                        {cloudManagers.residuals.slice(0, 2).map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                        {cloudManagers.residuals.length > 2 && <li>{t("showMore.andMore", { count: cloudManagers.residuals.length - 2 })}</li>}
                      </ul>
                    )}
                  </div>
                )}
                {syncCatalog && (
                  <div className="ui-panel grid gap-3 p-comfortable text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <CapabilityTag
                        value={syncCatalog.capability}
                        className="rounded-control border border-border px-2 py-1 font-mono text-xs text-muted-foreground"
                      />
                      <span className="text-muted-foreground">{t("secrets.sync.configuredCount", { count: syncCatalog.configured_targets.length })}</span>
                    </div>
                    <div className="overflow-x-auto">
                      <table className="ui-table min-w-216">
                        <caption className="sr-only">{t("secrets.sync.catalogCaption")}</caption>
                        <thead>
                          <tr>
                            <th scope="col">{t("secrets.sync.target")}</th>
                            <th scope="col">{t("secrets.sync.platform")}</th>
                            <th scope="col">{t("secrets.sync.status")}</th>
                            <th scope="col">{t("secrets.sync.delivery")}</th>
                            <th scope="col">{t("secrets.sync.scopedColumn")}</th>
                            <th scope="col">{t("secrets.sync.proofColumn")}</th>
                            <th scope="col">{t("catalog.qualificationColumn")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {syncCatalog.targets.map((target) => (
                            <tr key={target.id}>
                              <td>
                                <span className="font-medium">{target.name}</span>
                                <span className="block font-mono text-xs text-muted-foreground">{target.id}</span>
                              </td>
                              <td>{target.platform}</td>
                              <td>{target.configured ? t("secrets.sync.configured") : t("secrets.sync.available")}</td>
                              <td>
                                <span>{target.delivery_mode}</span>
                                {target.capabilities?.includes("signed-payload") && (
                                  <span className="mt-1 block text-xs text-muted-foreground">{t("secrets.sync.signedPayload")}</span>
                                )}
                              </td>
                              <td>
                                {!target.scoped_sync
                                  ? t("secrets.sync.noScopedSync")
                                  : target.readback === "receipt-only"
                                    ? t("secrets.sync.readbackReceiptOnly")
                                    : target.readback === "digest"
                                      ? t("secrets.sync.readbackDigest")
                                      : t("secrets.sync.readbackValue")}
                              </td>
                              <td>
                                {target.proof === "locally-proven"
                                  ? t("secrets.sync.proofLocal")
                                  : target.proof === "stand-in-only"
                                    ? t("secrets.sync.proofStandIn")
                                    : "—"}
                              </td>
                              <td className="max-w-[18rem]">
                                <span>{target.qualification ? t(`catalog.qualification.${target.qualification}` as "catalog.qualification.served") : "—"}</span>
                                {target.generic && <span className="mt-1 block text-xs text-muted-foreground">{t("catalog.generic")}</span>}
                                {target.note && <span className="mt-1 block text-xs text-muted-foreground">{target.note}</span>}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
                {operatorPosture && (
                  <div className="ui-panel grid gap-3 p-comfortable text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <CapabilityTag
                        value={operatorPosture.capability}
                        className="rounded-control border border-border px-2 py-1 font-mono text-xs text-muted-foreground"
                      />
                      <span className="text-muted-foreground">{t("secrets.sync.operatorCoverage")}</span>
                    </div>
                    <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
                      <div className="grid gap-2">
                        <Eyebrow>{t("secrets.sync.operatorCRDs")}</Eyebrow>
                        <div className="flex flex-wrap gap-2">
                          {operatorPosture.crds.map((crd) => (
                            <span key={crd.kind} className="rounded-control border border-border px-2 py-1 font-mono text-xs">
                              {crd.kind} - {crd.status}
                            </span>
                          ))}
                        </div>
                      </div>
                      <div className="grid gap-2">
                        <Eyebrow>{t("secrets.sync.operatorReloadWorkloads")}</Eyebrow>
                        <div className="flex flex-wrap gap-2">
                          {operatorPosture.reload_workloads.map((kind) => (
                            <span key={kind} className="rounded-control border border-border px-2 py-1 text-xs">
                              {kind}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                    <p className="max-w-3xl text-sm text-muted-foreground">{operatorPosture.secret_handling}</p>
                    {operatorPosture.residuals.length > 0 && (
                      <ul className="grid gap-1 text-xs text-muted-foreground">
                        {operatorPosture.residuals.slice(0, 2).map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                        {operatorPosture.residuals.length > 2 && <li>{t("showMore.andMore", { count: operatorPosture.residuals.length - 2 })}</li>}
                      </ul>
                    )}
                  </div>
                )}
                {workloadInjection && (
                  <div className="ui-panel grid gap-3 p-comfortable text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <CapabilityTag
                        value={workloadInjection.capability}
                        className="rounded-control border border-border px-2 py-1 font-mono text-xs text-muted-foreground"
                      />
                      <span className="text-muted-foreground">{t("secrets.sync.injectionCoverage")}</span>
                    </div>
                    <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)]">
                      <div className="grid gap-2">
                        <Eyebrow>{t("secrets.sync.injectionCRD")}</Eyebrow>
                        <span className="rounded-control border border-border px-2 py-1 font-mono text-xs">
                          {workloadInjection.crd.kind} - {workloadInjection.crd.status}
                        </span>
                      </div>
                      <div className="grid gap-2">
                        <Eyebrow>{t("secrets.sync.injectionModes")}</Eyebrow>
                        <div className="flex flex-wrap gap-2">
                          {workloadInjection.modes.map((mode) => (
                            <span key={mode.id} className="rounded-control border border-border px-2 py-1 text-xs">
                              {mode.name}
                            </span>
                          ))}
                        </div>
                      </div>
                      <div className="grid gap-2">
                        <Eyebrow>{t("secrets.sync.injectionWorkloads")}</Eyebrow>
                        <div className="flex flex-wrap gap-2">
                          {workloadInjection.workload_kinds.map((kind) => (
                            <span key={kind} className="rounded-control border border-border px-2 py-1 text-xs">
                              {kind}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                    <p className="max-w-3xl text-sm text-muted-foreground">{workloadInjection.secret_handling}</p>
                    {workloadInjection.residuals.length > 0 && (
                      <ul className="grid gap-1 text-xs text-muted-foreground">
                        {workloadInjection.residuals.slice(0, 2).map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                        {workloadInjection.residuals.length > 2 && <li>{t("showMore.andMore", { count: workloadInjection.residuals.length - 2 })}</li>}
                      </ul>
                    )}
                  </div>
                )}
                {unvaultedPosture && (
                  <div className="ui-panel grid gap-3 p-comfortable text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                      <CapabilityTag
                        value={unvaultedPosture.capability}
                        className="rounded-control border border-border px-2 py-1 font-mono text-xs text-muted-foreground"
                      />
                      <span className="text-muted-foreground">
                        {t("secrets.sync.unvaultedCoverage", {
                          findings: unvaultedPosture.summary.leaked_secret_findings,
                          vaults: unvaultedPosture.summary.vault_providers_visible,
                          sync: unvaultedPosture.summary.sync_targets_configured,
                        })}
                      </span>
                    </div>
                    <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)]">
                      <div className="grid gap-2">
                        <Eyebrow>{t("secrets.sync.unvaultedDetection")}</Eyebrow>
                        <div className="flex flex-wrap gap-2">
                          {unvaultedPosture.detection_sources.map((source) => (
                            <span key={source.id} className="rounded-control border border-border px-2 py-1 text-xs">
                              {source.name}: {source.configured_count}
                            </span>
                          ))}
                        </div>
                      </div>
                      <div className="grid gap-2">
                        <Eyebrow>{t("secrets.sync.unvaultedVaults")}</Eyebrow>
                        <div className="flex flex-wrap gap-2">
                          {unvaultedPosture.vault_providers
                            .filter((provider) => provider.discovery_configured)
                            .map((provider) => (
                              <span key={provider.id} className="rounded-control border border-border px-2 py-1 text-xs">
                                {provider.name}
                              </span>
                            ))}
                        </div>
                      </div>
                      <div className="grid gap-2">
                        <Eyebrow>{t("secrets.sync.unvaultedSyncTargets")}</Eyebrow>
                        <div className="flex flex-wrap gap-2">
                          {unvaultedPosture.configured_sync_targets.map((target) => (
                            <span key={target} className="rounded-control border border-border px-2 py-1 font-mono text-xs">
                              {target}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                    <p className="max-w-3xl text-sm text-muted-foreground">{unvaultedPosture.secret_handling}</p>
                    {unvaultedPosture.residuals.length > 0 && (
                      <ul className="grid gap-1 text-xs text-muted-foreground">
                        {unvaultedPosture.residuals.slice(0, 2).map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                        {unvaultedPosture.residuals.length > 2 && <li>{t("showMore.andMore", { count: unvaultedPosture.residuals.length - 2 })}</li>}
                      </ul>
                    )}
                  </div>
                )}
                <SecretSyncWorkloadIdentityPanel catalog={syncCatalog} />
              </div>
            </details>
            <Suspense fallback={<SecretsWorkflowFallback />}>
              <SecretSyncWorkflow catalog={syncCatalog} initialName={selectedMeta?.name ?? ""} loadBlocked={Boolean(loadError)} />
            </Suspense>
            <Suspense fallback={<SecretsWorkflowFallback />}>
              <ScopedSyncsWorkflow targets={syncCatalog?.configured_targets ?? []} />
              <CloudFootprintPanel />
            </Suspense>
          </section>
        </div>
      )}

      {scheduleDialogOpen && (
        <Dialog
          open
          onClose={closeScheduleDialog}
          titleId="rotation-schedule-heading"
          descriptionId="rotation-schedule-description"
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 id="rotation-schedule-heading" className="text-title font-semibold">
              {t("parity.newRotationSchedule_0d2b93")}
            </h2>
            <p id="rotation-schedule-description" className="mt-1 text-sm text-muted-foreground">
              {t("secrets.rotation.scheduleDescription")}
            </p>
          </header>
          <form aria-label={t("parity.createRotationSchedule_6a80bd")} className="grid gap-4 p-5" onSubmit={(event) => void submitRotationSchedule(event)}>
            <label className="grid gap-1 text-body font-medium">
              {t("parity.scheduleName_fb63dc")}
              <input
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                value={scheduleName}
                onChange={(event) => setScheduleName(event.target.value)}
                placeholder={t("parity.paymentsDbMonthly_b690bc")}
                required
              />
            </label>
            <label className="grid gap-1 text-body font-medium">
              {translateNow("source.key.99a52df3ff")}
              <input
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                value={scheduleKey}
                onChange={(event) => setScheduleKey(event.target.value)}
                placeholder={t("parity.paymentsDbPassword_50e8d6")}
                required
              />
            </label>
            <label className="grid gap-1 text-body font-medium">
              {t("parity.oldReference_69d1f6")}
              <input
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                value={scheduleOldRef}
                onChange={(event) => setScheduleOldRef(event.target.value)}
                placeholder="ref:v3"
                required
              />
            </label>
            <label className="grid gap-1 text-body font-medium">
              {translateNow("source.provider.472590ae97")}
              <input
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                list="secret-rotation-provider-options"
                value={scheduleProvider}
                onChange={(event) => setScheduleProvider(event.target.value)}
                placeholder={t("secrets.rotation.scheduleProviderPlaceholder")}
                aria-invalid={unknownScheduleTarget || undefined}
                required
              />
            </label>
            {unknownScheduleTarget && (
              <p role="alert" className="text-sm text-destructive">
                {syncCatalog?.configured_targets.length
                  ? t("secrets.rotation.scheduleTargetUnknown", { targets: syncCatalog.configured_targets.join(", ") })
                  : t("secrets.rotation.scheduleNoTargets")}
              </p>
            )}
            <label className="grid gap-1 text-body font-medium">
              {translateNow("source.interval.seconds.5f0f5b832a")}
              <input
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                type="number"
                min="60"
                value={scheduleInterval}
                onChange={(event) => setScheduleInterval(event.target.value)}
                required
              />
            </label>
            {scheduleProvider.trim().startsWith("dynamic-lease:") && (
              <label className="grid gap-1 text-body font-medium">
                {t("secrets.rotation.leaseTTLLabel")}
                <input
                  className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                  type="number"
                  min={1}
                  step={1}
                  inputMode="numeric"
                  value={scheduleTTL}
                  onChange={(event) => setScheduleTTL(event.target.value)}
                />
              </label>
            )}
            <label className="grid gap-1 text-body font-medium">
              {t("parity.firstRunOptional_7ecf76")}
              <input
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
                type="datetime-local"
                value={scheduleNextRunAt}
                onChange={(event) => setScheduleNextRunAt(event.target.value)}
              />
            </label>
            <label className="flex items-center gap-2 text-body font-medium">
              <input type="checkbox" checked={scheduleEnabled} onChange={(event) => setScheduleEnabled(event.target.checked)} />
              {translateNow("source.enabled.92c1cdfdf4")}
            </label>
            {scheduleFormChange && <ValueFormChangeNotice facts={scheduleFormChange} checked={scheduleAcceptForm} onChange={setScheduleAcceptForm} />}
            {scheduleError && (
              <p role="alert" className="text-sm text-destructive">
                {scheduleError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={closeScheduleDialog}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
              <Button type="submit" disabled={scheduleBusy || unknownScheduleTarget}>
                {scheduleBusy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                {translateNow("source.create.schedule.5b08f3c719")}
              </Button>
            </div>
          </form>
        </Dialog>
      )}
    </section>
  );
}

/** Which audiences a token exchange may ask this login method for. */
function ExchangeAudiences({ method }: { method: MachineAuthMethod }) {
  const { t } = useTranslation();
  // Only a method that verifies a token takes part in a token exchange.
  if (!method.issuer) return null;
  const rules = method.exchange_audiences ?? [];
  if (rules.length === 0) return <p className="mt-1 text-xs text-muted-foreground">{t("secrets.methods.audiencesAny")}</p>;
  return (
    <>
      {rules.map((rule) => (
        <p key={`${rule.subject ?? ""} ${(rule.audiences ?? []).join(" ")}`} className="mt-1 text-xs text-muted-foreground wrap-anywhere">
          {t("secrets.methods.audiences", {
            subject: rule.subject || t("secrets.methods.audiencesEvery"),
            audiences: (rule.audiences ?? []).join(", "),
          })}
        </p>
      ))}
    </>
  );
}
