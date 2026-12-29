import { ExternalCASetupLink } from "@/components/ExternalCAStatus";
import { hasPaidPanel, PaidPanel } from "@/edition/PaidPanel";
import { CEREMONY_SERVER_FLOOR, ceremonyStatusText, rootCeremonyRequest } from "@/lib/rootCeremony";
import { hasPermission } from "@/lib/access";
import { useApiQuery } from "@/lib/query";
import { CATrustingHosts } from "@/pages/cahierarchy/CATrustingHosts";
import { AuthorityFields, useAuthorityDraft } from "@/pages/cahierarchy/AuthorityFields";
import { CeremonyExecute } from "@/pages/cahierarchy/CeremonyExecute";
import { useCan } from "@/components/rbac";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useAuth } from "@/auth/AuthProvider";
import { isSignedInPerson, useSingleOperatorMode } from "@/components/SingleOperatorApproval";
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { moveCertificatesPath } from "@/lib/issuerMovesApi";
import {
  Building2,
  CheckCircle2,
  Cloud,
  Copy,
  FileKey2,
  Globe2,
  Home,
  KeyRound,
  LockKeyhole,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { Dialog } from "@/components/Dialog";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { RevocationGapNotice } from "@/components/RevocationGapNotice";
import { PageTabs, tabPanelProps } from "@/components/PageTabs";
import { CAOverview } from "@/components/ca";
import { EdgeDelegationsPanel } from "@/components/EdgeDelegationsPanel";
import { FactoryBatchesPanel } from "@/components/FactoryBatchesPanel";
import { ErrorState, LoadingState, PermissionDeniedState, UnavailableState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { useToast } from "@/components/ToastProvider";
import { Button } from "@/components/ui/button";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { isOfflineRoot } from "@/lib/caAuthority";
import { CeremonyApprovalStep } from "./cahierarchy/CeremonyApprovalStep";
import { ConnectedCAs } from "./cahierarchy/CACheckParts";
import { IssuerSetupDialog } from "./cahierarchy/CAIssuerSetupParts";
import { CAHorizonBadge, CAHorizonRenewBy, CALineageTree } from "./cahierarchy/CAHierarchyPageParts";
import { CARolloverDraft } from "./cahierarchy/CARolloverDraft";
import { ExternalCAHeldIssuesPanel } from "./cahierarchy/CAHierarchyHeldIssuesPart";
import { SignedIntermediatesDialog } from "./cahierarchy/CAHierarchySignedIntermediatesPart";
import { StandingApprovalsDialog } from "./cahierarchy/CAHierarchyStandingApprovalsPart";
import {
  CACeremonyReviewDialog,
  CancelCeremonyDialog,
  CARotationReviewDialog,
  CeremonyDetailDialog,
  CeremonySection,
  managedIntermediateDefaultSpec,
} from "./cahierarchy/CAHierarchyCeremonyParts";
import { KeyValue, LabeledInput, LabeledSelect, OfflineSpecFields, type OfflineCAForm } from "./cahierarchy/CAHierarchyFormParts";
import { ExistingCAImportWorkflow, type ExistingCAForm, type ExistingCAImportMode } from "./cahierarchy/CAHierarchyExistingImportParts";
import { CARekeyPanel } from "./cahierarchy/CAHierarchyRekeyParts";
import { RetirementWorkspace } from "./cahierarchy/CAHierarchyRetirementParts";
import { CACrossSignPanel } from "./cahierarchy/CAHierarchyCrossSignParts";
import { CAOfflineRootRekeyPanel } from "./cahierarchy/CAHierarchyOfflineRekeyParts";
import {
  api,
  ApiError,
  type CADiscovery,
  type CAAuthority,
  type CAAuthorityRotation,
  type CAAuthorityRotationPlanPreview,
  type CAAuthorityRotationRequest,
  type CACeremonyPlanPreview,
  type CACeremonyStartRequest,
  type CAIntermediateCSR,
  type CAIssuedIntermediate,
  type CAIssuedLeaf,
  type CAIssueLeafRequest,
  type CALeafEvaluation,
  type CAKeyCeremony,
  type ExternalCA,
  type ExternalCAIssuedCertificate,
  type ExternalCAIssueRequest,
  type Issuer,
  type IssuerCapabilityMatrix,
  type Profile,
  newIdempotencyKey,
} from "@/lib/api";
import type { CAExistingImportCSR } from "@/lib/api-types.gen";
import { getExistingImportCSR, prepareExistingImportCSR as prepareExistingImportCSRRequest } from "@/lib/caHierarchyImportClient";
import { issuerTypes, type IssuerTypeConfig } from "@/lib/issuerCatalog";
import { certificateSerial } from "@/lib/certificatePresentation";
import { apiProblemMessage } from "@/lib/apiProblem";
import { isAccessDenied } from "@/lib/apiTransport";
import { useCapabilityExecution } from "@/lib/capabilities";
import { useRetryKey } from "@/lib/useRetryKey";

type Notice = { kind: "permission" | "error"; message: string };
type ProbeState = { issuerID: string; issuerName: string; status: "pending" | "passed" | "failed"; message: string };
type OfflineIntermediateForm = OfflineCAForm & { parentID: string };
type ExternalCAIssueForm = { caID: string; commonName: string; dnsNames: string; profileName: string; ttlDays: string; csrPEM: string };
type ExternalCAIssueResult = {
  state: "outbox-pending" | "external-ca-issued";
  caID: string;
  path: string;
  certificate?: ExternalCAIssuedCertificate;
};
type CAWorkspaceTab = "overview" | "authorities" | "lifecycle" | "imports" | "custody";
type CeremonyReviewState = {
  onCreated: (ceremony: CAKeyCeremony) => void;
  onError: (message: string) => void;
  preview: CACeremonyPlanPreview;
  request: CACeremonyStartRequest;
};
type RotationReviewState = {
  predecessorID: string;
  preview: CAAuthorityRotationPlanPreview;
  request: CAAuthorityRotationRequest;
};

// Key custody is a paid place; a console without it has no such tab.
const hasCustodyTab = hasPaidPanel("caHierarchy.managedKeys");
const caWorkspaceTabIDs: readonly CAWorkspaceTab[] = ["overview", "authorities", "lifecycle", "imports", ...(hasCustodyTab ? (["custody"] as const) : [])];
const CAOfflineCrossSignPanel = lazy(() =>
  import("./cahierarchy/CAHierarchyOfflineCrossSignParts").then((parts) => ({ default: parts.CAOfflineCrossSignPanel })),
);
const CARevokePanel = lazy(() => import("./cahierarchy/CAHierarchyRevokeParts").then((parts) => ({ default: parts.CARevokePanel })));

function caWorkspaceTabFromSearchParam(value: string | null): CAWorkspaceTab {
  return caWorkspaceTabIDs.includes(value as CAWorkspaceTab) ? (value as CAWorkspaceTab) : "overview";
}

const offlineRootDefaults: OfflineCAForm = {
  certificatePEM: "",
  commonName: "Offline Root CA",
  dnsDomains: "",
  maxPathLen: "1",
  ttlDays: "3650",
  signatureAlgorithm: "ECDSA-P256",
};
const offlineIntermediateDefaults: OfflineIntermediateForm = {
  parentID: "",
  certificatePEM: "",
  commonName: "Offline Issuing Intermediate",
  dnsDomains: "",
  maxPathLen: "0",
  ttlDays: "825",
  signatureAlgorithm: "ECDSA-P256",
};
const existingCADefaults: ExistingCAForm = {
  certificatePEM: "",
  issuerCertificatePEM: "",
  commonName: "Imported Existing CA",
  dnsDomains: "",
  maxPathLen: "0",
  parentID: "",
  signerHandle: "",
  ttlDays: "825",
  signatureAlgorithm: "ECDSA-P256",
};
const externalCAIssueDefaults: ExternalCAIssueForm = {
  caID: "",
  commonName: "",
  dnsNames: "",
  profileName: "",
  ttlDays: "30",
  csrPEM: "",
};

export function CAHierarchy() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const tab = caWorkspaceTabFromSearchParam(searchParams.get("tab"));
  const externalCAList = useCapabilityExecution("F4", "listExternalCAs");
  const externalCAIssue = useCapabilityExecution("F4", "issueExternalCA");
  const issueRetry = useRetryKey();
  const [issuers, setIssuers] = useState<Issuer[]>([]);
  // R2: the served capability matrix. Null means it could not be read, and the
  // table says "unknown" rather than implying revocation is unavailable — an
  // absent answer and a negative answer are different facts.
  const [capabilities, setCapabilities] = useState<IssuerCapabilityMatrix | null>(null);
  // The capability matrix is keyed by AUTHORITY KIND ("letsencrypt",
  // "digicert"), and Issuer.kind is "x509_ca" | "ssh_ca" — a different axis
  // entirely. Without the external-CA registry to bridge them, every capability
  // cell looked the authority up by a key that can never match and rendered
  // "matrix unavailable", which told the operator the census was broken when it
  // was the lookup that was.
  const [externalCARegistry, setExternalCARegistry] = useState<ExternalCA[]>([]);
  const [externalCAError, setExternalCAError] = useState<{ detail: string; denied: boolean } | null>(null);
  const [caDiscovery, setCADiscovery] = useState<CADiscovery | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [ceremony, setCeremony] = useState<CAKeyCeremony | null>(null);
  const [ceremonyBusy, setCeremonyBusy] = useState(false);
  const [ceremonyError, setCeremonyError] = useState<string | null>(null);
  const canWriteCeremonies = hasPermission(user, "issuers:write");
  const canWriteAuthorities = useCan("issuers:write");
  const ownsCeremony = isSignedInPerson(ceremony?.opener, user);
  const singleOperatorOn = useSingleOperatorMode(canWriteCeremonies && ownsCeremony, { kind: "ca_ceremonies" });
  // A new ceremony asks one approval of the tenant's only operator in
  // single-operator mode, and two otherwise; the server enforces its floor.
  const ceremonyApprovals = CEREMONY_SERVER_FLOOR;
  const [issuerDialogType, setIssuerDialogType] = useState<IssuerTypeConfig | null>(null);
  const [probe, setProbe] = useState<ProbeState | null>(null);
  const [offlineRootForm, setOfflineRootForm] = useState<OfflineCAForm>(offlineRootDefaults);
  const [offlineIntermediateForm, setOfflineIntermediateForm] = useState<OfflineIntermediateForm>(offlineIntermediateDefaults);
  const [offlineRootCeremonyID, setOfflineRootCeremonyID] = useState("");
  const [offlineRootPossessionSignature, setOfflineRootPossessionSignature] = useState("");
  const [offlineIntermediateCeremonyID, setOfflineIntermediateCeremonyID] = useState("");
  const [offlineRoot, setOfflineRoot] = useState<CAAuthority | null>(null);
  const [offlineCSR, setOfflineCSR] = useState<CAIntermediateCSR | null>(null);
  const [offlineIntermediate, setOfflineIntermediate] = useState<CAAuthority | null>(null);
  const [offlineBusy, setOfflineBusy] = useState(false);
  const [offlineError, setOfflineError] = useState<string | null>(null);
  const [existingCAForm, setExistingCAForm] = useState<ExistingCAForm>(existingCADefaults);
  const [existingCAMode, setExistingCAMode] = useState<ExistingCAImportMode>("prepare");
  const [existingCAPreparation, setExistingCAPreparation] = useState<CAExistingImportCSR | null>(null);
  const [existingCACeremonyID, setExistingCACeremonyID] = useState("");
  const [existingCA, setExistingCA] = useState<CAAuthority | null>(null);
  const [existingCABusy, setExistingCABusy] = useState(false);
  const [existingCAError, setExistingCAError] = useState<string | null>(null);
  const [rotationPredecessorID, setRotationPredecessorID] = useState("");
  const [rotationSuccessorID, setRotationSuccessorID] = useState("");
  const [rotationReason, setRotationReason] = useState("planned CA rotation");
  const [rotationResult, setRotationResult] = useState<CAAuthorityRotation | null>(null);
  const [rotationBusy, setRotationBusy] = useState(false);
  const [rotationError, setRotationError] = useState<string | null>(null);
  const [rotationReview, setRotationReview] = useState<RotationReviewState | null>(null);
  const [rotationReviewError, setRotationReviewError] = useState<string | null>(null);
  const [rekeyAuthorityID, setRekeyAuthorityID] = useState("");
  const [rekeyCeremonyID, setRekeyCeremonyID] = useState("");
  const [rekeyTTLDays, setRekeyTTLDays] = useState("825");
  const [rekeyReason, setRekeyReason] = useState("planned CA renewal");
  const [rekeyResult, setRekeyResult] = useState<CAAuthorityRotation | null>(null);
  const [rekeyBusy, setRekeyBusy] = useState(false);
  const [rekeyError, setRekeyError] = useState<string | null>(null);
  const [externalIssueForm, setExternalIssueForm] = useState<ExternalCAIssueForm>(externalCAIssueDefaults);
  const [externalIssueBusy, setExternalIssueBusy] = useState(false);
  const [externalIssueError, setExternalIssueError] = useState<string | null>(null);
  const [externalIssueResult, setExternalIssueResult] = useState<ExternalCAIssueResult | null>(null);
  const { toast } = useToast();
  const [authorities, setAuthorities] = useState<CAAuthority[]>([]);
  const [authoritiesError, setAuthoritiesError] = useState<string | null>(null);
  const [authorityDetail, setAuthorityDetail] = useState<CAAuthority | null>(null);
  const [createAuthorityKind, setCreateAuthorityKind] = useState<"root" | "intermediate" | null>(null);
  const [startedRootCeremonyID, setStartedRootCeremonyID] = useState("");
  const [startedIntermediateCeremony, setStartedIntermediateCeremony] = useState<{ id: string; parentID: string } | null>(null);
  // A ceremony that has its approvals and waits for its authority, also after the page was opened again.
  const pendingCeremonies = useApiQuery(["ca-ceremonies-pending", "for-root"], () => api.caCeremonies("pending"), {
    enabled: createAuthorityKind !== null && canWriteCeremonies,
    retry: false,
  });
  const approvedCeremonies = (pendingCeremonies.data ?? []).filter((item) => item.approvals >= item.threshold);
  const approvedRootCeremony = approvedCeremonies.find((item) => item.purpose.startsWith("root:"));
  const [leafTarget, setLeafTarget] = useState<CAAuthority | null>(null);
  const [signTarget, setSignTarget] = useState<CAAuthority | null>(null);
  const [standingTarget, setStandingTarget] = useState<CAAuthority | null>(null);
  const [signedTarget, setSignedTarget] = useState<CAAuthority | null>(null);
  const [ceremonyDetail, setCeremonyDetail] = useState<CAKeyCeremony | null>(null);
  const [cancelTarget, setCancelTarget] = useState<CAKeyCeremony | null>(null);
  const [cancelBusy, setCancelBusy] = useState(false);
  const [cancelError, setCancelError] = useState<string | null>(null);
  const [ceremonyReview, setCeremonyReview] = useState<CeremonyReviewState | null>(null);
  const [ceremonyReviewBusy, setCeremonyReviewBusy] = useState(false);
  const [ceremonyReviewError, setCeremonyReviewError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setNotice(null);
    // R2: the capability matrix is read defensively. A control plane that does
    // not serve the route — an older one, or one where it is unavailable — must
    // leave the column reading "unknown" rather than taking the page down. The
    // console already treats an absent matrix as a different fact from a
    // negative one, so this degrades to the honest answer.
    const capabilityRead = typeof api.issuerCapabilities === "function" ? api.issuerCapabilities() : Promise.reject(new Error("unavailable"));
    const externalCARead =
      externalCAList.runnable && typeof api.externalCAs === "function"
        ? api.externalCAs()
        : Promise.reject(
            new Error(
              externalCAList.unavailable?.detail ??
                (externalCAList.state === "denied" ? translateNow("capabilities.reason.permissionBlocked") : translateNow("capabilities.reason.unknown")),
            ),
          );
    const [issuerResult, discoveryResult, authoritiesResult, capabilityResult, externalCAResult] = await Promise.allSettled([
      api.issuers(),
      api.caDiscoveryInventory(),
      api.caAuthorities(),
      capabilityRead,
      externalCARead,
    ]);
    setCapabilities(capabilityResult.status === "fulfilled" ? capabilityResult.value : null);
    if (externalCAResult.status === "fulfilled") {
      setExternalCARegistry(externalCAResult.value);
      setExternalCAError(null);
    } else {
      setExternalCARegistry([]);
      setExternalCAError({
        detail: apiProblemMessage(externalCAResult.reason, "Could not load the external CA registry"),
        denied: externalCAList.state === "denied" || isAccessDenied(externalCAResult.reason),
      });
    }
    if (issuerResult.status === "fulfilled") {
      setIssuers(issuerResult.value);
    } else {
      setIssuers([]);
      setNotice(noticeForError(issuerResult.reason, "Could not load issuers"));
    }
    setCADiscovery(discoveryResult.status === "fulfilled" ? discoveryResult.value : null);
    if (authoritiesResult.status === "fulfilled") {
      setAuthorities(authoritiesResult.value.items ?? []);
      setAuthoritiesError(null);
    } else {
      setAuthorities([]);
      setAuthoritiesError(errorText(authoritiesResult.reason, "Could not load served authorities"));
    }
    setLoading(false);
  }, [externalCAList.runnable, externalCAList.state, externalCAList.unavailable?.detail]);

  useEffect(() => {
    if (externalCAList.checking) return;
    void load();
  }, [externalCAList.checking, load]);

  useEffect(() => {
    let cancelled = false;
    Promise.resolve()
      .then(() => api.profiles())
      .then((list) => {
        if (!cancelled) setProfiles(list);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  const sortedIssuers = useMemo(() => [...issuers].sort((a, b) => a.name.localeCompare(b.name)), [issuers]);
  const authorityParents = useMemo(() => authorities.filter((authority) => authority.kind === "root" || authority.kind === "intermediate"), [authorities]);
  const activeAuthorityParents = useMemo(() => authorityParents.filter((authority) => authority.status === "active"), [authorityParents]);
  const retirementCandidates = useMemo(
    () => authorities.filter((authority) => authority.signer_handle && (authority.status === "superseded" || authority.status === "revoked")),
    [authorities],
  );

  async function refreshAuthorities() {
    try {
      const next = await api.caAuthorities();
      setAuthorities(next.items ?? []);
      setAuthoritiesError(null);
    } catch (err) {
      setAuthoritiesError(errorText(err, "Could not load served authorities"));
    }
  }

  // An import spends its ceremony and adds an authority, so both summaries are read again.
  async function authorityImported(ceremonyID: string) {
    setCeremony((current) => (current?.id === ceremonyID.trim() ? null : current));
    await refreshAuthorities();
  }

  function handleAuthorityCreated(authority: CAAuthority) {
    setCreateAuthorityKind(null);
    setAuthorities((current) => [authority, ...current.filter((item) => item.id !== authority.id)]);
    selectTab("overview");
    toast({
      kind: "success",
      title: authority.kind === "root" ? "Root CA created" : "Intermediate CA created",
      description: `${authority.common_name} (serial ${shortSerial(certificateSerial(authority.serial))}). ${t("caHierarchy.created.next")}`,
    });
    void refreshAuthorities();
  }

  async function readCeremony(id: string, detail = false) {
    setCeremonyBusy(true);
    setCeremonyError(null);
    try {
      const record = await api.caCeremony(id);
      if (detail) setCeremonyDetail(record);
      else setCeremony(record);
    } catch (err) {
      if (!detail) setCeremony(null);
      setCeremonyError(errorText(err, t("source.ceremony.action.failed.974d5f2180")));
    } finally {
      setCeremonyBusy(false);
    }
  }

  async function openCeremonyReview(
    request: CACeremonyStartRequest,
    onCreated: (ceremony: CAKeyCeremony) => void,
    onError: (message: string) => void,
    setBusy: (busy: boolean) => void,
  ) {
    setBusy(true);
    onError("");
    setCeremonyReviewError(null);
    try {
      const preview = await api.previewCACeremony(request);
      if (!preview.ready || preview.preview_writes.length > 0 || preview.preview_external_effects.length > 0) {
        throw new Error(t("caHierarchy.preview.unsafe"));
      }
      setCeremonyReview({ onCreated, onError, preview, request });
    } catch (err) {
      onError(errorText(err, t("caHierarchy.preview.failed")));
    } finally {
      setBusy(false);
    }
  }

  async function startRootCeremony(spec: NonNullable<CACeremonyStartRequest["spec"]>) {
    setCreateAuthorityKind(null);
    await openCeremonyReview(
      { operation: "create_root", threshold: ceremonyApprovals, spec },
      (next) => {
        setCeremony(next);
        setStartedRootCeremonyID(next.id);
        toast({ kind: "success", title: t("caHierarchy.createDialog.started"), description: next.id });
      },
      (message) => setCeremonyError(message || null),
      setCeremonyBusy,
    );
  }

  async function startIntermediateCeremony(spec: NonNullable<CACeremonyStartRequest["spec"]>, parentID: string) {
    setCreateAuthorityKind(null);
    await openCeremonyReview(
      { operation: "create_intermediate", threshold: ceremonyApprovals, parent_id: parentID, spec },
      (next) => {
        setCeremony(next);
        setStartedIntermediateCeremony({ id: next.id, parentID });
        toast({ kind: "success", title: t("caHierarchy.createDialog.startedIntermediate"), description: next.id });
      },
      (message) => setCeremonyError(message || null),
      setCeremonyBusy,
    );
  }

  async function confirmCeremonyReview() {
    if (!ceremonyReview || !canWriteCeremonies) return;
    setCeremonyReviewBusy(true);
    setCeremonyReviewError(null);
    try {
      const next = await api.createCACeremony(ceremonyReview.request);
      ceremonyReview.onCreated(next);
      setCeremonyReview(null);
    } catch (err) {
      const message = errorText(err, t("caHierarchy.preview.startFailed"));
      ceremonyReview.onError(message);
      setCeremonyReviewError(message);
    } finally {
      setCeremonyReviewBusy(false);
    }
  }

  async function approveCeremony(id: string, singleOperator = false) {
    if (
      !canWriteCeremonies ||
      ceremonyBusy ||
      !ceremony ||
      ceremony.id !== id ||
      ceremony.status !== "pending" ||
      ceremony.approvals >= ceremony.threshold ||
      (singleOperator ? !singleOperatorOn || !ownsCeremony : ownsCeremony)
    )
      return;
    setCeremonyBusy(true);
    setCeremonyError(null);
    try {
      setCeremony(await (singleOperator ? api.approveCACeremony(id, { singleOperator: true }) : api.approveCACeremony(id)));
    } catch (err) {
      // Older servers can return internal error chains on a stale vote.
      // A rejected or uncertain vote always needs a fresh status read.
      setCeremonyError(
        err instanceof ApiError && err.status === 403 && !singleOperator ? t("caHierarchy.ceremony.viewOnly") : t("caHierarchy.ceremony.approvalFailed"),
      );
    } finally {
      setCeremonyBusy(false);
    }
  }

  async function cancelCeremony(reason: string) {
    if (!cancelTarget || !canWriteCeremonies) return;
    setCancelBusy(true);
    setCancelError(null);
    try {
      const closed = await api.cancelCACeremony(cancelTarget.id, { reason });
      setCeremony(closed);
      setCeremonyDetail((current) => (current?.id === closed.id ? closed : current));
      setCancelTarget(null);
    } catch (err) {
      setCancelError(errorText(err, t("caHierarchy.ceremonyCancel.failed")));
    } finally {
      setCancelBusy(false);
    }
  }

  async function testIssuerConnection(issuer: Issuer) {
    setProbe({ issuerID: issuer.id, issuerName: issuer.name, status: "pending", message: translateNow("source.connection.pending.31378595b4") });
    if (issuer.internal) {
      setProbe({ issuerID: issuer.id, issuerName: issuer.name, status: "passed", message: translateNow("source.connection.passed.49369abdb8") });
      return;
    }
    if (!externalCAList.runnable) {
      setProbe({
        issuerID: issuer.id,
        issuerName: issuer.name,
        status: "failed",
        message: externalCAList.unavailable?.detail ?? translateNow("capabilities.reason.notAttached"),
      });
      return;
    }
    try {
      const externalCAs = await api.externalCAs();
      const upstream = findExternalCAForIssuer(issuer, externalCAs);
      const result = upstream ? await api.checkExternalCA(upstream.id, newIdempotencyKey()) : undefined;
      if (result?.ok) {
        setProbe({ issuerID: issuer.id, issuerName: issuer.name, status: "passed", message: translateNow("source.connection.passed.49369abdb8") });
        return;
      }
      const failed = result?.steps.find((step) => !step.ok)?.detail;
      setProbe({
        issuerID: issuer.id,
        issuerName: issuer.name,
        status: "failed",
        message: failed ?? translateNow("source.connection.failed.1c43266b45"),
      });
    } catch (err) {
      setProbe({ issuerID: issuer.id, issuerName: issuer.name, status: "failed", message: errorText(err, "connection failed") });
    }
  }

  async function startOfflineRootCeremony() {
    const request: CACeremonyStartRequest = {
      operation: "import_offline_root",
      threshold: ceremonyApprovals,
      certificate_pem: offlineRootForm.certificatePEM.trim(),
      spec: offlineFormSpec(offlineRootForm),
    };
    await openCeremonyReview(
      request,
      (next) => {
        setOfflineRootCeremonyID(next.id);
        setCeremony(next);
      },
      (message) => setOfflineError(message || null),
      setOfflineBusy,
    );
  }

  async function importOfflineRoot() {
    setOfflineBusy(true);
    setOfflineError(null);
    try {
      const possessionSignature = offlineRootPossessionSignature.trim();
      const next = await api.importOfflineRootCA({
        ceremony_id: offlineRootCeremonyID.trim(),
        certificate_pem: offlineRootForm.certificatePEM.trim(),
        spec: offlineFormSpec(offlineRootForm),
        ...(possessionSignature ? { possession_signature: possessionSignature } : {}),
      });
      setOfflineRoot(next);
      setOfflineIntermediateForm((current) => ({ ...current, parentID: next.id }));
      await authorityImported(offlineRootCeremonyID);
    } catch (err) {
      setOfflineError(errorText(err, "Could not import offline root"));
    } finally {
      setOfflineBusy(false);
    }
  }

  async function startOfflineIntermediateCeremony() {
    const request: CACeremonyStartRequest = {
      operation: "create_offline_intermediate",
      threshold: ceremonyApprovals,
      parent_id: offlineIntermediateForm.parentID.trim(),
      spec: offlineFormSpec(offlineIntermediateForm),
    };
    await openCeremonyReview(
      request,
      (next) => {
        setOfflineIntermediateCeremonyID(next.id);
        setCeremony(next);
      },
      (message) => setOfflineError(message || null),
      setOfflineBusy,
    );
  }

  async function createOfflineIntermediateCSR() {
    setOfflineBusy(true);
    setOfflineError(null);
    try {
      setOfflineCSR(
        await api.createOfflineIntermediateCSR(offlineIntermediateForm.parentID.trim(), {
          ceremony_id: offlineIntermediateCeremonyID.trim(),
          spec: offlineFormSpec(offlineIntermediateForm),
        }),
      );
    } catch (err) {
      setOfflineError(errorText(err, "Could not create offline-intermediate CSR"));
    } finally {
      setOfflineBusy(false);
    }
  }

  async function importOfflineIntermediate() {
    setOfflineBusy(true);
    setOfflineError(null);
    try {
      setOfflineIntermediate(
        await api.importOfflineIntermediateCA(offlineIntermediateForm.parentID.trim(), {
          ceremony_id: offlineIntermediateCeremonyID.trim(),
          certificate_pem: offlineIntermediateForm.certificatePEM.trim(),
          spec: offlineFormSpec(offlineIntermediateForm),
        }),
      );
      await authorityImported(offlineIntermediateCeremonyID);
    } catch (err) {
      setOfflineError(errorText(err, "Could not import offline-signed intermediate"));
    } finally {
      setOfflineBusy(false);
    }
  }

  async function startExistingCACeremony() {
    const prepared = existingCAMode === "prepare";
    const keyImport = existingCAMode === "keyimport";
    const request: CACeremonyStartRequest = {
      operation: prepared ? "prepare_existing_ca" : keyImport ? "import_ca_key" : "import_existing_ca",
      threshold: ceremonyApprovals,
      certificate_pem: (prepared ? existingCAForm.issuerCertificatePEM : existingCAForm.certificatePEM).trim(),
      ...(!prepared && !keyImport ? { signer_handle: existingCAForm.signerHandle.trim() } : {}),
      ...(existingCAForm.parentID.trim() ? { parent_id: existingCAForm.parentID.trim() } : {}),
      spec: offlineFormSpec(existingCAForm),
    };
    await openCeremonyReview(
      request,
      (next) => {
        setExistingCACeremonyID(next.id);
        setCeremony(next);
      },
      (message) => setExistingCAError(message || null),
      setExistingCABusy,
    );
  }

  async function prepareExistingImportCSR() {
    setExistingCABusy(true);
    setExistingCAError(null);
    try {
      setExistingCAPreparation(
        await prepareExistingImportCSRRequest({
          ceremony_id: existingCACeremonyID.trim(),
          certificate_pem: existingCAForm.issuerCertificatePEM.trim(),
          ...(existingCAForm.parentID.trim() ? { parent_id: existingCAForm.parentID.trim() } : {}),
          spec: offlineFormSpec(existingCAForm),
        }),
      );
    } catch (err) {
      setExistingCAError(errorText(err, t("caHierarchy.existing.prepareFailed")));
    } finally {
      setExistingCABusy(false);
    }
  }

  async function readExistingImportCSR() {
    setExistingCABusy(true);
    setExistingCAError(null);
    try {
      setExistingCAPreparation(await getExistingImportCSR(existingCACeremonyID.trim()));
    } catch (err) {
      setExistingCAError(errorText(err, t("caHierarchy.existing.readFailed")));
    } finally {
      setExistingCABusy(false);
    }
  }

  async function importExistingCA() {
    setExistingCABusy(true);
    setExistingCAError(null);
    try {
      setExistingCA(
        await api.importExistingCA({
          ceremony_id: existingCACeremonyID.trim(),
          certificate_pem: existingCAForm.certificatePEM.trim(),
          signer_handle: (existingCAMode === "prepare" ? existingCAPreparation?.signer_handle : existingCAForm.signerHandle)?.trim() || "",
          ...(existingCAForm.parentID.trim() ? { parent_id: existingCAForm.parentID.trim() } : {}),
          spec: offlineFormSpec(existingCAForm),
        }),
      );
      await authorityImported(existingCACeremonyID);
    } catch (err) {
      setExistingCAError(errorText(err, "Could not import existing CA"));
    } finally {
      setExistingCABusy(false);
    }
  }

  async function activateCARotation() {
    setRotationBusy(true);
    setRotationError(null);
    setRotationReviewError(null);
    try {
      const predecessorID = rotationPredecessorID.trim();
      const request: CAAuthorityRotationRequest = {
        successor_id: rotationSuccessorID.trim(),
        reason: rotationReason.trim() || undefined,
      };
      const preview = await api.previewCAAuthorityRotation(predecessorID, request);
      if (!preview.ready || preview.preview_writes.length > 0 || preview.preview_external_effects.length > 0) {
        throw new Error(t("caHierarchy.preview.unsafe"));
      }
      setRotationReview({ predecessorID, preview, request });
    } catch (err) {
      setRotationError(errorText(err, t("caHierarchy.rotationPreview.failed")));
    } finally {
      setRotationBusy(false);
    }
  }

  async function confirmCARotation() {
    if (!rotationReview) return;
    setRotationBusy(true);
    setRotationReviewError(null);
    try {
      const next = await api.rotateCAAuthority(rotationReview.predecessorID, rotationReview.request);
      setRotationResult(next);
      setRotationReview(null);
      await load();
    } catch (err) {
      setRotationReviewError(errorText(err, t("caHierarchy.rotationPreview.activateFailed")));
    } finally {
      setRotationBusy(false);
    }
  }

  async function startCARekeyCeremony() {
    const authorityID = rekeyAuthorityID.trim();
    const selected = authorities.find((item) => item.id === authorityID);
    const days = Number(rekeyTTLDays.trim());
    const reason = rekeyReason.trim();
    if (!selected || !selected.signer_handle || selected.status !== "active") {
      setRekeyError(t("caHierarchy.rekey.selectAuthority"));
      return;
    }
    if (!Number.isSafeInteger(days) || days < 1 || days > 106751) {
      setRekeyError(t("caHierarchy.rekey.validityRequired"));
      return;
    }
    if (!reason) {
      setRekeyError(t("caHierarchy.rekey.reasonRequired"));
      return;
    }
    const request: CACeremonyStartRequest = {
      operation: "rekey_ca",
      authority_id: authorityID,
      threshold: ceremonyApprovals,
      reason,
      spec: {
        common_name: selected.common_name,
        permitted_dns_domains: selected.permitted_dns_names ?? [],
        max_path_len: selected.max_path_len,
        extended_key_usages: selected.extended_key_usages ?? [],
        ttl_seconds: days * 24 * 60 * 60,
        signature_algorithm: "ecdsa-p256",
      },
    };
    await openCeremonyReview(
      request,
      (next) => {
        setRekeyCeremonyID(next.id);
        setCeremony(next);
      },
      (message) => setRekeyError(message || null),
      setRekeyBusy,
    );
  }

  async function activateCARekey() {
    setRekeyBusy(true);
    setRekeyError(null);
    try {
      const days = Number(rekeyTTLDays.trim());
      if (!Number.isSafeInteger(days) || days < 1 || days > 106751) {
        setRekeyError(t("caHierarchy.rekey.validityRequired"));
        return;
      }
      if (!rekeyReason.trim()) {
        setRekeyError(t("caHierarchy.rekey.reasonRequired"));
        return;
      }
      const next = await api.rekeyCAAuthority(rekeyAuthorityID.trim(), {
        ceremony_id: rekeyCeremonyID.trim(),
        ttl_seconds: days * 24 * 60 * 60,
        reason: rekeyReason.trim(),
      });
      setRekeyResult(next);
      await load();
    } catch (err) {
      setRekeyError(errorText(err, "Could not re-key CA authority"));
    } finally {
      setRekeyBusy(false);
    }
  }

  async function issueExternalCA() {
    const caID = externalIssueForm.caID.trim();
    const path = externalCAIssuePath(caDiscovery, caID);
    setExternalIssueError(null);
    if (!externalCAIssue.runnable) {
      setExternalIssueResult(null);
      setExternalIssueError(
        externalCAIssue.unavailable?.detail ??
          (externalCAIssue.state === "denied" ? translateNow("capabilities.reason.permissionBlocked") : translateNow("capabilities.reason.unknown")),
      );
      return;
    }
    setExternalIssueBusy(true);
    setExternalIssueResult({ state: "outbox-pending", caID, path });
    try {
      // Pressing again with the same form is the same order: an answer that was
      // still waited for then returns the certificate.
      const request = externalCAIssueRequest(externalIssueForm);
      const certificate = await api.issueExternalCA(caID, request, issueRetry.keyFor([caID, request]));
      issueRetry.finish();
      setExternalIssueResult({ state: "external-ca-issued", caID, path, certificate });
    } catch (err) {
      setExternalIssueResult(null);
      setExternalIssueError(errorText(err, "Could not issue through external CA"));
    } finally {
      setExternalIssueBusy(false);
    }
  }

  function selectTab(next: string) {
    const value = caWorkspaceTabFromSearchParam(next);
    setSearchParams(
      (current) => {
        const nextParams = new URLSearchParams(current);
        if (value === "overview") {
          nextParams.delete("tab");
        } else {
          nextParams.set("tab", value);
        }
        return nextParams;
      },
      { replace: true },
    );
  }

  const hasOverviewInventory = authorities.length > 0 || sortedIssuers.length > 0 || (caDiscovery?.items?.length ?? 0) > 0;
  const showOverviewInventory = hasOverviewInventory || loading || Boolean(authoritiesError);
  const externalRegistryExpectedAbsent =
    externalCAList.unavailable?.code === "dependency_not_configured" || externalCAError?.detail === "external CA registry is not enabled";

  return (
    <section aria-labelledby="ca-heading" className="grid gap-6">
      <PageHeader
        titleId="ca-heading"
        title={t("nav.item.caHierarchy")}
        description="See who signs each certificate and whether every link in the trust chain is healthy. Sensitive key actions require multiple people, so one admin cannot change trust alone."
        technicalDetails="Exact evidence includes root and intermediate lineage, fingerprints and serial numbers, signer custody, ceremony quorum, authority state, retirement and rollover, trust distribution, and immutable audit events."
        actions={
          canWriteAuthorities ? (
            <Button type="button" onClick={() => selectTab("authorities")}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              {t("caHierarchy.action.addAuthority")}
            </Button>
          ) : undefined
        }
      />
      <RevocationGapNotice />

      <PageTabs
        tabs={[
          { id: "overview", label: t("caHierarchy.workspace.tabs.overview") },
          { id: "authorities", label: t("caHierarchy.workspace.tabs.authorities") },
          { id: "lifecycle", label: t("caHierarchy.workspace.tabs.lifecycle") },
          { id: "imports", label: t("caHierarchy.workspace.tabs.imports") },
          ...(hasCustodyTab ? [{ id: "custody" as const, label: t("caHierarchy.workspace.tabs.custody") }] : []),
        ]}
        active={tab}
        onChange={selectTab}
        ariaLabel={t("caHierarchy.workspace.label")}
        idPrefix="ca"
      />

      {authorities.some((authority) => authority.status === "active" && authority.leaf_revocation_links === false) && (
        <p role="status" className="rounded-control border border-status-warning p-3 text-sm text-status-warning">
          {t("caHierarchy.revocationLinksMissing")}
        </p>
      )}

      <div {...tabPanelProps("ca", "overview")} className={tab === "overview" ? "grid gap-6" : "hidden"}>
        <CAWorkspaceOverview
          authorities={authorities}
          authoritiesError={authoritiesError}
          ceremony={ceremony}
          discovery={caDiscovery}
          loading={loading}
          onRefresh={() => void load()}
        />
        {externalCAError &&
          (externalCAError.denied || externalRegistryExpectedAbsent ? (
            <div className="grid gap-1 text-sm text-muted-foreground">
              {externalCAError.denied ? (
                <p>{t("externalChoices.denied")}</p>
              ) : (
                <p>
                  {t("caHierarchy.workspace.externalExpected")} <ExternalCASetupLink />
                </p>
              )}
              <details>
                <summary className="cursor-pointer">{t("pageHeader.prove")}</summary>
                <p className="break-words font-mono text-xs">{externalCAError.detail}</p>
              </details>
            </div>
          ) : (
            <UnavailableState title={t("caHierarchy.externalRegistryUnavailableTitle")}>{externalCAError.detail}</UnavailableState>
          ))}

        {!showOverviewInventory ? (
          <EmptyState title={t("caHierarchy.discovery.emptyTitle")}>{t("caHierarchy.discovery.emptyBody")}</EmptyState>
        ) : (
          <>
            <ServedAuthoritiesPanel authorities={authorities} error={authoritiesError} loading={loading} onShowDetail={setAuthorityDetail} />
            <details id="ca-discovery-details" className="group border-y border-border py-4">
              <summary className="cursor-pointer font-medium text-foreground">{t("caHierarchy.workspace.discoveryDetails")}</summary>
              <div className="mt-4">
                <CADiscoveryInventoryPanel inventory={caDiscovery} />
              </div>
            </details>
            <details id="ca-issuance-details" className="group border-y border-border py-4">
              <summary className="cursor-pointer font-medium text-foreground">{t("caHierarchy.workspace.issuanceDetails")}</summary>
              <div className="mt-4">
                <CAOverview issuers={sortedIssuers} profiles={profiles} />
              </div>
            </details>
          </>
        )}
      </div>

      <div {...tabPanelProps("ca", "authorities")} className={tab === "authorities" ? "grid gap-6" : "hidden"}>
        {canWriteAuthorities ? (
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" onClick={() => setCreateAuthorityKind("root")}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              {t("parity.createRootCa_94fb33")}
            </Button>
            <Button type="button" variant="outline" onClick={() => setCreateAuthorityKind("intermediate")}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              {t("parity.createIntermediateCa_829ab7")}
            </Button>
          </div>
        ) : null}
        <ConnectedCAs cas={externalCARegistry} canCheck={canWriteAuthorities} onChecked={() => void load()} />
        <IssuerCatalog onConfigure={(type) => setIssuerDialogType(type)} />
      </div>

      <div className={tab === "authorities" ? undefined : "hidden"}>
        {/* B6: the delegated edge sub-CA lives beside the authorities it hangs
            from — the one bounded exception to in-signer signing, shown with
            its bounds. */}
        <EdgeDelegationsPanel />
        {/* P12-L3: the first-boot batches factory stations issue under those delegations. */}
        <FactoryBatchesPanel />
      </div>

      <div className={tab === "authorities" ? undefined : "hidden"}>
        <ExternalCAIssuancePanel
          busy={externalIssueBusy}
          error={externalIssueError}
          form={externalIssueForm}
          inventory={caDiscovery}
          result={externalIssueResult}
          onChange={(patch) => setExternalIssueForm((current) => ({ ...current, ...patch }))}
          onIssue={() => void issueExternalCA()}
        />
        <ExternalCAHeldIssuesPanel externalCAs={externalCARegistry} />
      </div>

      <div {...tabPanelProps("ca", "lifecycle")} className={tab === "lifecycle" ? undefined : "hidden"}>
        {/* H4: retirement is the end of the lifecycle, so it lives on the
            lifecycle tab beside rotation. Only signer-backed authorities which
            are already superseded or revoked can be selected; the backend
            independently enforces the same terminal precondition. */}
        <RetirementWorkspace candidates={retirementCandidates} openCeremonyReview={openCeremonyReview} />
        <CARotationPanel
          busy={rotationBusy}
          error={rotationError}
          inventory={caDiscovery}
          predecessorID={rotationPredecessorID}
          reason={rotationReason}
          result={rotationResult}
          successorID={rotationSuccessorID}
          onActivate={() => void activateCARotation()}
          onPredecessorChange={setRotationPredecessorID}
          onReasonChange={setRotationReason}
          onSuccessorChange={setRotationSuccessorID}
        />
      </div>

      <div className={tab === "lifecycle" ? undefined : "hidden"}>
        <CARekeyPanel
          authorityID={rekeyAuthorityID}
          authorities={authorities}
          busy={rekeyBusy}
          ceremonyID={rekeyCeremonyID}
          error={rekeyError}
          reason={rekeyReason}
          result={rekeyResult}
          ttlDays={rekeyTTLDays}
          onActivate={() => void activateCARekey()}
          onAuthorityChange={setRekeyAuthorityID}
          onCeremonyChange={setRekeyCeremonyID}
          onReasonChange={setRekeyReason}
          onStartCeremony={() => void startCARekeyCeremony()}
          onTTLChange={setRekeyTTLDays}
        />
      </div>
      <div className={tab === "lifecycle" ? undefined : "hidden"}>
        <CACrossSignPanel authorities={authorities} />
      </div>
      {tab === "lifecycle" && (
        <Suspense fallback={<LoadingState>{t("caHierarchy.offlineCross.loading")}</LoadingState>}>
          <CAOfflineCrossSignPanel authorities={authorities} />
        </Suspense>
      )}
      {tab === "lifecycle" && (
        <Suspense fallback={<LoadingState>{t("caHierarchy.revoke.loading")}</LoadingState>}>
          <CARevokePanel authorities={authorities} openCeremonyReview={openCeremonyReview} onRevoked={() => void load()} />
        </Suspense>
      )}

      {probe && (
        <div className={tab === "authorities" ? undefined : "hidden"}>
          <ProbeBanner probe={probe} onDismiss={() => setProbe(null)} />
        </div>
      )}

      <section aria-labelledby="issuer-heading" className={tab === "authorities" ? "grid gap-3 border-y border-border py-4" : "hidden"}>
        <div className="flex items-start gap-3">
          <ShieldCheck className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
          <div>
            <h2 id="issuer-heading" className="text-title font-semibold">
              {translateNow("source.issuer.visibility.859e72db07")}
            </h2>
            <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{translateNow("source.this.view.shows.issuer.name.kind.public.ke.5166a2828e")}</p>
          </div>
        </div>
        {loading && <LoadingState>{translateNow("source.loading.issuers.98644f83a7")}</LoadingState>}
        {renderNotice(notice)}
        {!loading && !notice && sortedIssuers.length === 0 && (
          <EmptyState
            icon={<Server className="h-5 w-5" aria-hidden="true" />}
            title={authorities.length > 0 ? t("caHierarchy.issuers.noneConnected") : translateNow("source.no.issuers.yet.fc838bfd4a")}
            primaryAction={{
              label: translateNow("source.connect.first.issuer.ba893ce98c"),
              onClick: () => {
                const firstIssuerType = issuerTypes.find((type) => !type.internal) ?? issuerTypes[0];
                if (firstIssuerType) setIssuerDialogType(firstIssuerType);
              },
              icon: <Plus className="h-4 w-4" />,
            }}
            secondaryAction={{ label: translateNow("source.create.a.profile.6d7beeefb5"), to: "/profiles", icon: <ShieldCheck className="h-4 w-4" /> }}
          >
            {authorities.length > 0 ? t("caHierarchy.issuers.noneConnectedHelp") : translateNow("source.add.a.local.authority.or.upstream.ca.befor.ef39bb7995")}
          </EmptyState>
        )}
        {!loading && !notice && sortedIssuers.length > 0 && (
          <IssuerTable
            issuers={sortedIssuers}
            capabilities={capabilities}
            externalCAs={externalCARegistry}
            probe={probe}
            onTestConnection={(issuer) => void testIssuerConnection(issuer)}
          />
        )}
      </section>

      <CeremonySection
        active={tab === "lifecycle"}
        parents={activeAuthorityParents}
        ceremony={ceremony}
        busy={ceremonyBusy}
        error={ceremonyError}
        canWrite={canWriteCeremonies}
        owned={ownsCeremony}
        onReview={(request) => void openCeremonyReview(request, setCeremony, (message) => setCeremonyError(message || null), setCeremonyBusy)}
        onLookup={(id) => void readCeremony(id)}
        onApprove={(id) => void approveCeremony(id)}
        onApproveAsOnlyOperator={singleOperatorOn ? (id) => void approveCeremony(id, true) : undefined}
        onCancel={setCancelTarget}
        onView={(id) => void readCeremony(id, true)}
        onExecuted={() => {
          void refreshAuthorities();
          if (ceremony) void readCeremony(ceremony.id);
        }}
      />

      <div {...tabPanelProps("ca", "imports")} className={tab === "imports" ? undefined : "hidden"}>
        <CAOfflineRootRekeyPanel authorities={authorities} onActivated={() => void refreshAuthorities()} />
        <OfflineRootWorkflow
          ceremony={ceremony}
          busy={offlineBusy}
          error={offlineError}
          intermediate={offlineIntermediate}
          intermediateCeremonyID={offlineIntermediateCeremonyID}
          intermediateForm={offlineIntermediateForm}
          offlineCSR={offlineCSR}
          root={offlineRoot}
          rootCeremonyID={offlineRootCeremonyID}
          rootForm={offlineRootForm}
          rootPossessionSignature={offlineRootPossessionSignature}
          onCreateCSR={() => void createOfflineIntermediateCSR()}
          onImportIntermediate={() => void importOfflineIntermediate()}
          onImportRoot={() => void importOfflineRoot()}
          onIntermediateCeremonyIDChange={setOfflineIntermediateCeremonyID}
          onIntermediateFormChange={(patch) => setOfflineIntermediateForm((current) => ({ ...current, ...patch }))}
          onRootCeremonyIDChange={setOfflineRootCeremonyID}
          onRootPossessionSignatureChange={setOfflineRootPossessionSignature}
          onRootFormChange={(patch) => setOfflineRootForm((current) => ({ ...current, ...patch }))}
          onStartIntermediateCeremony={() => void startOfflineIntermediateCeremony()}
          onStartRootCeremony={() => void startOfflineRootCeremony()}
        />
      </div>

      <div className={tab === "imports" ? undefined : "hidden"}>
        <ExistingCAImportWorkflow
          ceremony={ceremony}
          authorities={authorities}
          busy={existingCABusy}
          ceremonyID={existingCACeremonyID}
          error={existingCAError}
          form={existingCAForm}
          imported={existingCA}
          mode={existingCAMode}
          preparation={existingCAPreparation}
          onCeremonyIDChange={setExistingCACeremonyID}
          onModeChange={(mode) => {
            setExistingCAMode(mode);
            setExistingCAPreparation(null);
            setExistingCACeremonyID("");
          }}
          onFormChange={(patch) => {
            if (Object.keys(patch).some((key) => key !== "certificatePEM")) setExistingCAPreparation(null);
            setExistingCAForm((current) => ({ ...current, ...patch }));
          }}
          onImport={() => void importExistingCA()}
          spec={offlineFormSpec(existingCAForm)}
          onPrepare={() => void prepareExistingImportCSR()}
          onReadPreparation={() => void readExistingImportCSR()}
          onStartCeremony={() => void startExistingCACeremony()}
        />
      </div>

      {hasCustodyTab && (
        <div {...tabPanelProps("ca", "custody")} className={tab === "custody" ? undefined : "hidden"}>
          <PaidPanel place="caHierarchy.managedKeys" props={{}} />
        </div>
      )}

      {issuerDialogType && (
        <IssuerSetupDialog
          type={issuerDialogType}
          onClose={() => setIssuerDialogType(null)}
          onCreateLocal={(kind) => {
            setIssuerDialogType(null);
            setCreateAuthorityKind(kind);
          }}
        />
      )}

      {createAuthorityKind && (
        <CreateAuthorityDialog
          kind={createAuthorityKind}
          initialCeremonyID={createAuthorityKind === "root" ? startedRootCeremonyID || (approvedRootCeremony?.id ?? "") : ""}
          intermediateCeremonies={[
            ...(startedIntermediateCeremony ? [startedIntermediateCeremony] : []),
            ...approvedCeremonies.flatMap((item) => {
              const parentID = /^intermediate:([^:]+):/.exec(item.purpose)?.[1];
              return parentID ? [{ id: item.id, parentID }] : [];
            }),
          ]}
          onStartCeremony={(spec, parentID) => void (createAuthorityKind === "root" ? startRootCeremony(spec) : startIntermediateCeremony(spec, parentID))}
          parents={activeAuthorityParents}
          parentsLoading={loading}
          onClose={() => setCreateAuthorityKind(null)}
          onCreated={handleAuthorityCreated}
        />
      )}
      {leafTarget && <IssueLeafDialog authority={leafTarget} onClose={() => setLeafTarget(null)} />}
      {canWriteCeremonies && cancelTarget && (
        <CancelCeremonyDialog
          ceremony={cancelTarget}
          busy={cancelBusy}
          error={cancelError}
          onClose={() => {
            if (!cancelBusy) setCancelTarget(null);
          }}
          onConfirm={(reason) => void cancelCeremony(reason)}
        />
      )}
      {signTarget && <SignIntermediateCSRDialog authority={signTarget} onClose={() => setSignTarget(null)} />}
      {standingTarget && <StandingApprovalsDialog authority={standingTarget} onClose={() => setStandingTarget(null)} />}
      {signedTarget && <SignedIntermediatesDialog authority={signedTarget} onClose={() => setSignedTarget(null)} />}
      {authorityDetail && (
        <AuthorityDetailDialog
          authority={authorityDetail}
          onClose={() => setAuthorityDetail(null)}
          onOpenImports={() => {
            setOfflineIntermediateForm((current) => ({ ...current, parentID: authorityDetail.id }));
            setAuthorityDetail(null);
            selectTab("imports");
          }}
          onIssueLeaf={() => {
            setAuthorityDetail(null);
            setLeafTarget(authorityDetail);
          }}
          onSignCSR={() => {
            setAuthorityDetail(null);
            setSignTarget(authorityDetail);
          }}
          onStandingApprovals={() => {
            setAuthorityDetail(null);
            setStandingTarget(authorityDetail);
          }}
          onSignedIntermediates={() => {
            setAuthorityDetail(null);
            setSignedTarget(authorityDetail);
          }}
        />
      )}
      {canWriteCeremonies && ceremonyReview && (
        <CACeremonyReviewDialog
          busy={ceremonyReviewBusy}
          error={ceremonyReviewError}
          preview={ceremonyReview.preview}
          onClose={() => {
            if (ceremonyReviewBusy) return;
            setCeremonyReview(null);
            setCeremonyReviewError(null);
          }}
          onConfirm={() => void confirmCeremonyReview()}
        />
      )}
      {rotationReview && (
        <CARotationReviewDialog
          busy={rotationBusy}
          error={rotationReviewError}
          preview={rotationReview.preview}
          onClose={() => {
            if (rotationBusy) return;
            setRotationReview(null);
            setRotationReviewError(null);
          }}
          onConfirm={() => void confirmCARotation()}
        />
      )}
      {ceremonyDetail && <CeremonyDetailDialog ceremony={ceremonyDetail} onClose={() => setCeremonyDetail(null)} />}
    </section>
  );
}

function CAWorkspaceOverview({
  authorities,
  authoritiesError,
  ceremony,
  discovery,
  loading,
  onRefresh,
}: {
  authorities: CAAuthority[];
  authoritiesError: string | null;
  ceremony: CAKeyCeremony | null;
  discovery: CADiscovery | null;
  loading: boolean;
  onRefresh: () => void;
}) {
  const { t } = useTranslation();
  const roots = authorities.filter((authority) => !authority.parent_id).length;
  const intermediates = Math.max(authorities.length - roots, 0);
  const health = loading
    ? t("caHierarchy.workspace.healthLoading")
    : authoritiesError
      ? t("caHierarchy.workspace.healthUnavailable")
      : t("caHierarchy.workspace.healthReady", { count: authorities.length });
  const lineage = t("caHierarchy.workspace.lineageSummary", {
    roots,
    intermediates,
    discovered: discovery?.summary.authority_count ?? authorities.length,
  });
  const signerKeys = authorities.filter((authority) => authority.signer_handle).length;
  const custody = signerKeys ? t("caHierarchy.workspace.custodySigner", { count: signerKeys }) : t("caHierarchy.workspace.custodyEmpty");
  // A ceremony ends when its authority is created, so the list is read again when the authorities change.
  const waiting = useApiQuery(["ca-ceremonies-pending", ceremony?.id, ceremony?.status, authorities.length], () => api.caCeremonies("pending"), {
    retry: false,
  });
  // A ceremony that has all its approvals waits for somebody to create the authority, not for an approval.
  const waitingCount = (waiting.data ?? []).filter((item) => item.approvals < item.threshold).length;
  const pending = ceremony
    ? t("caHierarchy.workspace.pendingCeremony", { status: ceremonyStatusText(ceremony), approvals: ceremony.approvals, threshold: ceremony.threshold })
    : waitingCount > 0
      ? t("approvals.design.ceremonies", { count: waitingCount })
      : waiting.data
        ? t("caHierarchy.workspace.pendingEmpty")
        : t(waiting.error ? "caHierarchy.workspace.pendingUnknown" : "caHierarchy.workspace.healthLoading");
  // Approved and not yet carried out: each has its button here, also after a reload.
  const approved = (waiting.data ?? []).filter((item) => item.approvals >= item.threshold && item.review?.approved_request);

  return (
    <section aria-label={t("caHierarchy.workspace.overviewLabel")} className="grid gap-4 border-y border-border py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-title font-semibold">{t("caHierarchy.workspace.authorityHealth")}</h2>
          <p className="mt-1 text-sm text-muted-foreground">{health}</p>
        </div>
        <Button type="button" variant="ghost" size="sm" onClick={onRefresh} disabled={loading}>
          <RefreshCw className={loading ? "h-4 w-4 animate-spin" : "h-4 w-4"} aria-hidden="true" />
          {t("caHierarchy.workspace.refresh")}
        </Button>
      </div>
      <dl className="grid gap-4 text-sm md:grid-cols-3">
        <div>
          <dt className="font-medium text-foreground">{t("caHierarchy.workspace.lineage")}</dt>
          <dd className="mt-1 text-muted-foreground">{lineage}</dd>
        </div>
        <div>
          <dt className="font-medium text-foreground">{t("caHierarchy.workspace.custody")}</dt>
          <dd className="mt-1 text-muted-foreground">{custody}</dd>
        </div>
        <div>
          <dt className="font-medium text-foreground">{t("caHierarchy.workspace.pendingActions")}</dt>
          <dd className="mt-1 text-muted-foreground">
            {pending}{" "}
            {!ceremony && waitingCount > 0 ? (
              <Link className="text-brand-accent underline" to="/ca-hierarchy?tab=lifecycle">
                {t("approvals.design.openCeremonies")}
              </Link>
            ) : null}
          </dd>
        </div>
      </dl>
      {approved.map((item) => (
        <CeremonyExecute key={item.id} ceremony={item} onDone={onRefresh} />
      ))}
    </section>
  );
}

function CADiscoveryInventoryPanel({ inventory }: { inventory: CADiscovery | null }) {
  const { t } = useTranslation();
  if (!inventory) return null;
  const items = inventory.items ?? [];
  return (
    <section aria-labelledby="ca-discovery-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Globe2 className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
          <div>
            <h2 id="ca-discovery-heading" className="text-title font-semibold">
              {t("caHierarchy.discovery.heading")}
            </h2>
            <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("caHierarchy.discovery.description")}</p>
          </div>
        </div>
        <dl className="grid grid-cols-2 gap-2 text-sm sm:grid-cols-4">
          <SummaryPill label={t("caHierarchy.discovery.summaryPublic")} value={inventory.summary.public_count} />
          <SummaryPill label={t("caHierarchy.discovery.summaryPrivate")} value={inventory.summary.private_count} />
          <SummaryPill label={t("caHierarchy.discovery.summaryUpstream")} value={inventory.summary.external_registry_count} />
          <SummaryPill label={t("caHierarchy.discovery.summaryAuthorities")} value={inventory.summary.authority_count} />
        </dl>
      </div>
      {items.length === 0 ? (
        <EmptyState title={t("caHierarchy.discovery.emptyTitle")}>{t("caHierarchy.discovery.emptyBody")}</EmptyState>
      ) : (
        <div className="overflow-x-auto rounded-control border border-border">
          <table className="min-w-full divide-y divide-border text-sm">
            <thead className="bg-muted/40 text-left text-xs text-muted-foreground">
              <tr>
                <th className="px-3 py-2 font-medium">{t("caHierarchy.discovery.columnName")}</th>
                <th className="px-3 py-2 font-medium">{t("caHierarchy.discovery.columnScope")}</th>
                <th className="px-3 py-2 font-medium">{t("caHierarchy.discovery.columnSource")}</th>
                <th className="px-3 py-2 font-medium">{t("caHierarchy.discovery.columnStatus")}</th>
                <th className="px-3 py-2 font-medium">{t("caHierarchy.discovery.columnServedPath")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border bg-background">
              {items.map((item) => (
                <tr key={item.id}>
                  <td className="px-3 py-2 align-top">
                    <div className="font-medium">{item.name}</div>
                    <div className="font-mono text-xs text-muted-foreground">{item.source_id}</div>
                  </td>
                  <td className="px-3 py-2 align-top">
                    {item.scope === "public" ? t("caHierarchy.discovery.scopePublic") : t("caHierarchy.discovery.scopePrivate")}
                  </td>
                  <td className="px-3 py-2 align-top">{caDiscoverySourceLabel(item.source, t)}</td>
                  <td className="px-3 py-2 align-top">
                    {item.status}
                    {item.managed && <span className="ml-2 text-xs text-muted-foreground">{t("caHierarchy.discovery.signerBacked")}</span>}
                  </td>
                  <td className="px-3 py-2 align-top font-mono text-xs text-muted-foreground break-all">
                    {item.issuance_path || item.import_path || item.inventory_path}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function ExternalCAIssuancePanel({
  busy,
  error,
  form,
  inventory,
  onChange,
  onIssue,
  result,
}: {
  busy: boolean;
  error: string | null;
  form: ExternalCAIssueForm;
  inventory: CADiscovery | null;
  result: ExternalCAIssueResult | null;
  onChange: (patch: Partial<ExternalCAIssueForm>) => void;
  onIssue: () => void;
}) {
  const { t } = useTranslation();
  if (!inventory) return null;
  const externalCAs = (inventory.items ?? []).filter((item) => item.source === "external_ca_registry" && item.issuance_path);
  const selected = externalCAs.find((item) => item.source_id === form.caID);
  const ready = form.caID.trim() !== "" && form.commonName.trim() !== "" && form.csrPEM.trim() !== "" && externalCAIssueDNSNames(form).length > 0;

  return (
    <section aria-labelledby="external-ca-issue-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex items-start gap-3">
        <Cloud className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div>
          <h2 id="external-ca-issue-heading" className="text-title font-semibold">
            {t("caHierarchy.externalIssue.heading")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("caHierarchy.externalIssue.description")}</p>
        </div>
      </div>
      {error && <ErrorState title={t("caHierarchy.externalIssue.errorTitle")}>{error}</ErrorState>}
      {externalCAs.length === 0 ? (
        <EmptyState title={t("caHierarchy.externalIssue.emptyTitle")}>{t("caHierarchy.externalIssue.emptyBody")}</EmptyState>
      ) : (
        <section aria-labelledby="external-ca-issue-form-heading" className="ui-panel p-comfortable text-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 id="external-ca-issue-form-heading" className="text-title font-semibold">
                {t("caHierarchy.externalIssue.formHeading")}
              </h3>
              {selected?.issuance_path && <p className="mt-1 break-all font-mono text-xs text-muted-foreground">{selected.issuance_path}</p>}
            </div>
            <Button type="button" size="sm" onClick={onIssue} disabled={busy || !ready}>
              <FileKey2 className={busy ? "h-4 w-4 animate-spin" : "h-4 w-4"} aria-hidden="true" />
              {t("caHierarchy.externalIssue.submit")}
            </Button>
          </div>
          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <LabeledSelect
              id="external-ca-issue-ca"
              label={t("caHierarchy.externalIssue.caLabel")}
              value={form.caID}
              onChange={(value) => onChange({ caID: value })}
            >
              <option value="">{t("caHierarchy.externalIssue.caPlaceholder")}</option>
              {externalCAs.map((item) => (
                <option key={item.id} value={item.source_id}>
                  {item.name} ({item.type}, {item.status})
                </option>
              ))}
            </LabeledSelect>
            <LabeledInput
              id="external-ca-common-name"
              label={t("caHierarchy.externalIssue.commonNameLabel")}
              value={form.commonName}
              required
              onChange={(value) => onChange({ commonName: value })}
            />
            <LabeledInput
              id="external-ca-dns-names"
              label={t("caHierarchy.externalIssue.dnsNamesLabel")}
              value={form.dnsNames}
              required
              onChange={(value) => onChange({ dnsNames: value })}
              placeholder={t("caHierarchy.externalIssue.dnsNamesPlaceholder")}
            />
            <LabeledInput
              id="external-ca-profile-name"
              label={t("caHierarchy.externalIssue.profileLabel")}
              value={form.profileName}
              onChange={(value) => onChange({ profileName: value })}
              placeholder={t("caHierarchy.externalIssue.profilePlaceholder")}
            />
            <LabeledInput
              id="external-ca-ttl-days"
              label={t("caHierarchy.externalIssue.ttlLabel")}
              value={form.ttlDays}
              type="number"
              onChange={(value) => onChange({ ttlDays: value })}
            />
            <LabeledTextarea
              id="external-ca-csr-pem"
              label={t("caHierarchy.externalIssue.csrLabel")}
              value={form.csrPEM}
              required
              rows={5}
              onChange={(value) => onChange({ csrPEM: value })}
              placeholder={t("caHierarchy.externalIssue.csrPlaceholder")}
            />
          </div>
          {result && (
            <section aria-labelledby="external-ca-issue-status-heading" className="mt-4 rounded-control border border-border p-3" role="status">
              <h4 id="external-ca-issue-status-heading" className="text-sm font-semibold">
                {t("caHierarchy.externalIssue.statusHeading")}
              </h4>
              <dl className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <KeyValue
                  label={t("caHierarchy.externalIssue.stateLabel")}
                  value={
                    result.state === "outbox-pending"
                      ? t("caHierarchy.externalIssue.state.outboxPending")
                      : t("caHierarchy.externalIssue.state.externalCAIssued")
                  }
                />
                <KeyValue label={t("caHierarchy.externalIssue.caLabel")} value={result.caID} mono />
                <KeyValue label={t("caHierarchy.externalIssue.pathLabel")} value={result.path} mono />
                {result.certificate && <KeyValue label={t("caHierarchy.externalIssue.serialLabel")} value={result.certificate.serial || "-"} mono />}
                {result.certificate && <KeyValue label={t("caHierarchy.externalIssue.issuerLabel")} value={result.certificate.issuer || "-"} />}
                {result.certificate && <KeyValue label={t("caHierarchy.externalIssue.notAfterLabel")} value={result.certificate.not_after || "-"} />}
              </dl>
            </section>
          )}
        </section>
      )}
    </section>
  );
}

function CARotationPanel({
  busy,
  error,
  inventory,
  predecessorID,
  reason,
  result,
  successorID,
  onActivate,
  onPredecessorChange,
  onReasonChange,
  onSuccessorChange,
}: {
  busy: boolean;
  error: string | null;
  inventory: CADiscovery | null;
  predecessorID: string;
  reason: string;
  result: CAAuthorityRotation | null;
  successorID: string;
  onActivate: () => void;
  onPredecessorChange: (value: string) => void;
  onReasonChange: (value: string) => void;
  onSuccessorChange: (value: string) => void;
}) {
  const authorities = (inventory?.items ?? []).filter((item) => item.source === "ca_hierarchy" && item.managed && item.issuance_path);
  const ready = predecessorID.trim() !== "" && successorID.trim() !== "" && predecessorID.trim() !== successorID.trim();

  return (
    <section aria-labelledby="ca-rotation-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex items-start gap-3">
        <RefreshCw className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div>
          <h2 id="ca-rotation-heading" className="text-title font-semibold">
            {translateNow("source.ca.rotation.27b00eaa0b")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{translateNow("source.activate.an.existing.signer.backed.success.ba9399274b")}</p>
        </div>
      </div>
      {error && <ErrorState title={translateNow("source.ca.rotation.failed.e781fb6f5f")}>{error}</ErrorState>}
      <section aria-labelledby="ca-rotation-form-heading" className="ui-panel p-comfortable text-sm">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 id="ca-rotation-form-heading" className="text-title font-semibold">
              {translateNow("source.successor.activation.2c89a6285d")}
            </h3>
            {result && <p className="mt-1 font-mono text-xs">{result.issue_path}</p>}
          </div>
          <Button type="button" size="sm" onClick={onActivate} disabled={busy || !ready}>
            <RefreshCw className={busy ? "h-4 w-4 animate-spin" : "h-4 w-4"} aria-hidden="true" />
            {translateNow("source.activate.ca.rotation.a7d096d68f")}
          </Button>
        </div>
        <div className="mt-4 grid gap-4 lg:grid-cols-3">
          <LabeledSelect id="ca-rotation-predecessor" label="Predecessor CA" value={predecessorID} onChange={onPredecessorChange}>
            <option value="">{translateNow("source.select.predecessor.ec02008346")}</option>
            {authorities.map((item) => (
              <option key={item.id} value={item.source_id}>
                {item.name} ({item.status})
              </option>
            ))}
          </LabeledSelect>
          <LabeledSelect id="ca-rotation-successor" label="Successor CA" value={successorID} onChange={onSuccessorChange}>
            <option value="">{translateNow("source.select.successor.ea343d0bff")}</option>
            {authorities.map((item) => (
              <option key={item.id} value={item.source_id}>
                {item.name} ({item.status})
              </option>
            ))}
          </LabeledSelect>
          <LabeledInput id="ca-rotation-reason" label="Rotation reason" value={reason} onChange={onReasonChange} />
        </div>
        {authorities.length < 2 && (
          <p className="mt-3 text-sm text-muted-foreground">{translateNow("source.create.a.signer.backed.successor.before.ac.c0163adb05")}</p>
        )}
        {result && (
          <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <KeyValue label="Predecessor" value={`${result.predecessor.common_name} (${result.predecessor.status})`} />
            <KeyValue label="Successor" value={`${result.successor.common_name} (${result.successor.status})`} />
            <KeyValue label="Stable issue URL" value={result.issue_path} mono />
            <KeyValue label="Active issue URL" value={result.active_issue_path} mono />
          </dl>
        )}
      </section>
    </section>
  );
}

function SummaryPill({ label, value }: { label: string; value: number }) {
  return (
    <div className="border-s border-border ps-3">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-base font-semibold">{value}</dd>
    </div>
  );
}

function caDiscoverySourceLabel(source: string, t: ReturnType<typeof useTranslation>["t"]) {
  switch (source) {
    case "external_ca_registry":
      return t("caHierarchy.discovery.sourceExternal");
    case "ca_hierarchy":
      return t("caHierarchy.discovery.sourceHierarchy");
    default:
      return source;
  }
}

// offlinePossessionCommands spells out, for a server-issued ceremony ID, the
// OpenSSL commands an ECDSA or RSA offline root's custodians run where the
// key lives (eMudhra, Part 4). Anything that is not a UUID gets no commands,
// so the console never prints a shell line built from arbitrary input.
function offlinePossessionCommands(ceremonyID: string): string | null {
  const id = ceremonyID.trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    return null;
  }
  return [
    `printf 'trstctl offline root proof of possession v1\\000%s' '${id}' > possession-message.bin`,
    "openssl dgst -sha256 -sign root-key.pem -out possession.sig possession-message.bin",
    "openssl base64 -A -in possession.sig",
  ].join("\n");
}

function OfflineRootWorkflow({
  ceremony,
  busy,
  error,
  intermediate,
  intermediateCeremonyID,
  intermediateForm,
  offlineCSR,
  onCreateCSR,
  onImportIntermediate,
  onImportRoot,
  onIntermediateCeremonyIDChange,
  onIntermediateFormChange,
  onRootCeremonyIDChange,
  onRootFormChange,
  onRootPossessionSignatureChange,
  onStartIntermediateCeremony,
  onStartRootCeremony,
  root,
  rootCeremonyID,
  rootForm,
  rootPossessionSignature,
}: {
  ceremony: CAKeyCeremony | null;
  busy: boolean;
  error: string | null;
  intermediate: CAAuthority | null;
  intermediateCeremonyID: string;
  intermediateForm: OfflineIntermediateForm;
  offlineCSR: CAIntermediateCSR | null;
  root: CAAuthority | null;
  rootCeremonyID: string;
  rootForm: OfflineCAForm;
  rootPossessionSignature: string;
  onCreateCSR: () => void;
  onImportIntermediate: () => void;
  onImportRoot: () => void;
  onIntermediateCeremonyIDChange: (value: string) => void;
  onIntermediateFormChange: (patch: Partial<OfflineIntermediateForm>) => void;
  onRootCeremonyIDChange: (value: string) => void;
  onRootFormChange: (patch: Partial<OfflineCAForm>) => void;
  onRootPossessionSignatureChange: (value: string) => void;
  onStartIntermediateCeremony: () => void;
  onStartRootCeremony: () => void;
}) {
  const { t } = useTranslation();
  const rootReady = rootForm.certificatePEM.trim() !== "" && rootForm.commonName.trim() !== "";
  const rootImportReady = rootReady && rootCeremonyID.trim() !== "";
  const parentID = intermediateForm.parentID.trim();
  const intermediateReady = parentID !== "" && intermediateForm.commonName.trim() !== "";
  const csrReady = intermediateReady && intermediateCeremonyID.trim() !== "";
  const importIntermediateReady = csrReady && intermediateForm.certificatePEM.trim() !== "";

  return (
    <section aria-labelledby="offline-root-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex items-start gap-3">
        <FileKey2 className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div>
          <h2 id="offline-root-heading" className="text-title font-semibold">
            {t("caHierarchy.offline.heading")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("caHierarchy.offline.description")}</p>
        </div>
      </div>
      {error && <ErrorState title={t("caHierarchy.offline.errorTitle")}>{error}</ErrorState>}
      <div className="grid gap-4 xl:grid-cols-2">
        <section aria-labelledby="offline-root-import-heading" className="ui-panel p-comfortable text-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 id="offline-root-import-heading" className="text-title font-semibold">
                {t("caHierarchy.offline.rootImport")}
              </h3>
              {root && <p className="mt-1 font-mono text-xs">{root.id}</p>}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" size="sm" variant="outline" onClick={onStartRootCeremony} disabled={busy || !rootReady}>
                {t("caHierarchy.offline.startRootCeremony")}
              </Button>
              <Button type="button" size="sm" onClick={onImportRoot} disabled={busy || !rootImportReady}>
                {t("caHierarchy.offline.importRoot")}
              </Button>
            </div>
          </div>
          <div className="mt-4 grid gap-4">
            <OfflineSpecFields
              commonNameId="offline-root-common-name"
              dnsDomainsId="offline-root-dns-domains"
              maxPathLenId="offline-root-max-path-len"
              ttlDaysId="offline-root-ttl-days"
              form={rootForm}
              onChange={onRootFormChange}
            />
            <div className="grid gap-2">
              <label className="text-sm font-medium" htmlFor="offline-root-cert">
                {t("caHierarchy.offline.rootCertPEM")}
              </label>
              <textarea
                id="offline-root-cert"
                rows={5}
                value={rootForm.certificatePEM}
                onChange={(event) => onRootFormChange({ certificatePEM: event.target.value })}
                className="min-h-32 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs outline-hidden transition-colors placeholder:text-muted-foreground focus:border-focus focus:ring-2 focus:ring-focus/20"
                placeholder={t("caHierarchy.offline.placeholderCertificate")}
              />
            </div>
            <LabeledInput
              id="offline-root-ceremony-id"
              label={t("caHierarchy.offline.rootCeremonyID")}
              value={rootCeremonyID}
              onChange={onRootCeremonyIDChange}
              placeholder={t("caHierarchy.offline.placeholderCeremonyID")}
            />
            <CeremonyApprovalStep ceremony={ceremony} ceremonyID={rootCeremonyID} />
            <div className="grid gap-2">
              <label className="text-sm font-medium" htmlFor="offline-root-possession">
                {t("caHierarchy.offline.possessionSignature")}
              </label>
              <textarea
                id="offline-root-possession"
                rows={3}
                value={rootPossessionSignature}
                onChange={(event) => onRootPossessionSignatureChange(event.target.value)}
                aria-describedby="offline-root-possession-help"
                className="min-h-20 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs outline-hidden transition-colors placeholder:text-muted-foreground focus:border-focus focus:ring-2 focus:ring-focus/30"
              />
              <p id="offline-root-possession-help" className="text-xs text-muted-foreground">
                {t("caHierarchy.offline.possessionSignatureHelp")}
              </p>
              {offlinePossessionCommands(rootCeremonyID) && (
                <div className="grid gap-1">
                  <p className="text-xs text-muted-foreground">{t("caHierarchy.offline.possessionCommands")}</p>
                  <pre className="overflow-x-auto rounded-control border border-border bg-muted/40 p-2 font-mono text-xs">
                    {offlinePossessionCommands(rootCeremonyID)}
                  </pre>
                </div>
              )}
            </div>
            {root && (
              <dl className="grid gap-3 sm:grid-cols-2">
                <KeyValue label={t("caHierarchy.offline.commonName")} value={root.common_name} />
                <KeyValue label={t("caHierarchy.offline.signerHandle")} value={root.signer_handle || t("caHierarchy.offline.signerOffline")} mono />
                {root.possession_proof && (
                  <KeyValue
                    label={t("caHierarchy.offline.possessionProof")}
                    value={
                      root.possession_proof === "offline_signature"
                        ? t("caHierarchy.offline.possessionOfflineSignature")
                        : t("caHierarchy.offline.possessionNotProven")
                    }
                  />
                )}
              </dl>
            )}
          </div>
        </section>

        <section aria-labelledby="offline-intermediate-heading" className="ui-panel p-comfortable text-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 id="offline-intermediate-heading" className="text-title font-semibold">
                {t("caHierarchy.offline.intermediate")}
              </h3>
              {intermediate && <p className="mt-1 font-mono text-xs">{intermediate.id}</p>}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" size="sm" variant="outline" onClick={onStartIntermediateCeremony} disabled={busy || !intermediateReady}>
                {t("caHierarchy.offline.startIntermediateCeremony")}
              </Button>
              <Button type="button" size="sm" variant="outline" onClick={onCreateCSR} disabled={busy || !csrReady}>
                {t("caHierarchy.offline.generateCSR")}
              </Button>
              <Button type="button" size="sm" onClick={onImportIntermediate} disabled={busy || !importIntermediateReady}>
                {t("caHierarchy.offline.importIntermediate")}
              </Button>
            </div>
          </div>
          <div className="mt-4 grid gap-4">
            <LabeledInput
              id="offline-parent-authority-id"
              label={t("caHierarchy.offline.parentAuthorityID")}
              value={intermediateForm.parentID}
              onChange={(value) => onIntermediateFormChange({ parentID: value })}
              placeholder={t("caHierarchy.offline.placeholderAuthorityID")}
            />
            <OfflineSpecFields
              commonNameId="offline-intermediate-common-name"
              dnsDomainsId="offline-intermediate-dns-domains"
              maxPathLenId="offline-intermediate-max-path-len"
              ttlDaysId="offline-intermediate-ttl-days"
              form={intermediateForm}
              onChange={onIntermediateFormChange}
            />
            <LabeledInput
              id="offline-intermediate-ceremony-id"
              label={t("caHierarchy.offline.intermediateCeremonyID")}
              value={intermediateCeremonyID}
              onChange={onIntermediateCeremonyIDChange}
              placeholder={t("caHierarchy.offline.placeholderCeremonyID")}
            />
            <CeremonyApprovalStep ceremony={ceremony} ceremonyID={intermediateCeremonyID} />
            {offlineCSR && (
              <div className="grid gap-2">
                <label className="text-sm font-medium" htmlFor="offline-intermediate-csr">
                  {t("caHierarchy.offline.signerCSRPEM")}
                </label>
                <textarea
                  id="offline-intermediate-csr"
                  readOnly
                  rows={5}
                  value={offlineCSR.csr_pem}
                  className="min-h-32 rounded-control border border-border bg-muted/40 px-3 py-2 font-mono text-xs outline-hidden"
                />
              </div>
            )}
            <div className="grid gap-2">
              <label className="text-sm font-medium" htmlFor="offline-intermediate-cert">
                {t("caHierarchy.offline.signedIntermediatePEM")}
              </label>
              <textarea
                id="offline-intermediate-cert"
                rows={5}
                value={intermediateForm.certificatePEM}
                onChange={(event) => onIntermediateFormChange({ certificatePEM: event.target.value })}
                className="min-h-32 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs outline-hidden transition-colors placeholder:text-muted-foreground focus:border-focus focus:ring-2 focus:ring-focus/20"
                placeholder={t("caHierarchy.offline.placeholderCertificate")}
              />
            </div>
            {intermediate && (
              <dl className="grid gap-3 sm:grid-cols-2">
                <KeyValue label={t("caHierarchy.offline.commonName")} value={intermediate.common_name} />
                <KeyValue label={t("caHierarchy.offline.signerHandle")} value={intermediate.signer_handle || "-"} mono />
              </dl>
            )}
          </div>
        </section>
      </div>
    </section>
  );
}

function ServedAuthoritiesPanel({
  authorities,
  error,
  loading,
  onShowDetail,
}: {
  authorities: CAAuthority[];
  error: string | null;
  loading: boolean;
  onShowDetail: (authority: CAAuthority) => void;
}) {
  const columns = useMemo<Array<DataGridColumn<CAAuthority>>>(
    () => [
      {
        id: "common_name",
        header: "Common name",
        sortable: true,
        cell: (authority) => <span className="font-medium">{authority.common_name}</span>,
      },
      { id: "kind", header: "Kind", cell: (authority) => authority.kind },
      { id: "status", header: "Status", cell: (authority) => <StatusBadge vocabulary="certificate" value={authority.status} /> },
      // H5: the band, not the raw date. A root 30 months out reads as fine
      // against a leaf yardstick and is already late against its own.
      { id: "horizon", header: translateNow("source.expiry.horizon.191bec0761"), cell: (authority) => <CAHorizonBadge authority={authority} /> },
      { id: "renew_by", header: translateNow("source.renew.or.re.key.by.00be37d4f2"), cell: (authority) => <CAHorizonRenewBy authority={authority} /> },
      {
        id: "move",
        header: translateNow("move.column"),
        cell: (authority) => (
          <Link className="text-link underline" to={moveCertificatesPath({ authority_id: authority.id })} onClick={(event) => event.stopPropagation()}>
            {translateNow("move.fromAuthority", { name: authority.common_name })}
          </Link>
        ),
      },
    ],
    [],
  );

  const { t } = useTranslation();

  return (
    <section aria-labelledby="served-authorities-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex items-start gap-3">
        <ShieldCheck className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div>
          <h2 id="served-authorities-heading" className="text-title font-semibold">
            {t("parity.servedAuthorities_52df47")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("parity.signerBackedRootsAndIntermediatesThis_957f38")}</p>
        </div>
      </div>
      <DataGrid
        ariaLabel="Served CA authorities"
        rows={authorities}
        columns={columns}
        getRowId={(authority) => authority.id}
        state={loading ? "loading" : error ? "error" : authorities.length === 0 ? "empty" : "ready"}
        stateTitle={error ? "Served authorities unavailable" : "No served authorities yet"}
        stateMessage={error ?? "Create a root CA from a quorum-approved ceremony to serve issuance from this control plane."}
        onRowOpen={onShowDetail}
        rowActionLabel={() => "Details"}
      />
      {/* S-C12: parent_id was an opaque uuid in a detail field, so "what signs
          what" had to be reconstructed by eye. The served list already
          carries the whole tree — render it as one. */}
      {!loading && !error && authorities.length > 0 ? (
        <div className="grid gap-2">
          <h3 className="text-sm font-medium text-muted-foreground">{translateNow("ca.lineage.heading")}</h3>
          <CALineageTree authorities={authorities} />
        </div>
      ) : null}
    </section>
  );
}

function CreateAuthorityDialog({
  kind,
  initialCeremonyID,
  onClose,
  onCreated,
  intermediateCeremonies,
  onStartCeremony,
  parents,
  parentsLoading,
}: {
  kind: "root" | "intermediate";
  /** The ceremony the person started from this dialog, so that its ID is already filled in. */
  initialCeremonyID: string;
  /** Ceremonies for an intermediate, by the parent that they were made for. */
  intermediateCeremonies: { id: string; parentID: string }[];
  parents: CAAuthority[];
  parentsLoading: boolean;
  onClose: () => void;
  onCreated: (authority: CAAuthority) => void;
  /** Starts a ceremony for this spec (and parent, for an intermediate); the page shows it for approval. */
  onStartCeremony: (spec: NonNullable<CACeremonyStartRequest["spec"]>, parentID: string) => void;
}) {
  const { t } = useTranslation();
  const isRoot = kind === "root";
  const [ceremonyID, setCeremonyID] = useState(initialCeremonyID);
  // The ceremony may become known after the dialog opened, and what the person typed stays.
  useEffect(() => setCeremonyID((typed) => typed || initialCeremonyID), [initialCeremonyID]);
  const [parentID, setParentID] = useState("");
  // The ceremony of the chosen parent fills in unless the person typed one.
  const ceremonyOfParent = isRoot ? undefined : intermediateCeremonies.find((item) => item.parentID === parentID)?.id;
  useEffect(() => setCeremonyID((typed) => typed || (ceremonyOfParent ?? "")), [ceremonyOfParent]);
  const draft = useAuthorityDraft((isRoot ? rootCeremonyRequest.spec : managedIntermediateDefaultSpec)!);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ceremonyInputRef = useRef<HTMLInputElement>(null);
  const titleId = "create-authority-heading";

  function startCeremony() {
    const spec = draft.spec();
    if (typeof spec === "string") {
      setError(spec);
      return;
    }
    if (!isRoot && parentID === "") {
      setError(t("caHierarchy.createDialog.chooseParentFirst"));
      return;
    }
    onStartCeremony(spec, parentID);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const spec = draft.spec();
    if (typeof spec === "string") {
      setError(spec);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const created = isRoot
        ? await api.createRootCA({ ceremony_id: ceremonyID.trim(), spec })
        : await api.createIntermediateCA({ ceremony_id: ceremonyID.trim(), parent_id: parentID, spec });
      onCreated(created);
    } catch (err) {
      setError(errorText(err, isRoot ? "Could not create root CA" : "Could not create intermediate CA"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      titleId={titleId}
      initialFocusRef={ceremonyInputRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="text-title font-semibold">
            {isRoot ? t("parity.createRootCa_94fb33") : t("parity.createIntermediateCa_829ab7")}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            {isRoot
              ? translateNow("source.mints.a.signer.backed.root.from.a.quorum.a.592ee04526")
              : translateNow("source.mints.a.signer.backed.intermediate.chained.5b33f94914")}
          </p>
        </div>
        <Button type="button" variant="ghost" size="icon" onClick={onClose} aria-label={t("parity.closeCreateCaForm_e01a8e")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>
      <form className="grid gap-4 p-5" onSubmit={(event) => void submit(event)}>
        {error && (
          <ErrorState
            title={isRoot ? translateNow("source.root.ca.create.failed.6cab086b1e") : translateNow("source.intermediate.ca.create.failed.508df7468d")}
          >
            {error}
          </ErrorState>
        )}
        <label className="grid gap-1 text-body font-medium">
          {t("parity.ceremonyId_6f8ee6")}
          <input
            ref={ceremonyInputRef}
            required
            value={ceremonyID}
            onChange={(event) => setCeremonyID(event.target.value)}
            className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
          />
          <span className="text-caption font-normal text-muted-foreground">{t("parity.quorumApprovedCeremonyId_df8e12")}</span>
          <span className="text-caption font-normal text-muted-foreground">
            {t(isRoot ? "caHierarchy.createDialog.noCeremony" : "caHierarchy.createDialog.noCeremonyIntermediate")}{" "}
            <button type="button" className="text-brand-accent underline" onClick={startCeremony}>
              {t("caHierarchy.createDialog.startCeremony")}
            </button>
          </span>
        </label>
        {!isRoot && (
          <>
            <label className="grid gap-1 text-body font-medium">
              {t("parity.parentAuthority_d9bb89")}
              <select
                required
                value={parentID}
                onChange={(event) => setParentID(event.target.value)}
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
              >
                <option value="">{t("parity.selectParentAuthority_76a0a6")}</option>
                {parents.map((parent) => (
                  <option key={parent.id} value={parent.id}>
                    {parent.common_name} ({parent.kind}, {parent.status})
                  </option>
                ))}
              </select>
            </label>
            {parents.length === 0 ? (
              <p className="text-caption text-muted-foreground">
                {t(parentsLoading ? "caHierarchy.managedIntermediate.loadingParents" : "caHierarchy.managedIntermediate.noParents")}
              </p>
            ) : null}
          </>
        )}
        <AuthorityFields draft={draft} />
        <footer className="flex justify-end gap-2 border-t border-border pt-4">
          <Button type="button" variant="outline" onClick={onClose}>
            {translateNow("source.cancel.19766ed6cc")}
          </Button>
          <Button type="submit" disabled={busy || ceremonyID.trim() === "" || (!isRoot && parentID === "")}>
            {isRoot ? t("parity.createRootCa_94fb33") : t("parity.createIntermediateCa_829ab7")}
          </Button>
        </footer>
      </form>
    </Dialog>
  );
}

function IssueLeafDialog({ authority, onClose }: { authority: CAAuthority; onClose: () => void }) {
  const { t } = useTranslation();
  const [csrPEM, setCSRPEM] = useState("");
  const [ttlSeconds, setTTLSeconds] = useState("2592000");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CAIssuedLeaf | null>(null);
  const [profileName, setProfileName] = useState("");
  const [verdict, setVerdict] = useState<{ evaluation: CALeafEvaluation; input: string; profile: string; at: number } | null>(null);
  const canIssue = useCan("certs:issue");
  const profiles = useApiQuery(["profiles"], () => api.profiles(), { retry: false });
  const csrRef = useRef<HTMLTextAreaElement>(null);
  const titleId = "issue-leaf-heading";

  function request(): CAIssueLeafRequest | null {
    const csr = csrPEM.trim();
    if (!csr.includes("BEGIN CERTIFICATE REQUEST")) {
      setError("CSR PEM must contain a BEGIN CERTIFICATE REQUEST block.");
      return null;
    }
    const ttl = Number(ttlSeconds.trim());
    if (!Number.isSafeInteger(ttl) || ttl <= 0 || ttl > 9_223_372_036) {
      setError(t("caHierarchy.issueLeaf.invalidTTL"));
      return null;
    }
    return { csr_pem: csr, ttl_seconds: ttl, ...(profileName ? { profile_name: profileName } : {}) };
  }

  async function readCSRFile(file?: File) {
    if (!file) return;
    if (file.size > 64 * 1024) {
      setError(t("caHierarchy.issueLeaf.fileTooLarge"));
      return;
    }
    setError(null);
    setCSRPEM(await file.text());
  }

  async function check() {
    const input = request();
    if (!input) return;
    setBusy(true);
    setError(null);
    try {
      setVerdict({ evaluation: await api.evaluateLeafFromCA(authority.id, input), input: JSON.stringify(input), profile: profileName, at: Date.now() });
    } catch (err) {
      setVerdict(null);
      setError(errorText(err, t("caHierarchy.issueLeaf.checkFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const input = request();
    if (!input) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await api.issueLeafFromCA(authority.id, input));
    } catch (err) {
      setError(errorText(err, "Could not issue leaf certificate"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      titleId={titleId}
      initialFocusRef={csrRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="truncate text-title font-semibold">
            {translateNow("source.issue.leaf.from.47e7b2541d")} {authority.common_name}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">The CA key never leaves the signer; the CSR public key is certified as a leaf.</p>
        </div>
        <Button type="button" variant="ghost" size="icon" onClick={onClose} aria-label={t("parity.closeIssueLeafForm_2c9eeb")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>
      {result ? (
        <div className="grid gap-4 p-5">
          <IssuedCertificateResult certificatePEM={result.certificate_pem} notAfter={result.not_after} serial={result.serial} />
          <footer className="flex justify-end border-t border-border pt-4">
            <Button type="button" onClick={onClose}>
              {translateNow("source.close.7d9eb7acb1")}
            </Button>
          </footer>
        </div>
      ) : (
        <form className="grid gap-4 p-5" onSubmit={(event) => void submit(event)}>
          {error && <ErrorState title={t("parity.leafIssuanceFailed_235d03")}>{error}</ErrorState>}
          {!canIssue && <p className="rounded-control border border-border bg-muted/40 p-3 text-sm">{t("caHierarchy.issueLeaf.needsPermission")}</p>}
          <label className="grid gap-1 text-body font-medium">
            {t("parity.csrPem_c5931f")}
            <textarea
              ref={csrRef}
              required
              rows={6}
              value={csrPEM}
              onChange={(event) => setCSRPEM(event.target.value)}
              placeholder={translateNow("source.begin.certificate.request.929bb0afef")}
              className="min-h-24 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="grid gap-1 text-body font-medium">
            {t("caHierarchy.issueLeaf.file")}
            <Input type="file" accept=".csr,.pem,.req,.txt" className="font-normal" onChange={(event) => void readCSRFile(event.target.files?.[0])} />
          </label>
          {(profiles.data?.length ?? 0) > 0 && (
            <label className="grid gap-1 text-body font-medium">
              {t("caHierarchy.issueLeaf.profile")}
              <Select value={profileName} onChange={(event) => setProfileName(event.target.value)} className="font-normal">
                <option value="">{t("caHierarchy.issueLeaf.noProfile")}</option>
                {(profiles.data ?? []).map((profile) => (
                  <option key={profile.id} value={profile.name}>
                    {profile.name}
                  </option>
                ))}
              </Select>
            </label>
          )}
          <label className="grid gap-1 text-body font-medium">
            {t("caHierarchy.issueLeaf.ttlSeconds")}
            <input
              type="number"
              required
              min={1}
              max={9_223_372_036}
              step={1}
              value={ttlSeconds}
              onChange={(event) => setTTLSeconds(event.target.value)}
              className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
            />
          </label>
          {verdict && (
            <LeafVerdict
              authority={authority}
              verdict={verdict}
              current={
                verdict.input ===
                JSON.stringify({ csr_pem: csrPEM.trim(), ttl_seconds: Number(ttlSeconds.trim()), ...(profileName ? { profile_name: profileName } : {}) })
              }
            />
          )}
          <footer className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
            <Button type="button" variant="ghost" onClick={onClose}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
            <Button type="button" variant="outline" disabled={busy || !canIssue || csrPEM.trim() === ""} onClick={() => void check()}>
              {t("caHierarchy.issueLeaf.check")}
            </Button>
            <Button type="submit" disabled={busy || !canIssue || csrPEM.trim() === ""}>
              {t("parity.issueLeafCertificate_bddf5d")}
            </Button>
          </footer>
        </form>
      )}
    </Dialog>
  );
}

function LeafVerdict({
  authority,
  verdict,
  current,
}: {
  authority: CAAuthority;
  verdict: { evaluation: CALeafEvaluation; profile: string; at: number };
  current: boolean;
}) {
  const { t, formatDateTime } = useTranslation();
  const { evaluation } = verdict;
  const seconds = evaluation.effective_ttl_seconds ?? 0;
  return (
    <div role="status" className="grid gap-1 rounded-control border border-border p-3 text-sm" data-testid="leaf-verdict">
      {evaluation.allowed ? (
        <>
          <p className="font-medium">{t("caHierarchy.issueLeaf.wouldIssue", { ca: authority.common_name })}</p>
          <dl className="grid gap-1 text-muted-foreground sm:grid-cols-2">
            <div>
              <dt className="text-caption">{t("caHierarchy.issueLeaf.wouldLifetime")}</dt>
              <dd className="text-foreground">{t("caHierarchy.issueLeaf.wouldLifetimeValue", { days: Math.round((seconds / 86400) * 10) / 10 })}</dd>
            </div>
            <div>
              <dt className="text-caption">{t("caHierarchy.issueLeaf.wouldEnd")}</dt>
              <dd className="text-foreground">{formatDateTime(new Date(verdict.at + seconds * 1000).toISOString())}</dd>
            </div>
            <div>
              <dt className="text-caption">{t("caHierarchy.issueLeaf.profile")}</dt>
              <dd className="text-foreground">{verdict.profile || t("caHierarchy.issueLeaf.noProfile")}</dd>
            </div>
          </dl>
        </>
      ) : (
        <>
          <p className="font-medium text-risk-critical">{t("caHierarchy.issueLeaf.wouldRefuse", { ca: authority.common_name })}</p>
          <p>{evaluation.reason || t("caHierarchy.issueLeaf.noReason")}</p>
        </>
      )}
      <p className="text-caption text-muted-foreground">{current ? t("caHierarchy.issueLeaf.nothingIssued") : t("caHierarchy.issueLeaf.outdated")}</p>
    </div>
  );
}

function SignIntermediateCSRDialog({ authority, onClose }: { authority: CAAuthority; onClose: () => void }) {
  const { t } = useTranslation();
  const ceremonyApprovals = CEREMONY_SERVER_FLOOR;
  const [ceremonyID, setCeremonyID] = useState("");
  const [csrPEM, setCSRPEM] = useState("");
  const [specJSON, setSpecJSON] = useState(() =>
    JSON.stringify({ common_name: "Issuing Intermediate CA", max_path_len: 0, ttl_seconds: 86400, signature_algorithm: "ECDSA-P256" }, null, 2),
  );
  const [review, setReview] = useState<{ input: string; request: CACeremonyStartRequest; preview: CACeremonyPlanPreview } | null>(null);
  const [ceremony, setCeremony] = useState<CAKeyCeremony | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CAIssuedIntermediate | null>(null);
  const csrInputRef = useRef<HTMLTextAreaElement>(null);
  const titleId = "sign-intermediate-csr-heading";
  const reviewedInput = JSON.stringify({ csr_pem: csrPEM.trim(), spec_json: specJSON.trim() });
  const reviewCurrent = review !== null && review.input === reviewedInput && review.preview.ready;
  const approved = ceremony?.id === ceremonyID.trim() && ceremony.status === "pending" && ceremony.approvals >= ceremony.threshold;

  async function reviewPlan() {
    const csr = csrPEM.trim();
    if (!csr.includes("BEGIN CERTIFICATE REQUEST")) {
      setError(t("ca.externalCSR.invalidCSR"));
      return;
    }
    const spec = parseSpecJSON(specJSON);
    if (typeof spec === "string") {
      setError(spec);
      return;
    }
    const request: CACeremonyStartRequest = { operation: "issue_intermediate_csr", parent_id: authority.id, csr_pem: csr, spec, threshold: ceremonyApprovals };
    setBusy(true);
    setError(null);
    try {
      const preview = await api.previewCACeremony(request);
      setReview({ input: reviewedInput, request, preview });
      if (!preview.ready) setError(t("ca.externalCSR.previewBlocked"));
    } catch (err) {
      setError(errorText(err, t("ca.externalCSR.previewFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function openCeremony() {
    if (!reviewCurrent || !review) return;
    setBusy(true);
    setError(null);
    try {
      const opened = await api.createCACeremony(review.request);
      setCeremony(opened);
      setCeremonyID(opened.id);
    } catch (err) {
      setError(errorText(err, t("ca.externalCSR.openFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function refreshCeremony() {
    if (!ceremonyID.trim()) return;
    setBusy(true);
    setError(null);
    try {
      setCeremony(await api.caCeremony(ceremonyID.trim()));
    } catch (err) {
      setError(errorText(err, t("ca.externalCSR.refreshFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!reviewCurrent || !approved) {
      setError(t("ca.externalCSR.approvalRequired"));
      return;
    }
    const csr = csrPEM.trim();
    if (!csr.includes("BEGIN CERTIFICATE REQUEST")) {
      setError("CSR PEM must contain a BEGIN CERTIFICATE REQUEST block.");
      return;
    }
    const spec = parseSpecJSON(specJSON);
    if (typeof spec === "string") {
      setError(spec);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setResult(await api.signIntermediateCSR(authority.id, { ceremony_id: ceremonyID.trim(), csr_pem: csr, spec }));
    } catch (err) {
      setError(errorText(err, "Could not sign intermediate CSR"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      titleId={titleId}
      initialFocusRef={csrInputRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="truncate text-title font-semibold">
            {translateNow("source.sign.intermediate.csr.with.64b849b64d")} {authority.common_name}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("parity.certifiesAnExternallyHeldIntermediateKey_d95cc4")}</p>
        </div>
        <Button type="button" variant="ghost" size="icon" onClick={onClose} aria-label={t("parity.closeSignIntermediateCsrForm_162507")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>
      {result ? (
        <div className="grid gap-4 p-5">
          <IssuedCertificateResult certificatePEM={result.certificate_pem} notAfter={result.not_after} serial={result.serial} />
          <footer className="flex justify-end border-t border-border pt-4">
            <Button type="button" onClick={onClose}>
              {translateNow("source.close.7d9eb7acb1")}
            </Button>
          </footer>
        </div>
      ) : (
        <form className="grid gap-4 p-5" onSubmit={(event) => void submit(event)}>
          {error && <ErrorState title={t("parity.intermediateCsrSigningFailed_636cae")}>{error}</ErrorState>}
          <label className="grid gap-1 text-body font-medium">
            {t("parity.ceremonyId_6f8ee6")}
            <input
              required
              value={ceremonyID}
              onChange={(event) => {
                setCeremonyID(event.target.value);
                setCeremony(null);
              }}
              className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body"
            />
            <span className="text-caption font-normal text-muted-foreground">{t("parity.quorumApprovedCeremonyId_df8e12")}</span>
          </label>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" disabled={busy || !ceremonyID.trim()} onClick={() => void refreshCeremony()}>
              {t("ca.externalCSR.refreshCeremony")}
            </Button>
            {ceremony && (
              <span className="text-caption">
                {ceremony.approvals} {t("ca.externalCSR.of")} {ceremony.threshold} {t("ca.externalCSR.approvals")}
              </span>
            )}
          </div>
          {ceremony && <p className="text-caption text-muted-foreground">{t("ca.externalCSR.distinctCustodians")}</p>}
          <label className="grid gap-1 text-body font-medium">
            {t("parity.csrPem_c5931f")}
            <textarea
              ref={csrInputRef}
              required
              rows={6}
              value={csrPEM}
              onChange={(event) => {
                setCSRPEM(event.target.value);
                setCeremonyID("");
                setCeremony(null);
              }}
              placeholder={translateNow("source.begin.certificate.request.929bb0afef")}
              className="min-h-24 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs"
            />
          </label>
          <label className="grid gap-1 text-body font-medium">
            {t("parity.specJson_e57c5c")}
            <textarea
              required
              rows={5}
              value={specJSON}
              onChange={(event) => {
                setSpecJSON(event.target.value);
                setCeremonyID("");
                setCeremony(null);
              }}
              className="min-h-24 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs"
            />
            <span className="text-caption font-normal text-muted-foreground">{t("parity.theServedContractRequiresASpec_bf854f")}</span>
          </label>
          <div className="grid gap-2 rounded-control border border-border p-3 text-caption">
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" disabled={busy || csrPEM.trim() === ""} onClick={() => void reviewPlan()}>
                {t("ca.externalCSR.reviewCeremony")}
              </Button>
              <Button type="button" disabled={busy || !reviewCurrent || !!ceremonyID.trim()} onClick={() => void openCeremony()}>
                {t("ca.externalCSR.openCeremony")}
              </Button>
            </div>
            {review && (
              <p>
                {t("ca.externalCSR.reviewFingerprint")}: <code className="break-all">{review.preview.request_fingerprint}</code>
                {!reviewCurrent && <span className="ml-2">{t("ca.externalCSR.reviewStale")}</span>}
              </p>
            )}
            <p className="text-muted-foreground">{t("ca.externalCSR.reviewHelp")}</p>
          </div>
          <footer className="flex justify-end gap-2 border-t border-border pt-4">
            <Button type="button" variant="outline" onClick={onClose}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
            <Button type="submit" disabled={busy || !reviewCurrent || !approved}>
              {t("parity.signIntermediateCsr_e1f90b")}
            </Button>
          </footer>
        </form>
      )}
    </Dialog>
  );
}

function AuthorityDetailDialog({
  authority,
  onClose,
  onOpenImports,
  onIssueLeaf,
  onSignCSR,
  onStandingApprovals,
  onSignedIntermediates,
}: {
  authority: CAAuthority;
  onClose: () => void;
  onOpenImports: () => void;
  onIssueLeaf: () => void;
  onSignCSR: () => void;
  onStandingApprovals: () => void;
  onSignedIntermediates: () => void;
}) {
  const { t } = useTranslation();
  const titleId = "authority-detail-heading";
  const offlineRoot = isOfflineRoot(authority);
  return (
    <Dialog
      open
      onClose={onClose}
      titleId={titleId}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="truncate text-title font-semibold">
            {authority.common_name}
          </h2>
          <p className="mt-1 break-all font-mono text-xs text-muted-foreground">{authority.id}</p>
        </div>
        <Button type="button" variant="ghost" size="icon" onClick={onClose} aria-label={t("parity.closeAuthorityDetail_9bee0e")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>
      <div className="grid gap-4 p-5 text-sm">
        <dl className="grid gap-3 sm:grid-cols-2">
          <KeyValue label="Kind" value={authority.kind} />
          <KeyValue label="Status" value={authority.status} />
          <KeyValue label="Serial" value={certificateSerial(authority.serial)} mono />
          <KeyValue label="Not after" value={authority.not_after || "-"} />
          <KeyValue label={translateNow("source.expiry.horizon.191bec0761")} value={<CAHorizonBadge authority={authority} />} />
          <KeyValue label={translateNow("source.renew.or.re.key.by.00be37d4f2")} value={<CAHorizonRenewBy authority={authority} />} />
          <KeyValue label={t("parity.parentAuthority_d9bb89")} value={authority.parent_id || "-"} mono />
          <KeyValue label="Signer handle" value={authority.signer_handle || "-"} mono />
        </dl>
        <CertificatePEMBlock label="Certificate PEM" pem={authority.certificate_pem} />
        <CARolloverDraft authority={authority} />
        <CATrustingHosts authorityID={authority.id} />
        {offlineRoot && <p className="rounded-control border border-border bg-muted/40 p-3 text-sm">{t("caHierarchy.offline.rootReadOnly")}</p>}
        <footer className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          {!offlineRoot && (
            <Link className="mr-auto self-center text-link underline" to={`/ca-compromise?ca=${encodeURIComponent(authority.id)}`}>
              {t("compromise.open")}
            </Link>
          )}
          {offlineRoot ? (
            <Button type="button" onClick={onOpenImports}>
              {t("caHierarchy.offline.createIntermediate")}
            </Button>
          ) : (
            <>
              <Button type="button" variant="outline" onClick={onSignCSR}>
                {t("parity.signIntermediateCsr_cf1361")}
              </Button>
              <Button type="button" variant="outline" onClick={onSignedIntermediates}>
                {t("caHierarchy.signed.openButton")}
              </Button>
              <Button type="button" variant="outline" onClick={onStandingApprovals}>
                {t("caHierarchy.standingApprovals.openButton")}
              </Button>
              <Button type="button" onClick={onIssueLeaf}>
                {t("parity.issueLeaf_f1c3ee")}
              </Button>
            </>
          )}
          <Button type="button" variant="ghost" onClick={onClose}>
            {translateNow("source.close.7d9eb7acb1")}
          </Button>
        </footer>
      </div>
    </Dialog>
  );
}

function IssuedCertificateResult({ certificatePEM, notAfter, serial }: { certificatePEM: string; notAfter: string; serial: string }) {
  return (
    <div role="status" className="grid gap-3 rounded-control border border-border p-3 text-sm">
      <dl className="grid gap-3 sm:grid-cols-2">
        <KeyValue label="Serial" value={certificateSerial(serial)} mono />
        <KeyValue label="Not after" value={notAfter} />
      </dl>
      <CertificatePEMBlock label="Certificate PEM" pem={certificatePEM} />
    </div>
  );
}

function CertificatePEMBlock({ label, pem }: { label: string; pem: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard?.writeText(pem);
    } finally {
      setCopied(true);
    }
  }

  return (
    <div className="grid gap-1">
      <div className="flex items-center justify-between gap-2">
        <span className="text-body font-medium">{label}</span>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => void copy()}
          aria-label={translateNow("source.copy.value1.6dd8303613", { value1: label })}
        >
          <Copy className="h-4 w-4" aria-hidden="true" />
          {copied ? translateNow("source.copied.8d525e5f15") : translateNow("source.copy.e21f935f11")}
        </Button>
      </div>
      <pre className="max-h-48 overflow-auto rounded-control border border-border bg-muted/40 p-3 font-mono text-xs">{pem}</pre>
    </div>
  );
}

function IssuerCatalog({ onConfigure }: { onConfigure: (type: IssuerTypeConfig) => void }) {
  return (
    <section aria-labelledby="issuer-catalog-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-start gap-3">
          <Server className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
          <div>
            <h2 id="issuer-catalog-heading" className="text-title font-semibold">
              {translateNow("source.issuer.catalog.add106b6a5")}
            </h2>
            <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{translateNow("source.available.ca.integrations.and.local.signin.a7967de86e")}</p>
          </div>
        </div>
      </div>
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {issuerTypes.map((type) => (
          <IssuerCatalogCard key={type.id} type={type} onConfigure={onConfigure} />
        ))}
      </div>
    </section>
  );
}

function IssuerCatalogCard({ onConfigure, type }: { type: IssuerTypeConfig; onConfigure: (type: IssuerTypeConfig) => void }) {
  return (
    <article className="ui-panel grid min-h-40 gap-3 p-comfortable">
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-control border border-border bg-muted/40">
            <IssuerIcon icon={type.icon} />
          </span>
          <div className="min-w-0">
            <h3 className="truncate text-sm font-semibold">{type.name}</h3>
            <p className="text-xs text-muted-foreground">
              {type.internal ? translateNow("source.internal.3bed2cb3a3") : translateNow("source.external.3c4623849a")}
            </p>
          </div>
        </div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => onConfigure(type)}
          aria-label={translateNow("source.configure.value1.852b3f111c", { value1: type.name })}
        >
          <Plus className="h-4 w-4" aria-hidden="true" />
          {translateNow("source.configure.6defafa2ca")}
        </Button>
      </div>
      <p className="text-sm text-muted-foreground">{type.description}</p>
      <div className="flex flex-wrap gap-1.5">
        {type.configFields.slice(0, 3).map((field) => (
          <span key={field.key} className="rounded-control border border-border px-2 py-1 text-xs text-muted-foreground">
            {field.label}
          </span>
        ))}
      </div>
    </article>
  );
}

function LabeledTextarea({
  id,
  label,
  onChange,
  placeholder,
  required,
  rows = 4,
  value,
}: {
  id: string;
  label: string;
  value: string;
  rows?: number;
  required?: boolean;
  placeholder?: string;
  onChange: (value: string) => void;
}) {
  return (
    <div className="grid gap-2 lg:col-span-2">
      <label className="text-sm font-medium" htmlFor={id}>
        {label}
      </label>
      <textarea
        id={id}
        required={required}
        rows={rows}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        className="min-h-32 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs outline-hidden transition-colors placeholder:text-muted-foreground focus:border-focus focus:ring-2 focus:ring-focus/20"
      />
    </div>
  );
}

function ProbeBanner({ onDismiss, probe }: { probe: ProbeState; onDismiss: () => void }) {
  const passed = probe.status === "passed";
  const pending = probe.status === "pending";
  const Icon = passed ? CheckCircle2 : pending ? RefreshCw : XCircle;
  return (
    <div className="ui-panel flex items-start justify-between gap-3 p-comfortable text-sm" role="status">
      <div className="flex min-w-0 items-start gap-2">
        <Icon
          className={
            pending
              ? "mt-0.5 h-4 w-4 shrink-0 animate-spin text-muted-foreground"
              : passed
                ? "mt-0.5 h-4 w-4 shrink-0 text-emerald-600"
                : "mt-0.5 h-4 w-4 shrink-0 text-destructive"
          }
          aria-hidden="true"
        />
        <p className="min-w-0 wrap-break-word font-medium">
          {translateNow("source.value1.value2.efae3eb968", { value1: probe.issuerName, value2: probe.message })}
        </p>
      </div>
      <Button type="button" variant="ghost" size="sm" onClick={onDismiss}>
        {translateNow("source.dismiss.48845bff33")}
      </Button>
    </div>
  );
}

function IssuerTable({
  issuers,
  capabilities,
  externalCAs,
  onTestConnection,
  probe,
}: {
  issuers: Issuer[];
  capabilities: IssuerCapabilityMatrix | null;
  externalCAs: ExternalCA[];
  probe: ProbeState | null;
  onTestConnection: (issuer: Issuer) => void;
}) {
  const [chainIssuer, setChainIssuer] = useState<Issuer | null>(null);
  const chainCertificateCount = (chain: string[]) => chain.reduce((count, entry) => count + (entry.match(/-----BEGIN CERTIFICATE-----/g)?.length || 1), 0);
  // Resolve an issuer to its row in the served capability census.
  //
  // Three genuinely different answers, and collapsing any two of them would
  // mislead: an INTERNAL issuer has no upstream authority, so the question does
  // not apply; an external issuer we cannot match to a registry entry is
  // unknown; and a matched one gets its authority kind's row.
  const capabilityFor = (issuer: Issuer) => {
    if (issuer.internal) return "internal" as const;
    const upstream = findExternalCAForIssuer(issuer, externalCAs);
    if (!upstream) return undefined;
    return (capabilities?.issuers ?? []).find((c) => c.issuer === upstream.type);
  };
  return (
    <>
      <div className="ui-panel overflow-x-auto">
        <table className="ui-table min-w-240">
          <caption className="sr-only">{translateNow("source.issuer.list.477db22fd7")}</caption>
          <thead>
            <tr>
              <th scope="col">{translateNow("source.name.dcd1d5223f")}</th>
              <th scope="col">{translateNow("source.kind.f5387f9bb6")}</th>
              <th scope="col">{translateNow("source.internal.2ea1842b44")}</th>
              <th scope="col">{translateNow("source.chain.dae0896cbc")}</th>
              <th scope="col">{translateNow("source.public.key.4ee252fb73")}</th>
              <th scope="col">{translateNow("source.certificates.16f637921e")}</th>
              <th scope="col">{translateNow("source.revocation.r2cap00001")}</th>
              <th scope="col">{translateNow("source.domain.validation.b7dv000001")}</th>
              <th scope="col">{translateNow("source.connection.639a40e82b")}</th>
            </tr>
          </thead>
          <tbody>
            {issuers.map((issuer) => (
              <tr key={issuer.id} className="align-top">
                <td className="font-medium">{issuer.name}</td>
                <td>{issuer.kind}</td>
                <td>{issuer.internal ? translateNow("source.internal.3bed2cb3a3") : translateNow("source.external.3c4623849a")}</td>
                <td>
                  {issuer.chain?.length ? (
                    <button type="button" className="text-brand-accent underline-offset-2 hover:underline" onClick={() => setChainIssuer(issuer)}>
                      {translateNow("source.chain.dae0896cbc")} ({chainCertificateCount(issuer.chain)})
                    </button>
                  ) : (
                    "-"
                  )}
                </td>
                <td className="max-w-sm break-all font-mono text-xs">{issuer.public_key || "-"}</td>
                <td>
                  <a className="text-brand-accent underline" href={`/certificates?issuer=${encodeURIComponent(issuer.id)}`}>
                    {translateNow("source.certificates.for.143f183f89")} {issuer.name}
                  </a>
                </td>
                {/* R2: whether trstctl can revoke THROUGH this authority, from
                  the served capability matrix. An operator holding a compromised
                  key needs to know before they reach for the button, not after
                  a revocation that went nowhere. */}
                <td className="max-w-88 text-sm">
                  {(() => {
                    const cap = capabilityFor(issuer);
                    if (cap === "internal") {
                      return <span className="text-status-success">{translateNow("source.revoke.internal.r2cap00005")}</span>;
                    }
                    const upstream = findExternalCAForIssuer(issuer, externalCAs);
                    const revokes = upstream?.revokes_managed_certificates ?? (cap?.revoke === false ? false : undefined);
                    if (revokes === undefined) return <span className="text-muted-foreground">{translateNow("source.unknown.r2cap00004")}</span>;
                    return revokes ? (
                      <span className="font-medium text-status-success">{translateNow("source.revoke.supported.r2cap00002")}</span>
                    ) : (
                      <>
                        <span className="text-status-warning">{translateNow("source.revoke.elsewhere.r2cap00003")}</span>
                        {cap?.revoke_note ? <span className="mt-1 block text-xs text-muted-foreground">{cap.revoke_note}</span> : null}
                      </>
                    );
                  })()}
                </td>
                {/* B7: whether trstctl can satisfy this authority's domain
                  validation with nobody in the loop. As the CA/Browser Forum
                  compresses the validation-reuse window, an authority that
                  reads "manual" here needs a person every cycle, and the
                  number of cycles per year is going up. */}
                <td className="max-w-88 text-sm">
                  {(() => {
                    const cap = capabilityFor(issuer);
                    if (cap === "internal") {
                      return <span className="text-muted-foreground">{translateNow("source.dv.internal.b7dv000004")}</span>;
                    }
                    if (!cap) return <span className="text-muted-foreground">{translateNow("source.unknown.r2cap00004")}</span>;
                    return cap.unattended_dv ? (
                      <span className="font-medium text-status-success">{translateNow("source.unattended.b7dv000002")}</span>
                    ) : (
                      <>
                        <span className="text-status-warning">{translateNow("source.manual.step.b7dv000003")}</span>
                        {cap.unattended_dv_note ? <span className="mt-1 block text-xs text-muted-foreground">{cap.unattended_dv_note}</span> : null}
                      </>
                    );
                  })()}
                </td>
                <td>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={probe?.issuerID === issuer.id && probe.status === "pending"}
                    onClick={() => onTestConnection(issuer)}
                    aria-label={translateNow("source.test.connection.value1.3b3d22ad35", { value1: issuer.name })}
                  >
                    {translateNow("source.test.532eaabd95")}
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Dialog
        open={chainIssuer !== null}
        onClose={() => setChainIssuer(null)}
        titleId="issuer-chain-title"
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-4xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
      >
        <header className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
          <h2 id="issuer-chain-title" className="text-title font-semibold">
            {translateNow("source.chain.dae0896cbc")} — {chainIssuer?.name}
          </h2>
          <Button type="button" variant="ghost" size="icon" onClick={() => setChainIssuer(null)} aria-label={translateNow("source.close.7d9eb7acb1")}>
            <X className="h-4 w-4" aria-hidden="true" />
          </Button>
        </header>
        <pre className="m-5 max-h-[65vh] overflow-auto whitespace-pre rounded-control border border-border bg-background p-4 font-mono text-xs">
          {chainIssuer?.chain?.join("\n")}
        </pre>
      </Dialog>
    </>
  );
}

function IssuerIcon({ icon }: { icon: IssuerTypeConfig["icon"] }) {
  const className = "h-4 w-4 text-brand-accent";
  switch (icon) {
    case "building":
      return <Building2 className={className} aria-hidden="true" />;
    case "cloud":
      return <Cloud className={className} aria-hidden="true" />;
    case "globe":
      return <Globe2 className={className} aria-hidden="true" />;
    case "home":
      return <Home className={className} aria-hidden="true" />;
    case "lock":
      return <LockKeyhole className={className} aria-hidden="true" />;
    case "server":
      return <Server className={className} aria-hidden="true" />;
    case "key":
    default:
      return <KeyRound className={className} aria-hidden="true" />;
  }
}

function externalCAIssueRequest(form: ExternalCAIssueForm): ExternalCAIssueRequest {
  const dnsNames = externalCAIssueDNSNames(form);
  const req: ExternalCAIssueRequest = {
    csr_pem: form.csrPEM.trim(),
    dns_names: dnsNames,
  };
  const ttlDays = positiveInteger(form.ttlDays, 0);
  if (ttlDays > 0) req.ttl_seconds = ttlDays * 86_400;
  const profileName = form.profileName.trim();
  if (profileName) req.profile_name = profileName;
  return req;
}

function externalCAIssueDNSNames(form: ExternalCAIssueForm): string[] {
  const dnsNames = splitTokenList(form.dnsNames);
  if (dnsNames.length > 0) return dnsNames;
  const commonName = form.commonName.trim();
  return commonName ? [commonName] : [];
}

function externalCAIssuePath(inventory: CADiscovery | null, caID: string): string {
  const item = (inventory?.items ?? []).find((entry) => entry.source === "external_ca_registry" && entry.source_id === caID);
  return item?.issuance_path || `/api/v1/external-cas/${encodeURIComponent(caID)}/issue`;
}

function offlineFormSpec(form: OfflineCAForm): NonNullable<CACeremonyStartRequest["spec"]> {
  const permitted = splitTokenList(form.dnsDomains);
  return {
    common_name: form.commonName.trim(),
    max_path_len: positiveInteger(form.maxPathLen, 0),
    permitted_dns_domains: permitted.length ? permitted : undefined,
    signature_algorithm: form.signatureAlgorithm || "ECDSA-P256",
    ttl_seconds: positiveInteger(form.ttlDays, 1) * 86_400,
  };
}

function shortSerial(serial: string): string {
  return serial.length > 18 ? `${serial.slice(0, 18)}…` : serial;
}

function parseSpecJSON(value: string): NonNullable<CACeremonyStartRequest["spec"]> | string {
  const trimmed = value.trim();
  if (trimmed === "") return "Spec JSON is required.";
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    return `Spec must be valid JSON: ${err instanceof Error ? err.message : "parse error"}`;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return "Spec must be a JSON object.";
  }
  return parsed as NonNullable<CACeremonyStartRequest["spec"]>;
}

function positiveInteger(value: string, fallback: number): number {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(0, parsed);
}

function splitTokenList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function findExternalCAForIssuer(issuer: Issuer, externalCAs: ExternalCA[]): ExternalCA | undefined {
  const issuerName = issuer.name.trim().toLowerCase();
  const exact = externalCAs.find((externalCA) => externalCA.id === issuer.id);
  if (exact) return exact;
  const named = externalCAs.filter((externalCA) => externalCA.name.trim().toLowerCase() === issuerName);
  return named.length === 1 ? named[0] : undefined;
}

function renderNotice(notice: Notice | null) {
  if (!notice) return null;
  if (notice.kind === "permission") {
    return <PermissionDeniedState>{notice.message}</PermissionDeniedState>;
  }
  return <ErrorState title={translateNow("source.issuer.metadata.unavailable.5b4cf4fcb5")}>{notice.message}</ErrorState>;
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

function noticeForError(err: unknown, fallback: string): Notice {
  if (err instanceof ApiError) {
    try {
      const problem = JSON.parse(err.body) as { detail?: string; title?: string };
      return {
        kind: err.status === 403 ? "permission" : "error",
        message: problem.detail || problem.title || fallback,
      };
    } catch {
      return { kind: err.status === 403 ? "permission" : "error", message: err.body || fallback };
    }
  }
  return { kind: "error", message: err instanceof Error ? err.message : fallback };
}
