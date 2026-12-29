import { lazy, Suspense, useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { deadlineTime } from "@/lib/deadline";
import { plainCapability } from "@/lib/plainValues";
import { readRows } from "@/lib/countAcrossPages";
import { Link, useSearchParams } from "react-router-dom";
import { Ban, Network, Plus, RefreshCw, RotateCw, ServerOff, ShieldAlert, Trash2, Waypoints } from "lucide-react";
import { z } from "zod";
import { ErrorState, LoadingState, UnavailableState } from "@/components/StatePrimitives";
import { Dialog } from "@/components/Dialog";
import { PageHeader } from "@/components/PageHeader";
import { RevocationGapNotice } from "@/components/RevocationGapNotice";
import { ScrollableTableRegion } from "@/components/ScrollableTableRegion";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Num } from "@/components/typography";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { useProtocolOperation } from "@/lib/useProtocolOperation";
import { connectorReceiptStatus } from "@/lib/statusVocab";
import { useApiQuery } from "@/lib/query";
import { useFailedInstallations } from "@/lib/useFailedInstallations";
import { EphemeralCredentialWorkflow } from "@/pages/workloads/EphemeralCredentialWorkflow";
import { AttestedSVIDWorkflow } from "@/pages/workloads/AttestedSVIDWorkflow";
import { BrokerIdentityWorkflow } from "@/pages/workloads/BrokerIdentityWorkflow";
import { TrustSourceActions } from "@/pages/workloads/TrustSourceActions";
import { trustSourceReplacement } from "@/pages/workloads/trustSourceReplacement";
import { OIDCIssuerPanel } from "@/pages/workloads/OIDCIssuerPanel";
import { KubernetesControllerState, kubernetesControllerBadgeValue } from "@/pages/workloads/KubernetesControllerState";
const KubernetesTrustRolloutsPanel = lazy(() => import("@/pages/workloads/KubernetesTrustRolloutsPanel"));
import {
  api,
  ApiError,
  type Agent,
  type Attestation,
  type AttestedSVID,
  type ConnectorDelivery,
  type ContextualRiskPriority,
  type DynamicLease,
  type Identity,
  type RotationRun,
  type SSHFleetInventory,
  type SSHStatus,
  type WorkloadAttesterTrustSource,
  type WorkloadAttesterTrustSourceRequest,
  type WorkloadAttesterTrustSourceRotateRequest,
} from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { LeaseRequestHistory, pendingLeaseID } from "@/pages/secrets/LeaseRequestHistory";
import { useLeaseDeadlines } from "@/pages/secrets/useLeaseDeadlines";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { RevealPanel } from "@/pages/secrets/SecretsPageParts";
import { OtherIdentitiesNotice } from "@/components/OtherIdentitiesNotice";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";

type SafeAttestation = Pick<Attestation, "id" | "method" | "selectors" | "subject" | "verified_at">;
type AttestedSVIDRow = Pick<AttestedSVID, "credential_id" | "not_after" | "subject"> & { attestation: SafeAttestation };
type TrustSourceMethod = WorkloadAttesterTrustSourceRequest["method"];
type TrustSourceStatusLabels = {
  pending: string;
  review: string;
  revoked: string;
  disabled: string;
  enabled: string;
  pinRequired: string;
  accountsRequired: string;
};
const cloudAccountMethods: readonly string[] = ["aws_iid", "azure_imds", "gcp_iit"];

const githubPinFields = ["allowed_owner_ids", "allowed_repository_ids"] as const;
const githubPinID = z.string().refine((id) => /^[1-9][0-9]{0,19}$/.test(id) && (id.length < 20 || id <= "18446744073709551615"));
const githubPinFieldsSchema = z.object({
  allowed_owner_ids: z.array(githubPinID),
  allowed_repository_ids: z.array(githubPinID),
});
type GitHubPinFields = z.infer<typeof githubPinFieldsSchema>;

type WorkloadOverviewState = {
  agents: Agent[] | null;
  identities: Identity[] | null;
  risks: ContextualRiskPriority[] | null;
  ssh: SSHStatus | null;
  sshFleet: SSHFleetInventory | null;
  deliveries: ConnectorDelivery[] | null;
  rotations: RotationRun[] | null;
};

async function readOverview<T>(reader: () => Promise<T>): Promise<T | null> {
  try {
    return await reader();
  } catch {
    return null;
  }
}

function workloadDeadline(expiresAt: string | undefined, now: number, t: ReturnType<typeof useTranslation>["t"]): string {
  if (!expiresAt) return t("workloads.overview.deadlineUnknown");
  const expires = new Date(expiresAt).getTime();
  if (!Number.isFinite(expires)) return t("workloads.overview.deadlineUnknown");
  const days = Math.ceil((expires - now) / 86_400_000);
  if (days < 0) return t("workloads.overview.expired");
  if (days === 0) return t("workloads.overview.expiresToday");
  return t(days === 1 ? "workloads.overview.expiresOne" : "workloads.overview.expiresMany", { count: String(days) });
}

function WorkloadHealthLink({ to, icon, label, urgent }: { to: string; icon: ReactNode; label: string; urgent: boolean }) {
  return (
    <li>
      <Link to={to} className="ui-panel flex min-h-20 items-center gap-3 p-4 hover:border-brand-accent/50">
        <span className={urgent ? "text-risk-critical" : "text-brand-accent"}>{icon}</span>
        <span className="text-sm font-semibold">{label}</span>
      </Link>
    </li>
  );
}

/** S-C20: an unsuccessful issuance attempt observed in this browser session. The served
 * API answers per request, so this is client-observed history, labeled as
 * such — never presented as a server-side failure feed. */
export type AttestationFailure = { method: string; message: string; at: string };

export type AttesterBreakdownRow = { method: string; issued: number; lastVerifiedAt: string; failures: number };

/** Roll the served attested-SVID rows up by attester method and fold in the
 * attempts retained this session. Failure can happen after proof verification,
 * so a signer outage must not be labeled as an attestation refusal. */
export function attesterBreakdown(
  rows: Array<{ attestation: { method: string; verified_at: string } }>,
  failures: AttestationFailure[] = [],
): AttesterBreakdownRow[] {
  const byMethod = new Map<string, AttesterBreakdownRow>();
  for (const row of rows) {
    const method = row.attestation.method || "unknown";
    const entry = byMethod.get(method) ?? { method, issued: 0, lastVerifiedAt: "", failures: 0 };
    entry.issued += 1;
    if (!entry.lastVerifiedAt || row.attestation.verified_at > entry.lastVerifiedAt) {
      entry.lastVerifiedAt = row.attestation.verified_at;
    }
    byMethod.set(method, entry);
  }
  for (const failure of failures) {
    const method = failure.method || "unknown";
    const entry = byMethod.get(method) ?? { method, issued: 0, lastVerifiedAt: "", failures: 0 };
    entry.failures += 1;
    byMethod.set(method, entry);
  }
  // Failing attesters first — they are the ones that need attention — then by volume.
  return [...byMethod.values()].sort((a, b) => b.failures - a.failures || b.issued - a.issued || a.method.localeCompare(b.method));
}

const attesterMethods: Array<{ value: TrustSourceMethod; labelKey: MessageKey }> = [
  { value: "k8s_sat", labelKey: "workloads.attestation.methodKubernetesServiceAccount" },
  { value: "github_oidc", labelKey: "workloads.attestation.methodGithubOIDC" },
  { value: "aws_iid", labelKey: "workloads.attestation.methodAwsInstanceIdentity" },
  { value: "azure_imds", labelKey: "workloads.attestation.methodAzureIMDS" },
  { value: "gcp_iit", labelKey: "workloads.attestation.methodGcpInstanceIdentity" },
  { value: "tpm", labelKey: "workloads.attestation.methodTpmQuote" },
];

export function Workloads() {
  const { t, formatDateTime: formatDate } = useTranslation();
  const installations = useFailedInstallations();
  const canManageTrust = useCan("issuers:write");
  const canIssueLeases = useCan("secrets:write");
  const canIssueCertificates = useCan("certs:issue");
  const [searchParams] = useSearchParams();
  const [overviewNow] = useState(() => Date.now());
  const [provider, setProvider] = useState("postgresql");
  const [role, setRole] = useState("readonly-reporting");
  const [ttlSeconds, setTtlSeconds] = useState(1200);
  const [interruptedLease, setInterruptedLease] = useState<{ key: string; id: string } | null>(null);
  const [leaseLookupID, setLeaseLookupID] = useState("");
  const [leases, setLeases] = useState<DynamicLease[]>([]);
  const leaseNow = useLeaseDeadlines(leases);
  const [leaseCredential, setLeaseCredential] = useState<{ id: string; value: string; expiresAt: string } | null>(null);
  useEffect(() => {
    if (!leaseCredential) return;
    const remaining = Date.parse(leaseCredential.expiresAt) - Date.now();
    if (remaining <= 0) {
      setLeaseCredential(null);
      return;
    }
    const timer = setTimeout(() => setLeaseCredential(null), Math.min(remaining + 1, 2147483647));
    return () => clearTimeout(timer);
  }, [leaseCredential]);
  const [attestedSVIDs, setAttestedSVIDs] = useState<AttestedSVIDRow[]>([]);
  const [attesterTrustSources, setAttesterTrustSources] = useState<WorkloadAttesterTrustSource[]>([]);
  const [reviewTrustSource, setReviewTrustSource] = useState<WorkloadAttesterTrustSource | null>(null);
  const [trustSourceMethod, setTrustSourceMethod] = useState<TrustSourceMethod>("k8s_sat");
  const [githubPinErrors, setGitHubPinErrors] = useState<Partial<Record<keyof GitHubPinFields, string>>>({});
  const [rotateTrustSourceID, setRotateTrustSourceID] = useState("");
  const [showTrustSourceSetup, setShowTrustSourceSetup] = useState(() => searchParams.get("workflow") === "attester-trust");
  const [showTrustSourceRotation, setShowTrustSourceRotation] = useState(false);
  const [showAttestedIssue, setShowAttestedIssue] = useState(() => searchParams.get("workflow") === "attested");
  const requestUID = searchParams.get("kubernetes_request") ?? "";
  const [kubernetesOpened, setKubernetesOpened] = useState(Boolean(requestUID));
  const csrQuery = useApiQuery(["kubernetes", "csr-posture"], () => api.kubernetesCSRSupport(), {
    enabled: kubernetesOpened,
    retry: false,
    live: { intervalMs: 30_000 },
  });
  const trustBundleQuery = useApiQuery(["kubernetes", "trust-bundle-posture"], () => api.kubernetesTrustBundles(), {
    enabled: kubernetesOpened,
    retry: false,
    live: { intervalMs: 30_000 },
  });
  const certManagerQuery = useApiQuery(["kubernetes", "cert-manager-posture"], () => api.kubernetesCertManagerRequests(), {
    enabled: kubernetesOpened,
    retry: false,
    live: { intervalMs: 30_000 },
  });
  // Read from the start, not only when the evidence below is open: a person who has just connected
  // a cluster looks for it here first.
  const nativeQuery = useApiQuery(["kubernetes", "native-certificate-posture"], () => api.kubernetesCertificates(), {
    enabled: true,
    retry: false,
    live: { intervalMs: 30_000 },
  });
  const connectedClusters = useMemo(() => {
    const latest = new Map<string, { id: string; lastSync: string; stale: boolean }>();
    for (const controller of nativeQuery.data?.controllers ?? []) {
      const known = latest.get(controller.cluster_id);
      if (!known || controller.last_sync > known.lastSync) {
        latest.set(controller.cluster_id, { id: controller.cluster_id, lastSync: controller.last_sync, stale: controller.stale });
      }
    }
    return [...latest.values()];
  }, [nativeQuery.data]);
  const csrSupport = csrQuery.data;
  const trustBundleSupport = trustBundleQuery.data;
  const csrSupportError = csrQuery.errorValue ? apiProblemMessage(csrQuery.errorValue, t("workloads.kubernetesCSR.errorFallback")) : null;
  const trustBundleError = trustBundleQuery.errorValue ? apiProblemMessage(trustBundleQuery.errorValue, t("workloads.trustBundles.errorFallback")) : null;
  const [busy, setBusy] = useState<string | null>(null);
  // B3: per-host SPIFFE Workload API status, read from agent heartbeats. Loaded
  // separately so a deployment without the agent fleet still renders the rest.
  const [workloadAPIHosts, setWorkloadAPIHosts] = useState<Agent[]>([]);
  const sshAccess = useProtocolOperation("getSSHStatus");
  const { runnable: canReadSSH } = sshAccess;
  const { runnable: canReadFleet } = useProtocolOperation("getSSHFleet");
  const [loadedOverview, setOverview] = useState<WorkloadOverviewState>({
    agents: null,
    identities: null,
    risks: null,
    ssh: null,
    sshFleet: null,
    deliveries: null,
    rotations: null,
  });
  const overview = { ...loadedOverview, ssh: canReadSSH ? loadedOverview.ssh : null, sshFleet: canReadFleet ? loadedOverview.sshFleet : null };
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [leaseError, setLeaseError] = useState<string | null>(null);
  const [attestationFailures, setAttestationFailures] = useState<AttestationFailure[]>([]);
  const [trustSourceError, setTrustSourceError] = useState<string | null>(null);
  const trustSourceLoadErrorFallback = t("workloads.attestation.loadErrorFallback");
  const enabledTrustSources = attesterTrustSources.filter((source) => source.enabled && !source.revoked_at);
  const hasEnabledTrustSource = enabledTrustSources.length > 0;

  useEffect(() => {
    if (searchParams.get("workflow") === "attester-trust") setShowTrustSourceSetup(true);
  }, [searchParams]);

  useEffect(() => {
    if (sshAccess.checking) return;
    let active = true;
    void Promise.all([
      readOverview(() => api.agents()),
      readOverview(() => api.identities()),
      readOverview(() => api.contextualRiskPriorities()),
      canReadSSH ? readOverview(() => api.sshStatus()) : null,
      canReadFleet ? readOverview(() => api.sshFleet()) : null,
      readOverview(() => readRows((options) => api.connectorDeliveries({ ...options, attention: true }))),
      readOverview(() => readRows((options) => api.rotationRuns({ ...options, attention: true }))),
    ]).then(([agents, identities, risks, ssh, sshFleet, deliveries, rotations]) => {
      if (!active) return;
      setWorkloadAPIHosts(agents ?? []);
      setOverview({
        agents: agents ?? null,
        identities: identities ?? null,
        risks: risks?.priorities ?? null,
        ssh: ssh ?? null,
        sshFleet: sshFleet ?? null,
        deliveries: deliveries?.items ?? null,
        rotations: rotations?.items ?? null,
      });
      setOverviewLoading(false);
    });
    return () => {
      active = false;
    };
  }, [sshAccess.checking, canReadSSH, canReadFleet]);

  useEffect(() => {
    let cancelled = false;
    api
      .workloadAttesterTrustSources()
      .then((page) => {
        if (cancelled) return;
        const items = page.items ?? [];
        setAttesterTrustSources(items);
        setRotateTrustSourceID((current) => (current && items.some((item) => item.id === current) ? current : (items[0]?.id ?? "")));
        setTrustSourceError(null);
      })
      .catch((err) => {
        if (cancelled) return;
        setTrustSourceError(apiProblemMessage(err, trustSourceLoadErrorFallback));
      });
    return () => {
      cancelled = true;
    };
  }, [trustSourceLoadErrorFallback]);

  function upsertLease(lease: DynamicLease) {
    const metadata = leaseMetadataOnly(lease);
    setLeases((current) => [metadata, ...current.filter((item) => item.id !== metadata.id)]);
  }

  function upsertAttestedSVID(svid: AttestedSVID) {
    const metadata = attestedSVIDMetadataOnly(svid);
    setAttestedSVIDs((current) => [metadata, ...current.filter((item) => item.credential_id !== metadata.credential_id)]);
  }

  function upsertTrustSource(source: WorkloadAttesterTrustSource) {
    setAttesterTrustSources((current) => [source, ...current.filter((item) => item.id !== source.id)]);
    setRotateTrustSourceID((current) => current || source.id);
  }

  async function readTrustSources() {
    const page = await api.workloadAttesterTrustSources();
    const items = page.items ?? [];
    setAttesterTrustSources(items);
    setRotateTrustSourceID((current) => (current && items.some((item) => item.id === current) ? current : (items[0]?.id ?? "")));
  }

  async function issueLease(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy === "issue") return;
    const key = interruptedLease?.key ?? newIdempotencyKey();
    setBusy("issue");
    setLeaseError(null);
    try {
      const issued = await api.issueDynamicLease({ provider: provider.trim(), role: role.trim(), ttl_seconds: ttlSeconds }, key);
      setInterruptedLease(null);
      upsertLease(issued);
      setLeaseCredential(issued.credential ? { id: issued.id, value: issued.credential, expiresAt: issued.expires_at } : null);
    } catch (err) {
      if (!(err instanceof ApiError) || err.status >= 500) setInterruptedLease({ key, id: pendingLeaseID(err) || interruptedLease?.id || "" });
      setLeaseError(apiProblemMessage(err, t("secrets.dynamic.issueFailed")));
    } finally {
      setBusy(null);
    }
  }

  async function renewLease(leaseId: string) {
    setBusy(`renew:${leaseId}`);
    setLeaseError(null);
    try {
      const renewed = await api.renewDynamicLease(leaseId, { extend_seconds: 300 });
      upsertLease(renewed);
      if (renewed.credential) setLeaseCredential({ id: renewed.id, value: renewed.credential, expiresAt: renewed.expires_at });
      if (renewed.id !== leaseId) upsertLease(await api.getDynamicLease(leaseId));
    } catch (err) {
      setLeaseError(apiProblemMessage(err, "Could not renew lease"));
    } finally {
      setBusy(null);
    }
  }

  async function loadLease(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const leaseId = leaseLookupID.trim();
    if (!leaseId) return;
    setBusy(`load:${leaseId}`);
    setLeaseError(null);
    try {
      upsertLease(await api.getDynamicLease(leaseId));
    } catch (err) {
      setLeaseError(apiProblemMessage(err, t("workloads.leases.loadErrorFallback")));
    } finally {
      setBusy(null);
    }
  }

  async function refreshLease(leaseId: string) {
    setBusy(`refresh:${leaseId}`);
    setLeaseError(null);
    try {
      upsertLease(await api.getDynamicLease(leaseId));
    } catch (err) {
      setLeaseError(apiProblemMessage(err, t("workloads.leases.loadErrorFallback")));
    } finally {
      setBusy(null);
    }
  }

  async function revokeLease(leaseId: string) {
    setBusy(`revoke:${leaseId}`);
    setLeaseError(null);
    if (leaseCredential?.id === leaseId) setLeaseCredential(null);
    try {
      upsertLease(await api.revokeDynamicLease(leaseId));
    } catch (err) {
      setLeaseError(apiProblemMessage(err, "Could not revoke lease"));
    } finally {
      setBusy(null);
    }
  }

  async function createAttesterTrustSource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setTrustSourceError(null);
    setGitHubPinErrors({});
    let pins: GitHubPinFields | undefined;
    if (trustSourceMethod === "github_oidc") {
      const result = githubPinFieldsSchema.safeParse({
        allowed_owner_ids: splitFormList(data, "allowed_owner_ids"),
        allowed_repository_ids: splitFormList(data, "allowed_repository_ids"),
      });
      if (!result.success) {
        const errors: Partial<Record<keyof GitHubPinFields, string>> = {};
        for (const field of githubPinFields) {
          if (result.error.issues.some((issue) => issue.path[0] === field)) {
            errors[field] = t("workloads.attestation.invalidGitHubID");
          }
        }
        setGitHubPinErrors(errors);
        return;
      }
      pins = result.data;
    }
    setBusy("trust-create");
    try {
      const source = await api.createWorkloadAttesterTrustSource({ ...trustSourceRequestFromForm(data, trustSourceMethod), ...pins });
      upsertTrustSource(source);
      form.reset();
      setTrustSourceMethod("k8s_sat");
      setShowTrustSourceSetup(false);
    } catch (err) {
      setTrustSourceError(apiProblemMessage(err, t("workloads.attestation.createErrorFallback")));
      await readTrustSources().catch(() => undefined);
    } finally {
      setBusy(null);
    }
  }

  async function rotateAttesterTrustSource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const id = formString(data, "trust_source_id") || rotateTrustSourceID;
    if (!id) {
      setTrustSourceError(t("workloads.attestation.selectToRotate"));
      return;
    }
    setBusy(`trust-rotate:${id}`);
    setTrustSourceError(null);
    try {
      const rotated = await api.rotateWorkloadAttesterTrustSource(id, trustSourceRotateRequestFromForm(data));
      upsertTrustSource(rotated.trust_source);
      form.reset();
      setRotateTrustSourceID(id);
    } catch (err) {
      setTrustSourceError(apiProblemMessage(err, t("workloads.attestation.rotateErrorFallback")));
      await readTrustSources().catch(() => undefined);
    } finally {
      setBusy(null);
    }
  }

  async function reviewAttesterTrustSource(source: WorkloadAttesterTrustSource) {
    setBusy(`trust-review:${source.id}`);
    setTrustSourceError(null);
    try {
      // A deliberate issuer-admin replacement creates a v2 approval event.
      // Include both GitHub ID arrays so a pinned source cannot lose its pins.
      const reviewed = await api.updateWorkloadAttesterTrustSource(source.id, { ...trustSourceReplacement(source), edit_revision: source.edit_revision });
      upsertTrustSource(reviewed);
      setReviewTrustSource(null);
    } catch (err) {
      setTrustSourceError(apiProblemMessage(err, t("workloads.attestation.reviewErrorFallback")));
      await readTrustSources().catch(() => undefined);
    } finally {
      setBusy(null);
    }
  }

  async function revokeAttesterTrustSource(source: WorkloadAttesterTrustSource) {
    setBusy(`trust-revoke:${source.id}`);
    setTrustSourceError(null);
    try {
      const revoked = await api.revokeWorkloadAttesterTrustSource(source.id, { reason: "workload owner offboarding" });
      upsertTrustSource(revoked.trust_source);
    } catch (err) {
      setTrustSourceError(apiProblemMessage(err, t("workloads.attestation.revokeErrorFallback")));
      await readTrustSources().catch(() => undefined);
    } finally {
      setBusy(null);
    }
  }

  async function deleteAttesterTrustSource(source: WorkloadAttesterTrustSource) {
    setBusy(`trust-delete:${source.id}`);
    setTrustSourceError(null);
    try {
      await api.deleteWorkloadAttesterTrustSource(source.id);
      const next = attesterTrustSources.filter((item) => item.id !== source.id);
      setAttesterTrustSources(next);
      setRotateTrustSourceID((selected) => (selected === source.id ? (next[0]?.id ?? "") : selected));
    } catch (err) {
      setTrustSourceError(apiProblemMessage(err, t("workloads.attestation.deleteErrorFallback")));
      await readTrustSources().catch(() => undefined);
    } finally {
      setBusy(null);
    }
  }

  const machineKinds = new Set(["workload_identity", "spiffe", "ssh", "ssh_certificate", "ssh_key"]);
  const identities = (overview.identities ?? []).filter((identity) => machineKinds.has(identity.kind));
  const identityIDs = new Set(identities.map((identity) => identity.id));
  const urgentRisks = (overview.risks ?? []).filter(
    (risk) => machineKinds.has(risk.kind.toLowerCase()) && (risk.severity === "critical" || risk.severity === "high"),
  );
  const expiringIdentities = identities.filter((identity) => {
    const expires = deadlineTime(identity.not_after);
    return expires !== null && expires <= overviewNow + 30 * 86_400_000;
  });
  // Serving a Workload API socket is a host's own choice: most hosts have an agent for
  // their certificates only, so its absence is nothing to attend to.
  const agentsNeedingAttention = workloadAPIHosts.filter((agent) => {
    const lastSeen = new Date(agent.last_seen_at ?? "").getTime();
    const stale = Number.isFinite(lastSeen) && lastSeen < overviewNow - 15 * 60_000;
    return agent.status !== "active" || stale;
  });
  const failedDeliveries = (overview.deliveries ?? []).filter(
    (delivery) =>
      !installations.some((site) => site.identity_id === delivery.identity_id) &&
      Boolean(delivery.identity_id && identityIDs.has(delivery.identity_id)) &&
      ["failed", "verify_failed", "rollback_failed"].includes(connectorReceiptStatus(delivery)),
  );
  const failedRotations = (overview.rotations ?? []).filter((rotation) => identityIDs.has(rotation.identity_id) && rotation.status === "failed");
  const failedCount = failedDeliveries.length + failedRotations.length + installations.length;
  const identityHealthAvailable = overview.identities !== null && overview.risks !== null;
  const agentHealthAvailable = overview.agents !== null;
  // A deployment without SSH certificates has no SSH workflow to read, which is no failure.
  const sshNotApplicable = sshAccess.unavailable?.code === "dependency_not_configured";
  const sshHealthAvailable = (sshNotApplicable || overview.ssh !== null) && overview.sshFleet !== null;
  const sshSummary = overview.sshFleet
    ? t(overview.sshFleet.standing_key_count === 1 ? "workloads.overview.sshOne" : "workloads.overview.sshMany", {
        count: String(overview.sshFleet.standing_key_count),
      })
    : null;
  const sshSupplement = sshAccess.unavailable?.code === "dependency_not_configured" ? t("workloads.overview.sshOff") : t("workloads.overview.sshUnavailable");
  const deliveryHealthAvailable = overview.identities !== null && overview.deliveries !== null && overview.rotations !== null;
  const overviewComplete = identityHealthAvailable && agentHealthAvailable && sshHealthAvailable && deliveryHealthAvailable;
  const unreadChecks = [
    overview.identities === null && t("workloads.overview.checkIdentities"),
    overview.risks === null && t("workloads.overview.checkRisks"),
    overview.agents === null && t("workloads.overview.checkAgents"),
    !sshNotApplicable && overview.ssh === null && t("workloads.overview.checkSSH"),
    overview.sshFleet === null && t("workloads.overview.checkSSHFleet"),
    overview.deliveries === null && t("workloads.overview.checkDeliveries"),
    overview.rotations === null && t("workloads.overview.checkRotations"),
  ]
    .filter(Boolean)
    .join(", ");
  const attentionRows: Array<{
    id: string;
    name: string;
    detail: string;
    owner: string;
    to: string;
    action: string;
  }> = [];
  const seenAttention = new Set<string>();
  for (const risk of urgentRisks) {
    attentionRows.push({
      id: `risk:${risk.credential_id}`,
      name: risk.subject,
      detail: workloadDeadline(risk.expires_at, overviewNow, t),
      owner: risk.owner_active ? t("workloads.overview.ownerPresent") : t("workloads.overview.ownerMissing"),
      to: "/identities",
      action: t("workloads.overview.reviewIdentity"),
    });
    seenAttention.add(risk.credential_id);
  }
  for (const identity of expiringIdentities) {
    if (seenAttention.has(identity.id)) continue;
    attentionRows.push({
      id: `identity:${identity.id}`,
      name: identity.name,
      detail: workloadDeadline(identity.not_after, overviewNow, t),
      owner: identity.owner_id ? t("workloads.overview.ownerPresent") : t("workloads.overview.ownerMissing"),
      to: "/identities",
      action: t("workloads.overview.reviewIdentity"),
    });
  }
  for (const agent of agentsNeedingAttention) {
    attentionRows.push({
      id: `agent:${agent.id}`,
      name: agent.name,
      detail: t("workloads.overview.agentDetail", { status: agent.status }),
      owner: agent.presence?.detail ?? "",
      to: "/agents",
      action: t("workloads.overview.reviewAgent"),
    });
  }
  for (const site of installations) {
    attentionRows.push({
      id: `installation:${site.identity_id}`,
      name: site.name,
      detail: site.detail,
      owner: t("workloads.overview.deliveryConsequence"),
      to: `/identities?identity=${encodeURIComponent(site.identity_id)}`,
      action: t("workloads.overview.reviewDelivery"),
    });
  }
  for (const delivery of failedDeliveries) {
    attentionRows.push({
      id: `delivery:${delivery.id}`,
      name: delivery.destination,
      detail: delivery.detail || delivery.reason || t("workloads.overview.deliveryFailed"),
      owner: t("workloads.overview.deliveryConsequence"),
      to: "/connectors",
      action: t("workloads.overview.reviewDelivery"),
    });
  }
  if ((overview.sshFleet?.standing_key_count ?? 0) > 0) {
    attentionRows.push({
      id: "ssh:standing-grants",
      name: t("workloads.overview.sshOutsideName"),
      detail: t((overview.sshFleet?.standing_key_count ?? 0) === 1 ? "workloads.overview.sshOutsideDetailOne" : "workloads.overview.sshOutsideDetail", {
        count: String(overview.sshFleet?.standing_key_count ?? 0),
      }),
      owner: t("workloads.overview.sshOutsideConsequence"),
      to: "/ssh",
      action: t("workloads.overview.reviewSSH"),
    });
  }

  const attentionMore = useShowMore(attentionRows, 8);

  return (
    <section aria-labelledby="workload-heading" className="grid gap-6">
      <PageHeader
        titleId="workload-heading"
        title={t("nav.space.workload")}
        description={t("workloads.overview.answer")}
        technicalDetails={t("workloads.overview.details")}
        actions={
          canManageTrust ? (
            <Button
              type="button"
              aria-expanded={showTrustSourceSetup}
              aria-controls="attester-trust-source-form"
              onClick={() => setShowTrustSourceSetup((visible) => !visible)}
            >
              {t("workloads.page.setupAction")}
            </Button>
          ) : null
        }
      />

      <RevocationGapNotice />

      {connectedClusters.length > 0 && (
        <section aria-labelledby="workload-clusters-heading" className="ui-panel space-y-3 p-comfortable">
          <h2 id="workload-clusters-heading" className="text-title font-semibold">
            {t("workloads.clusters.heading", { count: String(connectedClusters.length) })}
          </h2>
          <p className="text-sm text-muted-foreground">{t("workloads.clusters.help")}</p>
          <ul className="grid gap-1 text-sm">
            {connectedClusters.map((cluster) => (
              <li key={cluster.id}>
                <span className="font-mono">{cluster.id}</span>{" "}
                <span className={cluster.stale ? "font-medium text-status-warning" : "text-muted-foreground"}>
                  {t(cluster.stale ? "workloads.clusters.stale" : "workloads.clusters.lastContact", { time: formatDate(cluster.lastSync) })}
                </span>
              </li>
            ))}
          </ul>
          <Button type="button" variant="outline" onClick={() => setKubernetesOpened(true)}>
            {t("workloads.clusters.open")}
          </Button>
        </section>
      )}

      {overviewLoading ? (
        <LoadingState>{t("workloads.overview.loading")}</LoadingState>
      ) : (
        <>
          <section aria-labelledby="workload-attention-heading" className="ui-panel space-y-4 p-comfortable">
            <div>
              <h2 id="workload-attention-heading" className="text-title font-semibold">
                {attentionRows.length > 0
                  ? t("workloads.overview.attentionTitle", { count: String(attentionRows.length) })
                  : t(overviewComplete ? "workloads.overview.attentionHealthy" : "workloads.overview.attentionUnknown")}
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">
                {attentionRows.length > 0
                  ? t(overviewComplete ? "workloads.overview.attentionHelp" : "workloads.overview.attentionPartialHelp", { checks: unreadChecks })
                  : t(overviewComplete ? "workloads.overview.attentionHealthyHelp" : "workloads.overview.attentionUnknownHelp", { checks: unreadChecks })}
              </p>
            </div>
            {attentionRows.length > 0 ? (
              <ul aria-label={t("workloads.overview.attentionLabel")} className="divide-y divide-border">
                {attentionMore.visible.map((row, index) => (
                  <li
                    key={row.id}
                    {...attentionMore.itemProps(index)}
                    className="grid gap-3 py-4 first:pt-0 last:pb-0 lg:grid-cols-[minmax(14rem,1fr)_minmax(14rem,1fr)_auto] lg:items-center"
                  >
                    <strong className="min-w-0 break-all text-body">{row.name}</strong>
                    <div className="text-sm">
                      <p className="whitespace-pre-line">{row.detail}</p>
                      <p className="mt-1 text-muted-foreground">{row.owner}</p>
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

          <section aria-labelledby="workload-health-heading" className="space-y-3">
            <div>
              <h2 id="workload-health-heading" className="text-title font-semibold">
                {t("workloads.overview.healthTitle")}
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">
                {t(overviewComplete ? "workloads.overview.healthHelp" : "workloads.overview.healthPartialHelp")}
              </p>
            </div>
            <ul aria-label={t("workloads.overview.healthLabel")} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <WorkloadHealthLink
                to="/identities"
                icon={<Waypoints className="h-4 w-4" aria-hidden="true" />}
                label={
                  identityHealthAvailable
                    ? t(identities.length === 1 ? "workloads.overview.identitiesOne" : "workloads.overview.identitiesMany", {
                        count: String(identities.length),
                      })
                    : t("workloads.overview.identitiesUnavailable")
                }
                urgent={identityHealthAvailable && (expiringIdentities.length > 0 || urgentRisks.length > 0)}
              />
              <WorkloadHealthLink
                to="/agents"
                icon={<ServerOff className="h-4 w-4" aria-hidden="true" />}
                label={
                  agentHealthAvailable
                    ? t(agentsNeedingAttention.length === 1 ? "workloads.overview.agentsOne" : "workloads.overview.agentsMany", {
                        count: String(agentsNeedingAttention.length),
                      })
                    : t("workloads.overview.agentsUnavailable")
                }
                urgent={agentHealthAvailable && agentsNeedingAttention.length > 0}
              />
              <WorkloadHealthLink
                to="/ssh"
                icon={<Network className="h-4 w-4" aria-hidden="true" />}
                label={[sshSummary, sshHealthAvailable && !sshNotApplicable ? null : sshSupplement].filter(Boolean).join(" · ")}
                urgent={(overview.sshFleet?.standing_key_count ?? 0) > 0 || overview.ssh?.served === false}
              />
              <WorkloadHealthLink
                to="/connectors"
                icon={<ShieldAlert className="h-4 w-4" aria-hidden="true" />}
                label={
                  deliveryHealthAvailable
                    ? t(failedCount === 1 ? "workloads.overview.deliveriesOne" : "workloads.overview.deliveriesMany", { count: String(failedCount) })
                    : t("workloads.overview.deliveriesUnavailable")
                }
                urgent={deliveryHealthAvailable && failedCount > 0}
              />
            </ul>
            {identityHealthAvailable && <OtherIdentitiesNotice shown={identities.length} />}
            <p className="text-sm text-muted-foreground">
              {t("workloads.overview.identityCountHelp")}{" "}
              <Link to="/certificates" className="text-brand-accent underline">
                {t("workloads.overview.issuedCertificates")}
              </Link>
            </p>
          </section>
        </>
      )}

      <section aria-labelledby="workload-readiness-heading" className="ui-panel grid gap-2 p-comfortable">
        <h2 id="workload-readiness-heading" className="text-title font-semibold">
          {t(hasEnabledTrustSource ? "workloads.readiness.readyHeading" : "workloads.readiness.needsTrustHeading")}
        </h2>
        <p className="max-w-3xl text-sm text-muted-foreground">
          {t(hasEnabledTrustSource ? "workloads.readiness.readyBody" : "workloads.readiness.needsTrustBody")}
        </p>
      </section>

      {/* B3: where each host's workloads get their SVIDs. Rendered whenever any
          agent is enrolled, including when none serve the socket yet — an
          operator migrating off the control plane's Workload API needs to see
          the hosts that have not moved, not only the ones that have. */}
      {workloadAPIHosts.length > 0 ? (
        <section aria-labelledby="workload-api-hosts-heading" className="grid gap-3 border-y border-border py-4">
          <div>
            <h2 id="workload-api-hosts-heading" className="text-title font-semibold">
              {translateNow("source.workload.api.hosts.b3wla0001")}
            </h2>
            <p className="mt-1 max-w-4xl text-caption text-muted-foreground">{translateNow("source.workload.api.hosts.help.b3wla0002")}</p>
          </div>
          <div className="ui-panel overflow-x-auto">
            <table className="ui-table min-w-208">
              <caption className="sr-only">{translateNow("source.workload.api.hosts.caption.b3wla0003")}</caption>
              <thead>
                <tr>
                  <th scope="col">{translateNow("source.host.b3wla0004")}</th>
                  <th scope="col">{translateNow("source.workload.api.b3wla0005")}</th>
                  <th scope="col">{translateNow("source.svids.issued.b3wla0006")}</th>
                  <th scope="col">{translateNow("source.last.reported.b3wla0007")}</th>
                </tr>
              </thead>
              <tbody>
                {workloadAPIHosts.map((host) => (
                  <tr key={host.id} className="align-top">
                    <td className="font-mono text-xs">{host.name}</td>
                    <td className="max-w-104">
                      {host.workload_api.state === "serving" ? (
                        <span className="font-medium text-status-success">{translateNow("source.workload.api.serving.b3wla0008")}</span>
                      ) : host.workload_api.state === "unreported" ? (
                        /* Not an error: an older agent cannot report this, and
                           painting it red would send an operator to change a
                           setting when the fix is an upgrade. */
                        <span className="text-muted-foreground">{translateNow("source.workload.api.unreported.b3wla0009")}</span>
                      ) : (
                        <span className="text-muted-foreground">{translateNow("source.workload.api.not.serving.b3wla0010")}</span>
                      )}
                      <span className="mt-1 block text-xs text-muted-foreground">{host.workload_api.detail}</span>
                    </td>
                    {/* Resets when the agent restarts, and the column says so
                        rather than letting a drop to zero read as an outage. */}
                    <td className="text-xs text-muted-foreground">
                      {host.workload_api.state === "serving"
                        ? translateNow("source.svids.since.start.b3wla0011", { value1: String(host.workload_api.svids_issued) })
                        : "—"}
                    </td>
                    <td className="text-xs text-muted-foreground">
                      {host.workload_api.reported_at ? formatDate(host.workload_api.reported_at) : translateNow("source.never.b3wla0012")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      <details className="group border-y border-border py-3" open={kubernetesOpened} onToggle={(event) => setKubernetesOpened(event.currentTarget.open)}>
        <summary className="cursor-pointer font-semibold text-foreground marker:text-muted-foreground">{t("workloads.advanced.kubernetesSummary")}</summary>
        <div className="mt-3 grid gap-4">
          <section aria-labelledby="native-certificates-heading" className="grid gap-3 border-y border-border py-4">
            <h2 id="native-certificates-heading" className="text-title font-semibold">
              {t("workloads.nativeCertificates.heading")}
            </h2>
            <p className="text-sm text-muted-foreground">{t("workloads.nativeCertificates.description")}</p>
            {nativeQuery.errorValue ? (
              <ErrorState title={t("workloads.nativeCertificates.errorTitle")}>
                {apiProblemMessage(nativeQuery.errorValue, t("workloads.certManager.errorFallback"))}
              </ErrorState>
            ) : null}
            <KubernetesControllerState
              kind="native"
              report={nativeQuery.data}
              failed={Boolean(nativeQuery.errorValue)}
              loading={nativeQuery.loading}
              onRefresh={nativeQuery.refetch}
              requestUID={requestUID || undefined}
            />
          </section>
          <section id="cert-manager" aria-labelledby="cert-manager-heading" className="grid gap-3 border-y border-border py-4">
            <h2 id="cert-manager-heading" className="text-title font-semibold">
              {t("workloads.certManager.heading")}
            </h2>
            <p className="text-sm text-muted-foreground">{t("workloads.certManager.description")}</p>
            {certManagerQuery.errorValue ? (
              <ErrorState title={t("workloads.certManager.errorTitle")}>
                {apiProblemMessage(certManagerQuery.errorValue, t("workloads.certManager.errorFallback"))}
              </ErrorState>
            ) : null}
            <KubernetesControllerState
              kind="cert-manager"
              report={certManagerQuery.data}
              failed={Boolean(certManagerQuery.errorValue)}
              loading={certManagerQuery.loading}
              onRefresh={certManagerQuery.refetch}
              requestUID={requestUID || undefined}
            />
            {requestUID && <p className="text-xs text-muted-foreground">{t("workloads.certManager.filtered", { uid: requestUID })}</p>}
          </section>
          <section aria-labelledby="kubernetes-csr-heading" className="grid gap-3 border-y border-border py-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 id="kubernetes-csr-heading" className="text-title font-semibold">
                  {t("workloads.kubernetesCSR.heading")}
                </h2>
                <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("workloads.kubernetesCSR.description")}</p>
              </div>
              <StatusBadge vocabulary="certificate" value={kubernetesControllerBadgeValue(csrSupport, Boolean(csrSupportError))} />
            </div>
            {csrSupportError && <ErrorState title={t("workloads.kubernetesCSR.errorTitle")}>{csrSupportError}</ErrorState>}
            <KubernetesControllerState
              kind="csr"
              report={csrSupport}
              loading={csrQuery.loading}
              onRefresh={csrQuery.refetch}
              failed={Boolean(csrSupportError)}
            />
            <div className="ui-panel grid gap-4 p-comfortable">
              <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
                <div>
                  <p className="text-xs font-semibold text-muted-foreground">{t("workloads.kubernetesCSR.capability")}</p>
                  <p className="mt-1 font-mono text-sm">{plainCapability(csrSupport?.capability) || translateNow("source.cap.k8s.04.8591b21c0c")}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-muted-foreground">{t("workloads.kubernetesCSR.apiGroup")}</p>
                  <p className="mt-1 font-mono text-sm">{csrSupport?.api_version ?? translateNow("source.certificates.k8s.io.v1.0828361139")}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-muted-foreground">{t("workloads.kubernetesCSR.resource")}</p>
                  <p className="mt-1 font-mono text-sm">{csrSupport?.resource ?? translateNow("source.certificatesigningrequests.cb597b34bc")}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-muted-foreground">{t("workloads.kubernetesCSR.generated")}</p>
                  <p className="mt-1 text-sm">
                    {csrSupport ? formatDate(csrSupport.generated_at) : csrSupportError ? "—" : t("workloads.kubernetesCSR.loading")}
                  </p>
                </div>
              </div>
              <div className="grid gap-3 lg:grid-cols-3">
                <div>
                  <h3 className="text-sm font-semibold">{t("workloads.kubernetesCSR.signerNames")}</h3>
                  <ul className="mt-2 grid gap-1 text-sm text-muted-foreground">
                    {(csrSupport?.signer_names ?? []).map((name) => (
                      <li key={name} className="font-mono text-xs">
                        {name}
                      </li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="text-sm font-semibold">{t("workloads.kubernetesCSR.controllerControls")}</h3>
                  <ul className="mt-2 grid gap-1 text-sm text-muted-foreground">
                    {(csrSupport?.architecture_controls ?? []).slice(0, 4).map((control) => (
                      <li key={control}>{control}</li>
                    ))}
                    {(csrSupport?.architecture_controls?.length ?? 0) > 4 && (
                      <li>{t("showMore.andMore", { count: (csrSupport?.architecture_controls?.length ?? 0) - 4 })}</li>
                    )}
                  </ul>
                </div>
                <div>
                  <h3 className="text-sm font-semibold">{t("workloads.kubernetesCSR.rbac")}</h3>
                  <ul className="mt-2 grid gap-1 text-sm text-muted-foreground">
                    {(csrSupport?.rbac_rules ?? []).map((rule) => (
                      <li key={`${rule.api_group}:${rule.resource}`} className="font-mono text-xs">
                        {rule.resource}: {rule.verbs.join(", ")}
                      </li>
                    ))}
                    {!csrSupport && <li className="font-mono text-xs">{t("workloads.kubernetesCSR.statusFallback")}</li>}
                  </ul>
                </div>
              </div>
              {csrSupport?.residuals?.length ? (
                <div className="rounded-md border border-border p-3 text-sm">
                  <p className="font-semibold">{t("workloads.kubernetesCSR.residuals")}</p>
                  <p className="mt-1 text-muted-foreground">{csrSupport.residuals.join("; ")}</p>
                </div>
              ) : null}
            </div>
          </section>

          <Suspense fallback={<LoadingState>{t("workloads.trustRollouts.loading")}</LoadingState>}>
            <KubernetesTrustRolloutsPanel
              knownClusters={[
                ...new Set([...(trustBundleSupport?.controllers ?? []), ...(csrSupport?.controllers ?? [])].map((controller) => controller.cluster_id)),
              ].sort()}
            />
          </Suspense>
          <section aria-labelledby="kubernetes-trust-bundle-heading" className="grid gap-3 border-y border-border py-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 id="kubernetes-trust-bundle-heading" className="text-title font-semibold">
                  {t("workloads.trustBundles.heading")}
                </h2>
                <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("workloads.trustBundles.description")}</p>
              </div>
              <StatusBadge vocabulary="certificate" value={kubernetesControllerBadgeValue(trustBundleSupport, Boolean(trustBundleError))} />
            </div>
            {trustBundleError && <ErrorState title={t("workloads.trustBundles.errorTitle")}>{trustBundleError}</ErrorState>}
            <KubernetesControllerState
              kind="trust-bundle"
              report={trustBundleSupport}
              failed={Boolean(trustBundleError)}
              loading={trustBundleQuery.loading}
              onRefresh={trustBundleQuery.refetch}
            />
            <div className="ui-panel grid gap-4 p-comfortable">
              <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
                <div>
                  <p className="text-xs font-semibold text-muted-foreground">{t("workloads.trustBundles.capability")}</p>
                  <p className="mt-1 font-mono text-sm">{plainCapability(trustBundleSupport?.capability) || translateNow("source.cap.k8s.07.5ce4e8b7f7")}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-muted-foreground">{t("workloads.trustBundles.apiGroup")}</p>
                  <p className="mt-1 font-mono text-sm">{trustBundleSupport?.api_version ?? translateNow("source.trstctl.com.v1alpha1.01c465ebb8")}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-muted-foreground">{t("workloads.trustBundles.resource")}</p>
                  <p className="mt-1 font-mono text-sm">{trustBundleSupport?.resource ?? translateNow("source.trustbundles.6a2792b01d")}</p>
                </div>
                <div>
                  <p className="text-xs font-semibold text-muted-foreground">{t("workloads.trustBundles.generated")}</p>
                  <p className="mt-1 text-sm">
                    {trustBundleSupport ? formatDate(trustBundleSupport.generated_at) : trustBundleError ? "—" : t("workloads.trustBundles.loading")}
                  </p>
                </div>
              </div>
              <div className="grid gap-3 lg:grid-cols-3">
                <div>
                  <h3 className="text-sm font-semibold">{t("workloads.trustBundles.targets")}</h3>
                  <ul className="mt-2 grid gap-1 text-sm text-muted-foreground">
                    {(trustBundleSupport?.distribution_targets ?? []).map((target) => (
                      <li key={target}>{target}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="text-sm font-semibold">{t("workloads.trustBundles.controllerControls")}</h3>
                  <ul className="mt-2 grid gap-1 text-sm text-muted-foreground">
                    {(trustBundleSupport?.architecture_controls ?? []).slice(0, 4).map((control) => (
                      <li key={control}>{control}</li>
                    ))}
                    {(trustBundleSupport?.architecture_controls?.length ?? 0) > 4 && (
                      <li>{t("showMore.andMore", { count: (trustBundleSupport?.architecture_controls?.length ?? 0) - 4 })}</li>
                    )}
                  </ul>
                </div>
                <div>
                  <h3 className="text-sm font-semibold">{t("workloads.trustBundles.rbac")}</h3>
                  <ul className="mt-2 grid gap-1 text-sm text-muted-foreground">
                    {(trustBundleSupport?.rbac_rules ?? []).map((rule) => (
                      <li key={`${rule.api_group}:${rule.resource}`} className="font-mono text-xs">
                        {rule.resource}: {rule.verbs.join(", ")}
                      </li>
                    ))}
                    {!trustBundleSupport && <li className="font-mono text-xs">{t("workloads.trustBundles.statusFallback")}</li>}
                  </ul>
                </div>
              </div>
              <div className="grid gap-3 lg:grid-cols-2">
                <div>
                  <h3 className="text-sm font-semibold">{t("workloads.trustBundles.statusFields")}</h3>
                  <p className="mt-1 text-sm text-muted-foreground">
                    {(trustBundleSupport?.status_fields ?? ["status.targets", "status.bundleSHA256"]).join(", ")}
                  </p>
                </div>
                {trustBundleSupport?.residuals?.length ? (
                  <div className="rounded-md border border-border p-3 text-sm">
                    <p className="font-semibold">{t("workloads.trustBundles.residuals")}</p>
                    <p className="mt-1 text-muted-foreground">{trustBundleSupport.residuals.join("; ")}</p>
                  </div>
                ) : null}
              </div>
            </div>
          </section>
        </div>
      </details>

      <details className="group border-y border-border py-3">
        <summary className="cursor-pointer font-semibold text-foreground marker:text-muted-foreground">{t("workloads.advanced.leasesSummary")}</summary>
        <div className="mt-3">
          <section aria-labelledby="lease-heading" className="grid gap-3 border-y border-border py-4">
            <div>
              <h2 id="lease-heading" className="text-title font-semibold">
                {t("workloads.leases.heading")}
              </h2>
              <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("workloads.leases.description")}</p>
            </div>
            <ol className="grid gap-2 rounded-md border border-border p-3 text-sm md:grid-cols-3">
              <li>
                <p className="font-medium">{t("workloads.leases.timelineIssued")}</p>
                <p className="text-muted-foreground">{t("workloads.leases.timelineIssuedDescription")}</p>
              </li>
              <li>
                <p className="font-medium">{t("workloads.leases.timelineRenew")}</p>
                <p className="text-muted-foreground">{t("workloads.leases.timelineRenewDescription")}</p>
              </li>
              <li>
                <p className="font-medium">{t("workloads.leases.timelineExpires")}</p>
                <p className="text-muted-foreground">{t("workloads.leases.timelineExpiresDescription")}</p>
              </li>
            </ol>

            <LeaseRequestHistory
              key={interruptedLease ? "interrupted" : "normal"}
              interrupted={!!interruptedLease}
              requestID={interruptedLease?.id}
              disabled={busy !== null}
              onInspect={(result) => {
                upsertLease(result);
                setLeaseLookupID(result.id);
                setLeaseError(null);
                if (interruptedLease?.id === result.id) setInterruptedLease(null);
              }}
            />
            <form aria-labelledby="lease-issue-heading" className="ui-panel grid gap-3 p-comfortable" onSubmit={issueLease}>
              <div>
                <h3 id="lease-issue-heading" className="text-title font-semibold">
                  {t("workloads.leases.issueHeading")}
                </h3>
                <p className="mt-1 text-sm text-muted-foreground">{t("workloads.leases.issueDescription")}</p>
              </div>
              <div className="grid gap-3 md:grid-cols-[1fr_1fr_10rem_auto]">
                <label className="grid gap-1 text-sm font-medium">
                  {t("workloads.leases.provider")}
                  <input
                    className="ui-input"
                    disabled={!!interruptedLease || busy === "issue"}
                    value={provider}
                    onChange={(event) => setProvider(event.target.value)}
                    required
                  />
                </label>
                <label className="grid gap-1 text-sm font-medium">
                  {t("workloads.leases.role")}
                  <input
                    className="ui-input"
                    disabled={!!interruptedLease || busy === "issue"}
                    value={role}
                    onChange={(event) => setRole(event.target.value)}
                    required
                  />
                </label>
                <label className="grid gap-1 text-sm font-medium">
                  {t("workloads.leases.ttlSeconds")}
                  <input
                    className="ui-input"
                    type="number"
                    min={60}
                    max={86400}
                    disabled={!!interruptedLease || busy === "issue"}
                    value={ttlSeconds}
                    onChange={(event) => setTtlSeconds(Number(event.target.value))}
                    required
                  />
                </label>
                {canIssueLeases ? (
                  <Button type="submit" className="self-end" disabled={busy === "issue"}>
                    {busy === "issue" ? <RefreshCw className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Plus className="h-4 w-4" aria-hidden="true" />}
                    {interruptedLease ? t("secrets.dynamic.retry") : t("workloads.leases.issueButton")}
                  </Button>
                ) : null}
              </div>
              {interruptedLease ? (
                <Button
                  type="button"
                  variant="ghost"
                  disabled={busy === "issue"}
                  onClick={() => {
                    setInterruptedLease(null);
                    setLeaseError(null);
                  }}
                >
                  {t("secrets.history.forget")}
                </Button>
              ) : null}
            </form>

            <Card>
              <form aria-label={t("workloads.leases.loadHeading")} className="grid gap-3 p-comfortable" onSubmit={loadLease}>
                <div>
                  <h3 className="text-title font-semibold">{t("workloads.leases.loadHeading")}</h3>
                  <p className="mt-1 text-sm text-muted-foreground">{t("workloads.leases.loadDescription")}</p>
                </div>
                <div className="flex flex-wrap items-end gap-3">
                  <Field label={t("workloads.leases.lookupID")} className="min-w-64 flex-1" required>
                    {(field) => <Input {...field} value={leaseLookupID} onChange={(event) => setLeaseLookupID(event.target.value)} required />}
                  </Field>
                  <Button type="submit" variant="outline" disabled={busy?.startsWith("load:") || !leaseLookupID.trim()}>
                    {t("workloads.leases.loadButton")}
                  </Button>
                </div>
              </form>
            </Card>

            {leaseError && <ErrorState title={t("workloads.leases.errorTitle")}>{leaseError}</ErrorState>}

            {leaseCredential && leases.some((item) => item.id === leaseCredential.id && item.state === "active") ? (
              <RevealPanel
                title={t("secrets.dynamic.credentialTitle", { id: leaseCredential.id })}
                value={leaseCredential.value}
                onDismiss={() => setLeaseCredential(null)}
              >
                {t("secrets.dynamic.credentialHelp")}
              </RevealPanel>
            ) : null}

            <div className="ui-panel overflow-x-auto">
              <table className="ui-table min-w-232">
                <caption className="sr-only">{t("workloads.leases.heading")}</caption>
                <thead>
                  <tr>
                    <th scope="col">{t("workloads.leases.leaseColumn")}</th>
                    <th scope="col">{t("workloads.leases.provider")}</th>
                    <th scope="col">{t("workloads.leases.role")}</th>
                    <th scope="col">{t("workloads.leases.stateColumn")}</th>
                    <th scope="col">{t("workloads.leases.issuedColumn")}</th>
                    <th scope="col">{t("workloads.leases.expiresColumn")}</th>
                    <th scope="col">{t("workloads.leases.actionsColumn")}</th>
                  </tr>
                </thead>
                <tbody>
                  {leases.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="text-muted-foreground">
                        {t("workloads.leases.empty")}
                      </td>
                    </tr>
                  ) : (
                    leases.map((lease) => (
                      <tr key={lease.id} className="align-top">
                        <td className="font-mono text-xs">{lease.id}</td>
                        <td>{lease.provider}</td>
                        <td>{lease.role}</td>
                        <td>
                          <StatusBadge vocabulary="certificate" value={lease.state} />
                          {lease.state === "revoked" ? (
                            <p className="mt-1 text-xs text-muted-foreground" aria-live="polite">
                              {lease.revocation_status === "completed"
                                ? t("workloads.leases.removalCompleted")
                                : lease.revocation_status === "failed"
                                  ? t("workloads.leases.removalFailed")
                                  : t("workloads.leases.removalPending")}
                            </p>
                          ) : null}
                        </td>
                        <td>{lease.state === "pending" || lease.state === "failed" ? t("secrets.history.unissued") : formatDate(lease.issued_at)}</td>
                        <td>{formatDate(lease.expires_at)}</td>
                        <td>
                          <div className="flex flex-wrap gap-2">
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={busy === `refresh:${lease.id}`}
                              aria-label={t("workloads.leases.refreshAria", { id: lease.id })}
                              onClick={() => void refreshLease(lease.id)}
                            >
                              <RefreshCw className={busy === `refresh:${lease.id}` ? "h-4 w-4 animate-spin" : "h-4 w-4"} aria-hidden="true" />
                              {t("workloads.leases.refreshButton")}
                            </Button>
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={busy === `renew:${lease.id}` || lease.state !== "active" || !(Date.parse(lease.expires_at) > leaseNow)}
                              onClick={() => void renewLease(lease.id)}
                            >
                              <RefreshCw className={busy === `renew:${lease.id}` ? "h-4 w-4 animate-spin" : "h-4 w-4"} aria-hidden="true" />
                              {t("workloads.leases.renewButton")}
                            </Button>
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={
                                busy === `revoke:${lease.id}` ||
                                (lease.state !== "active" && !(lease.state === "revoked" && lease.revocation_status === "failed"))
                              }
                              aria-label={
                                lease.state === "revoked"
                                  ? t("workloads.leases.retryRemovalAria", { id: lease.id })
                                  : t("workloads.leases.revokeAria", { id: lease.id })
                              }
                              onClick={() => void revokeLease(lease.id)}
                            >
                              <Ban className="h-4 w-4" aria-hidden="true" />
                              {lease.state === "revoked" ? t("workloads.leases.retryRemovalButton") : t("workloads.leases.revokeButton")}
                            </Button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <UnavailableState title={t("workloads.leases.historyUnavailableTitle")}>{t("workloads.leases.historyUnavailableDescription")}</UnavailableState>
          </section>
        </div>
      </details>

      <section aria-labelledby="attestation-heading" className="grid gap-3 border-y border-border py-4">
        <div>
          <h2 id="attestation-heading" className="text-title font-semibold">
            {t("workloads.attestation.heading")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("workloads.attestation.description")}</p>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            onClick={() => void readTrustSources().catch((err) => setTrustSourceError(apiProblemMessage(err, trustSourceLoadErrorFallback)))}
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            {t("workloads.attestation.refreshTrustSources")}
          </Button>
          {canManageTrust && attesterTrustSources.length > 0 ? (
            <Button
              type="button"
              variant="outline"
              aria-expanded={showTrustSourceRotation}
              aria-controls="attester-trust-rotate-form"
              onClick={() => setShowTrustSourceRotation((visible) => !visible)}
            >
              {t("workloads.attestation.rotateTrustSource")}
            </Button>
          ) : null}
          {canIssueCertificates ? (
            <Button
              type="button"
              variant="outline"
              aria-expanded={showAttestedIssue}
              aria-controls="attested-svid-issue-form"
              onClick={() => setShowAttestedIssue((visible) => !visible)}
            >
              {t("workloads.attestation.issueButton")}
            </Button>
          ) : null}
        </div>

        {canManageTrust && showTrustSourceSetup ? (
          <form
            id="attester-trust-source-form"
            aria-labelledby="attester-trust-source-heading"
            className="ui-panel grid max-w-3xl gap-3 p-comfortable"
            onSubmit={createAttesterTrustSource}
          >
            <div>
              <h3 id="attester-trust-source-heading" className="text-title font-semibold">
                {t("workloads.attestation.trustSourceHeading")}
              </h3>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <label className="grid gap-1 text-sm font-medium">
                {t("workloads.attestation.trustSourceName")}
                <input className="ui-input" name="name" placeholder={translateNow("source.prod.k8s.42d6181646")} required />
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {t("workloads.attestation.trustSourceMethod")}
                <select
                  className="ui-input"
                  name="method"
                  value={trustSourceMethod}
                  onChange={(event) => setTrustSourceMethod(event.target.value as TrustSourceMethod)}
                >
                  {attesterMethods.map((method) => (
                    <option key={method.value} value={method.value}>
                      {t(method.labelKey)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {t("workloads.attestation.issuer")}
                <input className="ui-input" name="issuer" placeholder={translateNow("source.https.kubernetes.default.svc.1710ce7a0d")} />
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {t("workloads.attestation.audience")}
                <input className="ui-input" name="audience" placeholder={translateNow("source.trstctl.74de2c6ee4")} />
              </label>
            </div>
            <label className="grid gap-1 text-sm font-medium">
              {t("workloads.attestation.jwks")}
              <textarea className="ui-input min-h-24 font-mono text-xs" name="jwks" placeholder='{"keys":[...]}' />
            </label>
            <label className="grid gap-1 text-sm font-medium">
              {t("workloads.attestation.rootCerts")}
              <textarea
                className="ui-input min-h-24 font-mono text-xs"
                name="root_certs_pem"
                placeholder={translateNow("source.begin.certificate.ddddb6cbd3")}
              />
            </label>
            {trustSourceMethod === "k8s_sat" ? (
              <div className="grid gap-3 md:grid-cols-2">
                <label className="grid gap-1 text-sm font-medium">
                  {t("workloads.trustActions.namespaces")}
                  <Input className="font-mono text-xs" name="allowed_namespaces" />
                </label>
                <label className="grid gap-1 text-sm font-medium">
                  {t("workloads.trustActions.serviceAccounts")}
                  <Input className="font-mono text-xs" name="allowed_service_accounts" />
                  <span className="text-xs font-normal text-muted-foreground">{t("workloads.trustActions.serviceAccountsHelp")}</span>
                </label>
              </div>
            ) : null}
            {cloudAccountMethods.includes(trustSourceMethod) ? (
              <label className="grid gap-1 text-sm font-medium">
                {t("workloads.attestation.allowedAccounts")}
                <input className="ui-input font-mono text-xs" name="allowed_accounts" required />
                <span className="text-xs font-normal text-muted-foreground">{t("workloads.attestation.allowedAccountsHelp")}</span>
              </label>
            ) : null}
            {trustSourceMethod === "github_oidc" ? (
              <div className="grid gap-3 md:grid-cols-2">
                <Field label={t("workloads.attestation.allowedOwnerIDs")} error={githubPinErrors.allowed_owner_ids}>
                  {(control) => <Input {...control} name="allowed_owner_ids" />}
                </Field>
                <Field label={t("workloads.attestation.allowedRepositoryIDs")} error={githubPinErrors.allowed_repository_ids}>
                  {(control) => <Input {...control} name="allowed_repository_ids" />}
                </Field>
                <p className="text-xs text-muted-foreground md:col-span-2">{t("workloads.attestation.githubIDPinHelp")}</p>
                <label className="grid gap-1 text-sm font-medium md:col-span-2">
                  {t("workloads.attestation.allowedOwners")}
                  <input className="ui-input" name="allowed_owners" placeholder={translateNow("workloads.attestation.allowedOwnersPlaceholder")} />
                  <span className="text-xs font-normal text-muted-foreground">{t("workloads.attestation.allowedOwnersHelp")}</span>
                </label>
                <label className="flex items-center gap-2 self-end text-sm font-medium md:col-span-2">
                  <input className="h-4 w-4" type="checkbox" name="self_authenticating" />
                  {t("workloads.attestation.selfAuthenticating")}
                </label>
                <p className="text-xs text-muted-foreground md:col-span-2">{t("workloads.attestation.selfAuthenticatingHelp")}</p>
              </div>
            ) : null}
            <div className="grid gap-3 md:grid-cols-[1fr_auto]">
              <label className="grid gap-1 text-sm font-medium">
                {t("workloads.attestation.expectedNonce")}
                <input className="ui-input font-mono text-xs" name="expected_nonce_base64" />
              </label>
              <label className="flex items-center gap-2 self-end text-sm font-medium">
                <input className="h-4 w-4" type="checkbox" name="enabled" defaultChecked />
                {t("workloads.attestation.enabled")}
              </label>
            </div>
            <Button type="submit" className="justify-self-start" disabled={busy === "trust-create"}>
              {busy === "trust-create" ? <RefreshCw className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Plus className="h-4 w-4" aria-hidden="true" />}
              {t("workloads.attestation.createTrustSource")}
            </Button>
          </form>
        ) : null}

        {canManageTrust && showTrustSourceRotation ? (
          <form
            id="attester-trust-rotate-form"
            aria-labelledby="attester-trust-rotate-heading"
            className="ui-panel grid max-w-3xl gap-3 p-comfortable"
            onSubmit={rotateAttesterTrustSource}
          >
            <div>
              <h3 id="attester-trust-rotate-heading" className="text-title font-semibold">
                {t("workloads.attestation.rotateHeading")}
              </h3>
            </div>
            <label className="grid gap-1 text-sm font-medium">
              {t("workloads.attestation.trustSource")}
              <select
                className="ui-input"
                name="trust_source_id"
                value={rotateTrustSourceID}
                onChange={(event) => setRotateTrustSourceID(event.target.value)}
                disabled={attesterTrustSources.length === 0}
              >
                {attesterTrustSources.length === 0 ? (
                  <option value="">{t("workloads.attestation.noTrustSource")}</option>
                ) : (
                  attesterTrustSources.map((source) => (
                    <option key={source.id} value={source.id}>
                      {source.name}
                    </option>
                  ))
                )}
              </select>
            </label>
            <label className="grid gap-1 text-sm font-medium">
              {t("workloads.attestation.rotationJwks")}
              <textarea className="ui-input min-h-20 font-mono text-xs" name="jwks" placeholder='{"keys":[...]}' />
            </label>
            <label className="grid gap-1 text-sm font-medium">
              {t("workloads.attestation.rotationRootCerts")}
              <textarea
                className="ui-input min-h-20 font-mono text-xs"
                name="root_certs_pem"
                placeholder={translateNow("source.begin.certificate.ddddb6cbd3")}
              />
            </label>
            <label className="grid gap-1 text-sm font-medium">
              {t("workloads.attestation.rotationNonce")}
              <input className="ui-input font-mono text-xs" name="expected_nonce_base64" />
            </label>
            <label className="grid gap-1 text-sm font-medium">
              {t("workloads.attestation.rotationReason")}
              <input className="ui-input" name="reason" placeholder={translateNow("source.jwks.rollover.8e2a5cc316")} />
            </label>
            <Button type="submit" className="justify-self-start" disabled={!rotateTrustSourceID || busy?.startsWith("trust-rotate:")}>
              {busy?.startsWith("trust-rotate:") ? (
                <RefreshCw className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <RotateCw className="h-4 w-4" aria-hidden="true" />
              )}
              {t("workloads.attestation.rotateTrustSource")}
            </Button>
          </form>
        ) : null}

        {trustSourceError && <ErrorState title={t("workloads.attestation.errorTitle")}>{trustSourceError}</ErrorState>}
        <ScrollableTableRegion className="ui-panel" label={t("workloads.attestation.caption")}>
          <table className="ui-table min-w-5xl">
            <caption className="sr-only">{t("workloads.attestation.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("workloads.attestation.nameColumn")}</th>
                <th scope="col">{t("workloads.attestation.methodColumn")}</th>
                <th scope="col">{t("workloads.attestation.issuer")}</th>
                <th scope="col">{t("workloads.attestation.statusColumn")}</th>
                <th scope="col">{t("workloads.leases.actionsColumn")}</th>
              </tr>
            </thead>
            <tbody>
              {attesterTrustSources.length === 0 ? (
                <tr>
                  <td colSpan={5} className="text-muted-foreground">
                    {t("workloads.attestation.empty")}
                  </td>
                </tr>
              ) : (
                attesterTrustSources.map((source) => (
                  <tr key={source.id} className="align-top">
                    <td>
                      <div className="grid gap-1">
                        <span className="font-medium">{source.name}</span>
                        <span className="font-mono text-xs text-muted-foreground">{source.id}</span>
                      </div>
                    </td>
                    <td>{source.method}</td>
                    <td className="max-w-[16rem] truncate">{source.issuer || source.audience || "-"}</td>
                    <td>
                      <div className="grid gap-1">
                        {trustSourceStatusBadge(source, {
                          pending: t("workloads.attestation.statusPending"),
                          review: t("workloads.attestation.statusReviewRequired"),
                          revoked: t("workloads.attestation.statusRevoked"),
                          disabled: t("workloads.attestation.statusDisabled"),
                          enabled: t("workloads.attestation.statusEnabled"),
                          pinRequired: t("workloads.attestation.githubIDPinRequired"),
                          accountsRequired: t("workloads.attestation.accountsRequired"),
                        })}
                        {source.admin_review_required ? (
                          <span className="text-xs text-muted-foreground">{t("workloads.attestation.reviewRemediation")}</span>
                        ) : null}
                        {source.immutable_pin_required && !source.revoked_at && !source.authority_pending ? (
                          <span className="text-xs text-muted-foreground">{t("workloads.attestation.githubIDPinRemediation")}</span>
                        ) : null}
                        {source.account_binding_required && !source.revoked_at && !source.authority_pending ? (
                          <span className="text-xs text-muted-foreground">{t("workloads.attestation.accountsRemediation")}</span>
                        ) : null}
                        <span className="text-xs text-muted-foreground">
                          {t("workloads.attestation.versionColumn")} {source.rotation_version} · {t("workloads.attestation.lastRotatedColumn")}{" "}
                          {formatDate(source.last_rotated_at || source.updated_at)}
                        </span>
                      </div>
                    </td>
                    <td>
                      {canManageTrust ? (
                        <div className="flex flex-wrap gap-2">
                          {source.admin_review_required && !source.immutable_pin_required && !source.account_binding_required && !source.revoked_at ? (
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={busy === `trust-review:${source.id}`}
                              onClick={() => setReviewTrustSource(source)}
                            >
                              {t("workloads.attestation.reviewButton")}
                            </Button>
                          ) : null}
                          <TrustSourceActions source={source} onChanged={upsertTrustSource} />
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={busy === `trust-revoke:${source.id}` || Boolean(source.revoked_at)}
                            onClick={() => void revokeAttesterTrustSource(source)}
                          >
                            <Ban className="h-4 w-4" aria-hidden="true" />
                            {t("workloads.attestation.revokeButton")}
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={busy === `trust-delete:${source.id}`}
                            onClick={() => void deleteAttesterTrustSource(source)}
                          >
                            <Trash2 className="h-4 w-4" aria-hidden="true" />
                            {t("workloads.attestation.offboardButton")}
                          </Button>
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </ScrollableTableRegion>

        {reviewTrustSource ? (
          <Dialog
            open
            role="alertdialog"
            titleId="attester-trust-review-heading"
            descriptionId="attester-trust-review-description"
            onClose={() => {
              if (!busy) setReviewTrustSource(null);
            }}
            closeOnBackdropClick={false}
            className="fixed inset-0 z-50 flex items-center justify-center p-4"
            overlayClassName="absolute inset-0 bg-black/55"
            panelClassName="relative w-full max-w-2xl rounded-panel border border-border bg-card p-5 shadow-elevation2"
          >
            <h2 id="attester-trust-review-heading" className="text-title font-semibold">
              {t("workloads.attestation.reviewHeading", { name: reviewTrustSource.name })}
            </h2>
            <p id="attester-trust-review-description" className="mt-1 text-sm text-muted-foreground">
              {t("workloads.attestation.reviewDescription")}
            </p>
            <pre className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-panel border border-border bg-muted p-3 text-xs">
              {JSON.stringify(
                {
                  id: reviewTrustSource.id,
                  name: reviewTrustSource.name,
                  method: reviewTrustSource.method,
                  issuer: reviewTrustSource.issuer,
                  audience: reviewTrustSource.audience,
                  jwks: reviewTrustSource.jwks,
                  root_certs_pem: reviewTrustSource.root_certs_pem,
                  expected_nonce_base64: reviewTrustSource.expected_nonce_base64,
                  self_authenticating: reviewTrustSource.self_authenticating,
                  allowed_owners: reviewTrustSource.allowed_owners,
                  allowed_owner_ids: reviewTrustSource.allowed_owner_ids,
                  allowed_repository_ids: reviewTrustSource.allowed_repository_ids,
                  allowed_accounts: reviewTrustSource.allowed_accounts,
                  allowed_namespaces: reviewTrustSource.allowed_namespaces,
                  allowed_service_accounts: reviewTrustSource.allowed_service_accounts,
                  configured_enabled: reviewTrustSource.configured_enabled,
                },
                null,
                2,
              )}
            </pre>
            <div className="mt-4 flex flex-wrap gap-2">
              <Button type="button" disabled={busy !== null} onClick={() => void reviewAttesterTrustSource(reviewTrustSource)}>
                {t("workloads.attestation.reviewConfirm")}
              </Button>
              <Button type="button" variant="outline" disabled={busy !== null} onClick={() => setReviewTrustSource(null)}>
                {t("workloads.attestation.reviewCancel")}
              </Button>
            </div>
          </Dialog>
        ) : null}

        {!hasEnabledTrustSource ? <p className="text-sm text-muted-foreground">{t("workloads.attestation.addTrustBeforeIssue")}</p> : null}

        {showAttestedIssue ? (
          <AttestedSVIDWorkflow
            onIssued={upsertAttestedSVID}
            onFailure={(method, message) => setAttestationFailures((current) => [{ method, message, at: new Date().toISOString() }, ...current].slice(0, 5))}
          />
        ) : null}
        {attestedSVIDs.length > 0 || attestationFailures.length > 0 ? <AttesterBreakdown rows={attestedSVIDs} failures={attestationFailures} /> : null}
        {attestedSVIDs.length > 0 ? (
          <ScrollableTableRegion className="ui-panel" label={t("workloads.attestation.outcomesCaption")}>
            <table className="ui-table min-w-232">
              <caption className="sr-only">{t("workloads.attestation.outcomesCaption")}</caption>
              <thead>
                <tr>
                  <th scope="col">{translateNow("source.credential.b1c42b3ce1")}</th>
                  <th scope="col">{translateNow("source.subject.6897128384")}</th>
                  <th scope="col">{translateNow("source.method.52a0f9b65b")}</th>
                  <th scope="col">{translateNow("source.selectors.d27e6f722c")}</th>
                  <th scope="col">{translateNow("source.verified.4f7838402f")}</th>
                  <th scope="col">{translateNow("source.expires.f6725f3af0")}</th>
                </tr>
              </thead>
              <tbody>
                {attestedSVIDs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="text-muted-foreground">
                      {translateNow("source.no.attested.svid.has.been.issued.in.this.b.8fee10fc2a")}
                    </td>
                  </tr>
                ) : (
                  attestedSVIDs.map((row) => (
                    <tr key={row.credential_id} className="align-top">
                      <td className="font-mono text-xs">{row.credential_id}</td>
                      <td>{row.subject}</td>
                      <td>{row.attestation.method}</td>
                      <td>{row.attestation.selectors.join(", ") || "-"}</td>
                      <td>{formatDate(row.attestation.verified_at)}</td>
                      <td>{formatDate(row.not_after)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </ScrollableTableRegion>
        ) : null}
        <EphemeralCredentialWorkflow />
        <UnavailableState title={translateNow("source.raw.attestation.evidence.stays.out.of.the.6ffaf184fc")}>
          {translateNow("source.submitted.proof.fields.are.cleared.after.i.b9215d2471")}
        </UnavailableState>
      </section>

      <BrokerIdentityWorkflow />
      <OIDCIssuerPanel />
    </section>
  );
}

function leaseMetadataOnly(lease: DynamicLease): DynamicLease {
  return {
    id: lease.id,
    provider: lease.provider,
    role: lease.role,
    state: lease.state,
    issued_at: lease.issued_at,
    expires_at: lease.expires_at,
    hard_expires_at: lease.hard_expires_at,
    revocation_status: lease.revocation_status,
    revoked_at: lease.revoked_at,
    revocation_completed_at: lease.revocation_completed_at,
  };
}

function attestedSVIDMetadataOnly(svid: AttestedSVID): AttestedSVIDRow {
  return {
    credential_id: svid.credential_id,
    subject: svid.subject,
    not_after: svid.not_after,
    attestation: attestationMetadataOnly(svid.attestation),
  };
}

function attestationMetadataOnly(attestation: Attestation): SafeAttestation {
  return {
    id: attestation.id,
    method: attestation.method,
    subject: attestation.subject,
    selectors: [...attestation.selectors],
    verified_at: attestation.verified_at,
  };
}

function trustSourceStatusBadge(source: WorkloadAttesterTrustSource, labels: TrustSourceStatusLabels) {
  if (source.authority_pending) return <StatusBadge value="pending" label={labels.pending} tone="warning" />;
  if (source.revoked_at) return <StatusBadge value="revoked" label={labels.revoked} tone="critical" />;
  if (source.admin_review_required) return <StatusBadge value="review" label={labels.review} tone="warning" />;
  if (!source.enabled) return <StatusBadge value="disabled" label={labels.disabled} tone="neutral" />;
  if (source.immutable_pin_required) return <StatusBadge value="pin-required" label={labels.pinRequired} tone="warning" />;
  if (source.account_binding_required) return <StatusBadge value="accounts-required" label={labels.accountsRequired} tone="warning" />;
  return <StatusBadge value="active" label={labels.enabled} tone="success" />;
}

function trustSourceRequestFromForm(data: FormData, method: TrustSourceMethod): WorkloadAttesterTrustSourceRequest {
  const input: WorkloadAttesterTrustSourceRequest = {
    name: formString(data, "name"),
    method,
    enabled: data.get("enabled") === "on",
  };
  const issuer = formString(data, "issuer");
  if (issuer) input.issuer = issuer;
  const audience = formString(data, "audience");
  if (audience) input.audience = audience;
  const jwks = parseOptionalJSONObject(formString(data, "jwks"), "Trust source JWKS JSON");
  if (jwks) input.jwks = jwks;
  const roots = parsePEMList(formString(data, "root_certs_pem"));
  if (roots.length > 0) input.root_certs_pem = roots;
  const expectedNonce = formString(data, "expected_nonce_base64");
  if (expectedNonce) input.expected_nonce_base64 = expectedNonce;
  if (method === "github_oidc") {
    const owners = splitFormList(data, "allowed_owners").map((owner) => owner.toLowerCase());
    if (owners.length > 0) input.allowed_owners = owners;
    if (data.get("self_authenticating") === "on") input.self_authenticating = true;
  }
  if (cloudAccountMethods.includes(method)) input.allowed_accounts = splitFormList(data, "allowed_accounts");
  if (method === "k8s_sat") {
    const namespaces = splitFormList(data, "allowed_namespaces");
    if (namespaces.length > 0) input.allowed_namespaces = namespaces;
    const accounts = splitFormList(data, "allowed_service_accounts");
    if (accounts.length > 0) input.allowed_service_accounts = accounts;
  }
  return input;
}

function splitFormList(data: FormData, name: string): string[] {
  return formString(data, name)
    .split(/[\s,]+/)
    .filter(Boolean);
}

function trustSourceRotateRequestFromForm(data: FormData): WorkloadAttesterTrustSourceRotateRequest {
  const input: WorkloadAttesterTrustSourceRotateRequest = {};
  const issuer = formString(data, "issuer");
  if (issuer) input.issuer = issuer;
  const audience = formString(data, "audience");
  if (audience) input.audience = audience;
  const jwks = parseOptionalJSONObject(formString(data, "jwks"), "Rotation JWKS JSON");
  if (jwks) input.jwks = jwks;
  const roots = parsePEMList(formString(data, "root_certs_pem"));
  if (roots.length > 0) input.root_certs_pem = roots;
  const expectedNonce = formString(data, "expected_nonce_base64");
  if (expectedNonce) input.expected_nonce_base64 = expectedNonce;
  const reason = formString(data, "reason");
  if (reason) input.reason = reason;
  return input;
}

function parseOptionalJSONObject(value: string, label: string): Record<string, unknown> | undefined {
  if (!value) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error(`${label} must be valid JSON`);
  }
  if (parsed == null || Array.isArray(parsed) || typeof parsed !== "object") {
    throw new Error(`${label} must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function parsePEMList(value: string): string[] {
  if (!value) return [];
  const certificates = value.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (certificates) return certificates.map((cert) => cert.trim()).filter(Boolean);
  return value
    .split(/\n\s*\n/)
    .map((cert) => cert.trim())
    .filter(Boolean);
}

function formString(data: FormData, name: string): string {
  const value = data.get(name);
  return typeof value === "string" ? value.trim() : "";
}

export function AttesterBreakdown({ rows, failures }: { rows: AttestedSVIDRow[]; failures: AttestationFailure[] }) {
  const { formatDateTime: formatDate } = useTranslation();
  const breakdown = attesterBreakdown(rows, failures);
  if (breakdown.length === 0) return null;
  return (
    <div className="grid gap-3">
      <div className="ui-panel overflow-x-auto">
        <table className="ui-table min-w-160">
          <caption className="sr-only">{translateNow("workloads.attesterBreakdown.caption")}</caption>
          <thead>
            <tr>
              <th scope="col">{translateNow("workloads.attesterBreakdown.method")}</th>
              <th scope="col">{translateNow("workloads.attesterBreakdown.issued")}</th>
              <th scope="col">{translateNow("workloads.attesterBreakdown.refused")}</th>
              <th scope="col">{translateNow("workloads.attesterBreakdown.lastVerified")}</th>
            </tr>
          </thead>
          <tbody>
            {breakdown.map((row) => (
              <tr key={row.method}>
                <td className="font-medium">{row.method}</td>
                <td>
                  <Num>{String(row.issued)}</Num>
                </td>
                <td>
                  {row.failures > 0 ? (
                    <StatusBadge
                      vocabulary="lifecycle"
                      value="failed"
                      label={translateNow("workloads.attesterBreakdown.refusedCount", { count: String(row.failures) })}
                      tone="critical"
                    />
                  ) : (
                    <Num>0</Num>
                  )}
                </td>
                <td>{row.lastVerifiedAt ? formatDate(row.lastVerifiedAt) : translateNow("workloads.attesterBreakdown.never")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {failures.length > 0 ? (
        <div className="ui-panel grid gap-2 p-3 text-sm">
          <p className="font-medium">{translateNow("workloads.attesterBreakdown.refusalsTitle")}</p>
          <p className="text-caption text-muted-foreground">{translateNow("workloads.attesterBreakdown.refusalsScope")}</p>
          <ul className="grid gap-1">
            {failures.map((failure) => (
              <li key={`${failure.at}-${failure.method}`} className="flex flex-wrap gap-2">
                <span className="font-mono text-xs">{failure.method}</span>
                <span className="text-muted-foreground">{formatDate(failure.at)}</span>
                <span>{failure.message}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
