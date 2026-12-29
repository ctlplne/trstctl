import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { KeyRound, Loader2, RefreshCw, ShieldOff, UserCog, UserX, X } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { AgentHeldJobs } from "@/pages/agents/AgentHeldJobs";
import { hasPermission } from "@/lib/access";
import { useCan } from "@/components/rbac";
import { useAuth } from "@/auth/AuthProvider";
import { AgentRollout } from "./AgentRollout";
import { rolloutWords } from "./agentRolloutWords";
import { CredentialChip } from "@/components/CredentialChip";
import { AgentInstallInstructions } from "@/components/AgentInstallInstructions";
import { HostDeployChoice } from "@/components/HostDeployChoice";
import { AgentChannelSetup } from "@/components/AgentChannelSetup";
import { HostRenewalGuide } from "@/components/HostRenewalGuide";
import { Dialog } from "@/components/Dialog";
import { useToast } from "@/components/ToastProvider";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Checkbox } from "@/components/ui/checkbox";
import { PageHeader } from "@/components/PageHeader";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { DataGridToolbar } from "@/components/DataGridToolbar";
import { useLinkedSearch } from "@/lib/linkedSearch";
import { api, type Agent, type AgentJobPosture, type AgentUpgradeCampaign, type EnrollmentPlanPreview, type EnrollmentToken } from "@/lib/api";
import { optionalApiCall } from "@/lib/optionalApi";
import { buildAgentInstallPlan } from "@/lib/agentInstall";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { who } from "@/lib/people";

const certRevocationReasons = [
  "unspecified",
  "keyCompromise",
  "caCompromise",
  "affiliationChanged",
  "superseded",
  "cessationOfOperation",
  "certificateHold",
  "privilegeWithdrawn",
  "aaCompromise",
] as const;

// A2: the capability grants an operator can attach at enrollment. They are
// vantages, not ranks: a host agent acts on the machine it runs on, a network
// agent acts on things in its segment that cannot run an agent at all, and an
// observer (X1) watches an interface's handshakes. An agent can hold several —
// host and network together is the F5-beside-a-server case. gateway (A254)
// serves brokered access sessions and holds their upstream credentials, and a
// session observer (X5) reads its own host's TLS sessions from the TLS
// libraries.
type AgentRole = "host" | "network" | "observer" | "gateway" | "session-observer";
type AgentDisclosure = "fleet" | "trust" | "operations";

const AGENT_ROLE_CHOICES = [
  { value: "host", labelKey: "source.agent.role.host.a2r0le0003", helpKey: "source.agent.role.host.help.a2r0le0004" },
  { value: "network", labelKey: "source.agent.role.network.a2r0le0005", helpKey: "source.agent.role.network.help.a2r0le0006" },
  { value: "observer", labelKey: "agents.role.observer", helpKey: "agents.role.observer.help" },
  { value: "gateway", labelKey: "agents.role.gateway", helpKey: "agents.role.gateway.help" },
  { value: "session-observer", labelKey: "agents.role.sessionObserver", helpKey: "agents.role.sessionObserver.help" },
] as const satisfies readonly { value: AgentRole; labelKey: MessageKey; helpKey: MessageKey }[];

// A194: the agent's clock against the control plane's, as a short drift.
function clockDrift(seconds: number): string {
  const total = Math.abs(seconds);
  if (total >= 60) {
    const minutes = Math.floor(total / 60);
    return `${minutes}m ${Math.round(total - minutes * 60)}s`;
  }
  return `${total.toFixed(1)}s`;
}

function clockSkewWarning(agent: Agent): string | null {
  const skew = agent.clock_skew;
  if (!skew || skew.state !== "warning") return null;
  return skew.skew_seconds >= 0
    ? translateNow("agents.clock.ahead", { drift: clockDrift(skew.skew_seconds) })
    : translateNow("agents.clock.behind", { drift: clockDrift(skew.skew_seconds) });
}

function agentRoleLabel(role: string): string {
  if (role === "observer") return translateNow("agents.role.observer");
  if (role === "gateway") return translateNow("agents.role.gateway");
  if (role === "session-observer") return translateNow("agents.role.sessionObserver");
  return role === "network" ? translateNow("source.agent.role.network.a2r0le0005") : translateNow("source.agent.role.host.a2r0le0003");
}

// AgentRoleBadges renders what an agent's CERTIFICATE says it may do. An agent
// that has not heartbeated since roles shipped reports nothing, which is shown as
// unreported rather than as host — the console should not fill a gap in evidence
// with a guess. An operator's role change no renewal has signed yet is shown
// beside them as what the next renewal signs, never as the agent's roles.
function AgentRoleBadges({ agent }: { agent: Agent }) {
  const roles = agent.roles ?? [];
  const pending = agent.role_grant?.state === "pending" ? agent.role_grant : undefined;
  const pendingLine = pending && (
    <span className="text-xs text-status-warning">{translateNow("agents.roles.pending", { roles: pending.roles.map(agentRoleLabel).join(", ") })}</span>
  );
  if (agent.role_source !== "certificate" || roles.length === 0) {
    return (
      <span className="flex flex-col gap-1">
        <span className="text-xs text-muted-foreground">{translateNow("source.agent.role.unreported.a2r0le0009")}</span>
        {pendingLine}
      </span>
    );
  }
  return (
    <span className="flex flex-col gap-1">
      <span className="flex flex-wrap gap-1">
        {roles.map((role) => (
          <span key={role} className={role === "host" ? "text-xs font-medium text-muted-foreground" : "text-xs font-medium text-status-warning"}>
            {agentRoleLabel(role)}
          </span>
        ))}
      </span>
      {pendingLine}
    </span>
  );
}

// The sites that only this agent serves, named before the operator confirms.
function OffboardedSites({ agent }: { agent: Agent }) {
  const count = agent.sites_served?.count ?? 0;
  if (count === 0) return null;
  const names = agent.sites_served?.names ?? [];
  return (
    <div className="grid gap-1 text-sm" role="note">
      <p className="font-medium text-risk-critical">{translateNow("agents.offboard.sites", { count })}</p>
      <ul className="list-disc pl-5">
        {names.map((name) => (
          <li key={name}>{name}</li>
        ))}
      </ul>
      {names.length === 0 && <p>{translateNow("agents.offboard.sites.hidden")}</p>}
      {names.length > 0 && count > names.length && <p>{translateNow("agents.offboard.sites.more", { count: count - names.length })}</p>}
    </div>
  );
}

export function Agents() {
  const { user, loading, preview } = useAuth();
  return <ScopedAgents key={JSON.stringify([loading, preview, user?.tenant_id, user?.subject, user?.signed_in_at, user?.permissions])} />;
}

function ScopedAgents() {
  const { user } = useAuth();
  const canEnroll = useCan("agents:write");
  const { t, formatDateTime: formatAgentTime, formatDate: formatAgentDate, formatNumber } = useTranslation();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [fleetQuery, setFleetQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // A link may name the agent to open (?agent=, from the graph: G1-L3).
  const [searchParams] = useSearchParams();
  const linkedAgent = searchParams.get("agent");
  const [selectedID, setSelectedID] = useState<string | null>(linkedAgent);
  useEffect(() => {
    if (linkedAgent) setSelectedID(linkedAgent);
  }, [linkedAgent]);
  useLinkedSearch(searchParams, setFleetQuery);
  const [token, setToken] = useState<EnrollmentToken | null>(null);
  const [tokenAllowedIdentity, setTokenAllowedIdentity] = useState("");
  const [enrollAgain, setEnrollAgain] = useState<string | null>(null);
  // The capability grant this token will carry into the enrolled certificate
  // (epic A2). Host is the default because it is what an agent with no grant
  // already is — offering "none" would offer something that does not exist.
  const [tokenRoles, setTokenRoles] = useState<AgentRole[]>(["host"]);
  // Asked before the token exists: it decides which command the person copies.
  const [deployHere, setDeployHere] = useState(true);
  const [enrollmentPlan, setEnrollmentPlan] = useState<{ requestKey: string; preview: EnrollmentPlanPreview } | null>(null);
  const [tokenIdentity, setTokenIdentity] = useState("");
  const [tokenBusy, setTokenBusy] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);
  const [offboardTarget, setOffboardTarget] = useState<Agent | null>(null);
  const [offboardReason, setOffboardReason] = useState("");
  const [offboardBusy, setOffboardBusy] = useState(false);
  const [offboardError, setOffboardError] = useState<string | null>(null);
  const [offboardEvidence, setOffboardEvidence] = useState<string | null>(null);
  const offboardConfirmRef = useRef<HTMLButtonElement>(null);
  // An operator's change to the roles an agent's next certificate carries.
  const [roleTarget, setRoleTarget] = useState<Agent | null>(null);
  const [roleChoice, setRoleChoice] = useState<AgentRole[]>(["host"]);
  const [roleReason, setRoleReason] = useState("");
  const [roleBusy, setRoleBusy] = useState(false);
  const [roleError, setRoleError] = useState<string | null>(null);
  const [roleRecorded, setRoleRecorded] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<Agent | null>(null);
  const [revokeReason, setRevokeReason] = useState("keyCompromise");
  const [revokeOne, setRevokeOne] = useState(false);
  const [revokeSerial, setRevokeSerial] = useState("");
  const [revokeFingerprint, setRevokeFingerprint] = useState("");
  const [revokeConfirmed, setRevokeConfirmed] = useState(false);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [enrollmentOpen, setEnrollmentOpen] = useState(false);
  const [open, setOpen] = useState<Record<AgentDisclosure, boolean>>(() => ({ fleet: searchParams.has("agent"), trust: false, operations: false }));
  // A link to one agent, as from the rollout's list, opens the fleet.
  useEffect(() => {
    if (linkedAgent) setOpen((current) => ({ ...current, fleet: true }));
  }, [linkedAgent]);
  const [campaign, setCampaign] = useState<AgentUpgradeCampaign | null>(null);
  const [jobPosture, setJobPosture] = useState<AgentJobPosture | null>(null);
  const [operationsLoading, setOperationsLoading] = useState(false);
  const [operationsLoaded, setOperationsLoaded] = useState(false);
  const [operationsError, setOperationsError] = useState<string | null>(null);
  const { toast } = useToast();

  async function load() {
    setError(null);
    setLoading(true);
    try {
      const list = await api.agents();
      setAgents(list);
      setSelectedID((current) => current ?? list[0]?.id ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const enrollmentRequest = useMemo(() => {
    const allowedIdentity = tokenAllowedIdentity.trim();
    return {
      ...(allowedIdentity ? { allowed_identity: allowedIdentity } : {}),
      roles: tokenRoles,
    };
  }, [tokenAllowedIdentity, tokenRoles]);
  const enrollmentRequestKey = JSON.stringify(enrollmentRequest);
  const currentEnrollmentPlan = enrollmentPlan?.requestKey === enrollmentRequestKey ? enrollmentPlan.preview : null;
  const enrollmentPlanAllowsMint =
    currentEnrollmentPlan?.ready === true && currentEnrollmentPlan.side_effects === false && currentEnrollmentPlan.blocked_reasons.length === 0;

  async function loadOperationsEvidence(force = false) {
    if ((operationsLoaded && !force) || operationsLoading) return;
    setOperationsLoading(true);
    setOperationsError(null);
    try {
      // Job ledger access and fleet reads are separate permissions.
      // A restricted or unavailable ledger must never look like zero jobs.
      const [nextCampaign, nextJobPosture] = await Promise.allSettled([
        optionalApiCall<AgentUpgradeCampaign | null>("agentUpgradeCampaign", null),
        user && !hasPermission(user, "access:read") ? null : optionalApiCall<AgentJobPosture | null>("agentJobPosture", null),
      ]);
      setJobPosture(nextJobPosture.status === "fulfilled" ? nextJobPosture.value : null);
      if (nextCampaign.status === "rejected") throw nextCampaign.reason;
      setCampaign(nextCampaign.value);
      setOperationsLoaded(true);
    } catch (err) {
      setOperationsError(err instanceof Error ? err.message : String(err));
    } finally {
      setOperationsLoading(false);
    }
  }

  async function previewEnrollment() {
    setTokenError(null);
    setToken(null);
    setEnrollmentPlan(null);
    setTokenBusy(true);
    try {
      const preview = await api.previewEnrollmentPlan(enrollmentRequest);
      setEnrollmentPlan({ requestKey: enrollmentRequestKey, preview });
    } catch (err) {
      setTokenError(err instanceof Error ? err.message : String(err));
    } finally {
      setTokenBusy(false);
    }
  }

  async function mintToken() {
    if (!enrollmentPlanAllowsMint) {
      setTokenError(t("agents.enrollment.planNotReady"));
      return;
    }
    setTokenError(null);
    setTokenBusy(true);
    try {
      setToken(await api.createEnrollmentToken(enrollmentRequest));
      setTokenIdentity(enrollmentRequest.allowed_identity ?? "");
    } catch (err) {
      setTokenError(err instanceof Error ? err.message : String(err));
    } finally {
      setTokenBusy(false);
    }
  }

  const selected = useMemo(() => agents.find((agent) => agent.id === selectedID) ?? agents[0] ?? null, [agents, selectedID]);
  const foundAgents = useMemo(() => {
    const needle = fleetQuery.trim().toLowerCase();
    if (!needle) return agents;
    return agents.filter((agent) =>
      [agent.name, agent.id, agent.status, agent.version, agent.presence?.state, ...(agent.roles ?? [])].join(" ").toLowerCase().includes(needle),
    );
  }, [agents, fleetQuery]);
  // The agents without evidence come first, and a large fleet is not listed twice.
  const trustRows = useMemo(
    () =>
      agents
        .map((agent) => ({ agent, trusted: !isOffboarded(agent) && agent.role_source === "certificate" && (agent.roles ?? []).length > 0 }))
        .sort((a, b) => Number(a.trusted) - Number(b.trusted))
        .slice(0, 100),
    [agents],
  );
  const installPlan = token
    ? buildAgentInstallPlan({
        origin: typeof window !== "undefined" ? window.location.origin : "",
        agentName: tokenIdentity.trim() || "edge-agent-1",
        roles: token.roles,
        agentServer: token.agent_server,
        agentServerName: token.agent_server_name,
        publicOrigin: token.public_origin,
      })
    : { command: "" };
  const activeAgents = useMemo(() => agents.filter((agent) => !isOffboarded(agent)), [agents]);
  const onlineAgents = useMemo(() => activeAgents.filter((agent) => agentConnection(agent).state === "online"), [activeAgents]);
  const trustedAgents = useMemo(() => activeAgents.filter((agent) => agent.role_source === "certificate" && (agent.roles ?? []).length > 0), [activeAgents]);
  const currentEvidenceAgents = useMemo(() => onlineAgents.filter((agent) => Boolean(agent.version?.trim())), [onlineAgents]);

  function closeEnrollment() {
    if (tokenBusy) return;
    if (enrollAgain) {
      setEnrollAgain(null);
      setTokenAllowedIdentity("");
      setTokenRoles(["host"]);
    }
    setEnrollmentOpen(false);
    setToken(null);
    setEnrollmentPlan(null);
    setTokenError(null);
  }

  // An agent whose certificate has ended comes back under its own name and with its roles.
  function openEnrollAgain(agent: Agent) {
    setSelectedID(agent.id);
    setEnrollAgain(agent.name);
    setTokenAllowedIdentity(agent.name);
    setTokenRoles(agent.roles?.length ? (agent.roles as AgentRole[]) : ["host"]);
    setToken(null);
    setEnrollmentPlan(null);
    setTokenError(null);
    setEnrollmentOpen(true);
  }

  function openOffboard(agent: Agent) {
    setSelectedID(agent.id);
    setOffboardTarget(agent);
    setOffboardReason(agent.offboard_reason || "");
    setOffboardError(null);
  }

  async function offboardAgent() {
    if (!offboardTarget) return;
    setOffboardBusy(true);
    setOffboardError(null);
    try {
      const result = await api.offboardAgent(offboardTarget.id, { reason: offboardReason.trim() });
      setAgents((current) => current.map((agent) => (agent.id === result.agent.id ? result.agent : agent)));
      setSelectedID(result.agent.id);
      setOffboardEvidence(result.revocation_evidence);
      setOffboardTarget(null);
      setOffboardReason("");
    } catch (err) {
      setOffboardError(err instanceof Error ? err.message : String(err));
    } finally {
      setOffboardBusy(false);
    }
  }

  function openRoleChange(agent: Agent) {
    setSelectedID(agent.id);
    setRoleTarget(agent);
    const current = agent.role_grant?.roles ?? (agent.role_source === "certificate" ? (agent.roles ?? []) : []);
    setRoleChoice(AGENT_ROLE_CHOICES.map((choice) => choice.value).filter((role) => current.includes(role)));
    setRoleReason("");
    setRoleError(null);
  }

  async function grantRoles() {
    if (!roleTarget || roleChoice.length === 0) return;
    setRoleBusy(true);
    setRoleError(null);
    try {
      const result = await api.grantAgentRoles(roleTarget.id, { roles: roleChoice, reason: roleReason.trim() || undefined });
      setAgents((current) => current.map((agent) => (agent.id === result.id ? result : agent)));
      setSelectedID(result.id);
      setRoleRecorded(t("agents.roles.recorded", { name: result.name, detail: result.role_grant?.detail ?? "" }));
      setRoleTarget(null);
    } catch (err) {
      setRoleError(err instanceof Error ? err.message : String(err));
    } finally {
      setRoleBusy(false);
    }
  }

  function openRevokeCert(agent: Agent) {
    setRevokeTarget(agent);
    setRevokeReason("keyCompromise");
    setRevokeOne(false);
    setRevokeSerial("");
    setRevokeFingerprint("");
    setRevokeConfirmed(false);
    setRevokeError(null);
  }

  async function revokeCert() {
    if (!revokeTarget || !revokeConfirmed) return;
    if (revokeOne && !revokeSerial.trim() && !revokeFingerprint.trim()) {
      setRevokeError(t("agents.revoke.selectorRequired"));
      return;
    }
    setRevokeBusy(true);
    setRevokeError(null);
    try {
      const revocation = await api.revokeAgentCert(
        revokeTarget.id,
        revokeOne
          ? { reason: revokeReason, serial: revokeSerial.trim() || undefined, fingerprint: revokeFingerprint.trim() || undefined }
          : { reason: revokeReason, all: true },
      );
      toast({
        kind: "success",
        title: `Certificate revoked for ${revokeTarget.name}`,
        description: `Revoked at ${formatAgentTime(revocation.revoked_at)}.`,
      });
      setRevokeTarget(null);
    } catch (err) {
      setRevokeError(err instanceof Error ? err.message : String(err));
    } finally {
      setRevokeBusy(false);
    }
  }

  const agentColumns: DataGridColumn<Agent>[] = [
    { id: "name", header: "Name", className: "font-medium", cell: (agent) => agent.name },
    {
      id: "connection",
      header: t("agents.connection.heading"),
      cell: (agent) => {
        const connection = agentConnection(agent);
        const clockWarning = clockSkewWarning(agent);
        return (
          <>
            <ConnectionBadge state={connection.state} />
            {connection.state !== "offboarded" && (
              <>
                <details className="text-xs text-muted-foreground">
                  <summary className="cursor-pointer">
                    {agent.last_seen_at ? (
                      <>
                        {t("source.last.seen.21fd79c7de")} <span>{formatAgentTime(agent.last_seen_at)}</span>
                      </>
                    ) : (
                      t("source.no.heartbeat.timestamp.7c01a4e0ea")
                    )}
                  </summary>
                  <p>{connection.detail}</p>
                </details>
                {clockWarning && <p className="text-xs font-medium text-status-warning">{clockWarning}</p>}
              </>
            )}
          </>
        );
      },
    },
    {
      id: "status",
      header: t("agents.connection.enrollment"),
      cell: (agent) => {
        const status = enrollmentStatus(agent);
        return (
          <>
            <StatusBadge vocabulary="agent" value={status} tone={status.toLowerCase() === "degraded" ? "warning" : "neutral"} />
            {isOffboarded(agent) && (
              <>
                {agent.offboarded_at && <p>{t("agents.design.offboardedAt", { date: formatAgentDate(agent.offboarded_at) })}</p>}
                <p className="text-xs text-muted-foreground">{agent.offboard_reason || translateNow("source.terminal.tombstone.f332513267")}</p>
              </>
            )}
          </>
        );
      },
    },
    {
      id: "roles",
      header: translateNow("source.agent.role.a2r0le0001"),
      cell: (agent: Agent) => <AgentRoleBadges agent={agent} />,
    },
    { id: "version", header: "Version", className: "font-mono text-xs", cell: (agent) => agent.version || "-" },
    {
      id: "action",
      header: "Action",
      cell: (agent) => (
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" variant="outline" onClick={() => setSelectedID(agent.id)}>
            {translateNow("source.view.details.d1bf045bb5")}
          </Button>
          {!isOffboarded(agent) && (
            <>
              {agentConnection(agent).state !== "online" && (
                <Button type="button" size="sm" variant="outline" onClick={() => openEnrollAgain(agent)}>
                  <KeyRound className="h-4 w-4" aria-hidden="true" />
                  {t("agents.enrollAgain.action")}
                </Button>
              )}
              <Button type="button" size="sm" variant="outline" onClick={() => openRoleChange(agent)}>
                <UserCog className="h-4 w-4" aria-hidden="true" />
                {t("agents.roles.change")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="border-risk-critical/40 text-risk-critical hover:bg-risk-critical/10"
                onClick={() => openRevokeCert(agent)}
              >
                <ShieldOff className="h-4 w-4" aria-hidden="true" />
                {t("parity.revokeCertificate_338ad7")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="border-risk-critical/40 text-risk-critical hover:bg-risk-critical/10"
                onClick={() => openOffboard(agent)}
              >
                <UserX className="h-4 w-4" aria-hidden="true" />
                {translateNow("source.offboard.9053e68ef6")}
              </Button>
            </>
          )}
        </div>
      ),
    },
  ];

  return (
    <section aria-labelledby="agents-heading" className="space-y-4">
      <PageHeader
        titleId="agents-heading"
        title={translateNow("source.agents.279b44d2ab")}
        description={t("agents.design.answer")}
        technicalDetails={t("agents.design.technicalDetails")}
        actions={
          canEnroll ? (
            <Button type="button" onClick={() => setEnrollmentOpen(true)}>
              {t("agents.design.add")}
            </Button>
          ) : undefined
        }
      />
      {loading ? (
        <LoadingState>{t("agents.design.checkingFleet")}</LoadingState>
      ) : error ? (
        <ErrorState title={t("agents.design.fleetError")}>{error}</ErrorState>
      ) : (
        <div className="ui-panel grid gap-2 p-comfortable" role="status" aria-live="polite">
          <h2 className="text-title font-semibold">
            {agents.length === 0
              ? t("agents.design.statusEmpty")
              : activeAgents.length === 0
                ? t("agents.design.statusNoActive")
                : onlineAgents.length === 1
                  ? t("agents.design.statusOneOnline", { active: String(activeAgents.length) })
                  : t("agents.design.statusOnline", { online: String(onlineAgents.length), active: String(activeAgents.length) })}
          </h2>
          {agents.length === 0 ? (
            <p className="max-w-3xl text-sm text-muted-foreground">{t("agents.design.statusEmptyBody")}</p>
          ) : activeAgents.length === 0 ? (
            <p className="max-w-3xl text-sm text-muted-foreground">{t("agents.design.statusNoActiveBody", { records: String(agents.length) })}</p>
          ) : (
            <div className="grid gap-1 text-sm text-muted-foreground">
              <p>{t("agents.design.trustBody", { trusted: String(trustedAgents.length), active: String(activeAgents.length) })}</p>
              <p>{t("agents.design.currentBody", { current: String(currentEvidenceAgents.length), active: String(activeAgents.length) })}</p>
            </div>
          )}
        </div>
      )}

      <AgentDetails title={t("agents.design.disclosure.fleet")} open={open.fleet} onToggle={(value) => setOpen((current) => ({ ...current, fleet: value }))}>
        <div className="grid gap-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <p className="max-w-3xl text-sm text-muted-foreground">{t("agents.design.fleetHelp")}</p>
            <Button type="button" variant="outline" onClick={() => void load()} disabled={loading}>
              {loading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-4 w-4" aria-hidden="true" />}
              {t("agents.design.refresh")}
            </Button>
          </div>
          {error && <ErrorState title={translateNow("source.could.not.load.agents.1d510cf246")}>{error}</ErrorState>}
          {loading && <LoadingState>{translateNow("source.loading.agents.a4e0608f99")}</LoadingState>}
          {!loading && !error && agents.length === 0 && <EmptyState title={t("agents.design.noFleet")}>{t("agents.design.noFleetHelp")}</EmptyState>}
          {!loading && !error && agents.length > 0 && (
            <section aria-labelledby="fleet-heading" className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
              <div>
                <h2 id="fleet-heading" className="sr-only">
                  {translateNow("source.agent.fleet.ac46d1b700")}
                </h2>
                {offboardEvidence && <p className="mb-3 text-sm text-muted-foreground">{offboardEvidence}</p>}
                {roleRecorded && (
                  <p role="status" className="mb-3 text-sm text-muted-foreground">
                    {roleRecorded}
                  </p>
                )}
                <DataGrid
                  ariaLabel="Registered in-network agents"
                  rows={foundAgents}
                  columns={agentColumns}
                  getRowId={(agent) => agent.id}
                  state={foundAgents.length > 0 ? "ready" : "empty"}
                  stateTitle={t("agents.fleet.noMatch")}
                  toolbar={
                    agents.length > 10 ? (
                      <DataGridToolbar
                        searchLabel={t("agents.fleet.search")}
                        searchPlaceholder={t("agents.fleet.searchPlaceholder")}
                        searchValue={fleetQuery}
                        onSearchChange={setFleetQuery}
                        resultSummary={t("agents.fleet.count", { shown: formatNumber(foundAgents.length), total: formatNumber(agents.length) })}
                      />
                    ) : undefined
                  }
                />
              </div>
              {selected && (
                <div ref={selected.id === linkedAgent ? bringIntoView : undefined}>
                  <AgentDetail agent={selected} onChanged={() => void load()} />
                </div>
              )}
            </section>
          )}
        </div>
      </AgentDetails>

      <AgentDetails title={t("agents.design.disclosure.trust")} open={open.trust} onToggle={(value) => setOpen((current) => ({ ...current, trust: value }))}>
        <div className="grid gap-4">
          <p className="max-w-3xl text-sm text-muted-foreground">{t("agents.design.trustRule")}</p>
          {agents.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("agents.design.noTrustEvidence")}</p>
          ) : (
            <ul className="grid gap-2 sm:grid-cols-2">
              {trustRows.map(({ agent, trusted }) => {
                return (
                  <li key={agent.id} className="rounded-control border border-border p-3 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium">{agent.name}</span>
                      <span className={trusted ? "text-status-success" : "text-status-warning"}>
                        {isOffboarded(agent)
                          ? t("agents.design.trustOffboarded")
                          : trusted
                            ? t("agents.design.trustVerified")
                            : t("agents.design.trustMissing")}
                      </span>
                    </div>
                    <div className="mt-2">
                      <AgentRoleBadges agent={agent} />
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
          {trustRows.length < agents.length ? (
            <p className="text-sm text-muted-foreground">
              {t("agents.trust.first", { shown: formatNumber(trustRows.length), total: formatNumber(agents.length) })}
            </p>
          ) : null}
        </div>
      </AgentDetails>

      <AgentDetails
        title={t("agents.design.disclosure.operations")}
        open={open.operations}
        onToggle={(value) => {
          setOpen((current) => ({ ...current, operations: value }));
          if (value) void loadOperationsEvidence();
        }}
      >
        <div className="mb-3 flex justify-end">
          <Button type="button" size="sm" variant="outline" disabled={operationsLoading} onClick={() => void loadOperationsEvidence(true)}>
            {operationsLoading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-4 w-4" aria-hidden="true" />}
            {t("agents.design.refreshDiagnostics")}
          </Button>
        </div>
        <AgentOperationsEvidence campaign={campaign} posture={jobPosture} loading={operationsLoading} error={operationsError} />
        {open.operations && campaign && !operationsLoading && !operationsError && !error && (
          <AgentRollout
            campaign={campaign}
            agents={agents}
            reload={(verified) => {
              if (verified) toast({ kind: "success", title: t("agents.rollout.verified") });
              void load();
              void loadOperationsEvidence(true);
            }}
          />
        )}
      </AgentDetails>

      <Dialog
        open={enrollmentOpen}
        onClose={closeEnrollment}
        titleId="agent-enrollment-title"
        descriptionId="agent-enrollment-description"
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(94vw,48rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        <div className="grid gap-4">
          <div>
            <h2 id="agent-enrollment-title" className="text-title font-semibold">
              {enrollAgain ? t("agents.enrollAgain.title", { name: enrollAgain }) : t("agents.design.add")}
            </h2>
            <p id="agent-enrollment-description" className="mt-1 max-w-3xl text-sm text-muted-foreground">
              {enrollAgain ? t("agents.enrollAgain.help") : t("agents.design.addHelp")}
            </p>
          </div>
          <label className="grid gap-1 text-sm font-medium">
            {translateNow("source.agent.identity.698c87920a")}
            <input
              className="rounded-control border border-border bg-background px-3 py-2 text-sm font-normal"
              placeholder={translateNow("source.node.a.66570ff05a")}
              value={tokenAllowedIdentity}
              onChange={(event) => {
                setTokenAllowedIdentity(event.target.value);
                setEnrollmentPlan(null);
              }}
              disabled={tokenBusy || enrollAgain !== null}
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <fieldset className="grid gap-2 rounded-md border border-border p-3">
            <legend className="px-1 text-sm font-medium">{translateNow("source.agent.role.a2r0le0001")}</legend>
            <p className="text-sm text-muted-foreground">{translateNow("source.agent.role.help.a2r0le0002")}</p>
            <div className="grid gap-2 sm:grid-cols-2">
              {AGENT_ROLE_CHOICES.map((choice) => (
                <label key={choice.value} htmlFor={`agent-role-${choice.value}`} className="flex items-start gap-2 text-sm">
                  <Checkbox
                    id={`agent-role-${choice.value}`}
                    className="mt-1"
                    checked={tokenRoles.includes(choice.value)}
                    onChange={(event) => {
                      setEnrollmentPlan(null);
                      setTokenRoles((current) =>
                        event.target.checked
                          ? [...current.filter((role) => role !== choice.value), choice.value]
                          : current.filter((role) => role !== choice.value),
                      );
                    }}
                    disabled={tokenBusy}
                  />
                  <span>
                    <span className="font-medium">{translateNow(choice.labelKey)}</span>
                    <span className="block text-muted-foreground">{translateNow(choice.helpKey)}</span>
                  </span>
                </label>
              ))}
            </div>
            {tokenRoles.includes("network") && <p className="text-sm text-status-warning">{translateNow("source.agent.role.relay.warning.a2r0le0007")}</p>}
            {tokenRoles.length === 0 && <p className="text-sm text-muted-foreground">{translateNow("source.agent.role.empty.a2r0le0008")}</p>}
          </fieldset>
          {tokenRoles.includes("host") && !token && <HostDeployChoice deploy={deployHere} onChange={setDeployHere} disabled={tokenBusy} />}
          {tokenError && <ErrorState title={translateNow("source.could.not.mint.enrollment.token.7b0b6374e9")}>{tokenError}</ErrorState>}
          {currentEnrollmentPlan && (
            <section
              aria-label={t("agents.enrollment.planLabel")}
              className="grid gap-3 rounded-control border border-brand-accent/35 bg-brand-accent/5 p-4 text-sm"
            >
              <div>
                <h3 className="font-semibold">{t("agents.enrollment.planHeading")}</h3>
                {!token && !tokenBusy && !tokenError && <p className="mt-1 text-muted-foreground">{t("agents.enrollment.noToken")}</p>}
              </div>
              <dl className="grid gap-2 sm:grid-cols-2">
                <div>
                  <dt className="font-medium text-muted-foreground">{t("agents.enrollment.identity")}</dt>
                  <dd className="wrap-break-word font-mono text-xs">{currentEnrollmentPlan.allowed_identity || t("agents.enrollment.tenantWide")}</dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">{t("agents.enrollment.roles")}</dt>
                  <dd>{currentEnrollmentPlan.roles.join(", ")}</dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">{t("agents.enrollment.connection")}</dt>
                  <dd className="wrap-break-word font-mono text-xs">{currentEnrollmentPlan.agent_server || t("agents.enrollment.notConfigured")}</dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">{t("agents.enrollment.tlsName")}</dt>
                  <dd className="wrap-break-word font-mono text-xs">{currentEnrollmentPlan.agent_server_name || t("agents.enrollment.notConfigured")}</dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="font-medium text-muted-foreground">{t("agents.enrollment.permissions")}</dt>
                  <dd className="wrap-break-word font-mono text-xs">{currentEnrollmentPlan.required_permissions.join(", ")}</dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">{t("agents.enrollment.renewalStatus")}</dt>
                  <dd className={currentEnrollmentPlan.renewal_ready ? "text-status-success" : "text-status-warning"}>
                    {currentEnrollmentPlan.renewal_ready ? t("agents.enrollment.renewalReady") : t("agents.enrollment.renewalUnavailable")}
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">{t("agents.enrollment.renewalPath")}</dt>
                  <dd className="wrap-break-word font-mono text-xs">{currentEnrollmentPlan.renewal_path}</dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="font-medium text-muted-foreground">{t("agents.enrollment.renewalAuthentication")}</dt>
                  <dd>{currentEnrollmentPlan.renewal_authentication}</dd>
                </div>
              </dl>
              {!token && !tokenBusy && !tokenError && (
                <>
                  <p className="text-muted-foreground">{currentEnrollmentPlan.data_handling}</p>
                  <p className="font-medium text-status-success">{t("agents.enrollment.noEffects")}</p>
                </>
              )}
              {currentEnrollmentPlan.blocked_reasons.length > 0 && (
                <div className="rounded-control border border-status-warning/40 bg-status-warning/10 p-3" role="alert">
                  <p className="font-medium">{t("agents.enrollment.blocked")}</p>
                  <ul className="mt-1 list-disc space-y-1 pl-5 text-muted-foreground">
                    {currentEnrollmentPlan.blocked_reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                </div>
              )}
              {!token && currentEnrollmentPlan.ready && currentEnrollmentPlan.roles.includes("host") && <HostRenewalGuide />}
              {!token &&
                !currentEnrollmentPlan.ready &&
                currentEnrollmentPlan.side_effects === false &&
                !currentEnrollmentPlan.renewal_ready &&
                !currentEnrollmentPlan.agent_server &&
                !currentEnrollmentPlan.agent_server_name && <AgentChannelSetup key={enrollmentRequestKey} />}
              <div className="border-t border-border pt-3">
                <p className="font-medium">{t("agents.enrollment.recoveryHeading")}</p>
                <p className="mt-1 text-muted-foreground">{t("agents.enrollment.recoveryBody")}</p>
              </div>
            </section>
          )}
          {token && (
            <div className="grid gap-3 rounded-md border border-border p-3 text-sm">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <p className="font-medium">{translateNow("source.shown.once.22548d041f")}</p>
                  <p className="mt-1 text-muted-foreground">{t("agents.design.tokenOnceHelp")}</p>
                </div>
                <Button type="button" variant="ghost" size="sm" onClick={() => setToken(null)}>
                  <X className="h-4 w-4" aria-hidden="true" />
                  {translateNow("source.dismiss.48845bff33")}
                </Button>
              </div>
              <dl className="grid gap-2">
                <div>
                  <dt className="font-medium text-muted-foreground">{translateNow("source.bootstrap.token.2996dc8b78")}</dt>
                  <dd className="mt-0.5">
                    <CredentialChip value={token.token} label="bootstrap token" fullValue />
                  </dd>
                </div>
                <div>
                  <dt className="font-medium text-muted-foreground">{translateNow("source.install.command.1ae9754205")}</dt>
                  <dd className="mt-1">
                    {installPlan.blockedReason ? (
                      <p className="rounded-control border border-status-warning/40 bg-status-warning/10 px-3 py-2 text-xs" role="alert">
                        {installPlan.blockedReason}
                      </p>
                    ) : (
                      <AgentInstallInstructions plan={installPlan} deploy={deployHere} />
                    )}
                  </dd>
                </div>
              </dl>
            </div>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            <Button type="button" variant="ghost" onClick={closeEnrollment} disabled={tokenBusy}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
            {!token && (
              <Button type="button" onClick={() => void (enrollmentPlanAllowsMint ? mintToken() : previewEnrollment())} disabled={tokenBusy}>
                {tokenBusy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                {enrollmentPlanAllowsMint ? t("agents.enrollment.mint") : t("agents.enrollment.review")}
              </Button>
            )}
          </div>
        </div>
      </Dialog>

      <Dialog
        open={offboardTarget !== null}
        onClose={() => {
          if (!offboardBusy) setOffboardTarget(null);
        }}
        titleId="agent-offboard-title"
        descriptionId="agent-offboard-description"
        role="alertdialog"
        initialFocusRef={offboardConfirmRef}
        closeOnBackdropClick={false}
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(92vw,30rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        {offboardTarget && (
          <form
            className="grid gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              void offboardAgent();
            }}
          >
            <div>
              <h2 id="agent-offboard-title" className="text-title font-semibold">
                {translateNow("source.offboard.9053e68ef6")} {offboardTarget.name}
              </h2>
              <p id="agent-offboard-description" className="mt-1 text-sm text-muted-foreground">
                {translateNow("source.the.agent.row.remains.as.an.offboarded.tom.42a25faa10")}
              </p>
            </div>
            <OffboardedSites agent={offboardTarget} />
            <label className="grid gap-1 text-sm font-medium">
              {translateNow("source.reason.f81ab834de")}
              <textarea
                className="min-h-24 rounded-control border border-border bg-background px-3 py-2 text-sm font-normal"
                value={offboardReason}
                onChange={(event) => setOffboardReason(event.target.value)}
              />
            </label>
            {offboardError && <p className="text-sm font-medium text-risk-critical">{offboardError}</p>}
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setOffboardTarget(null)} disabled={offboardBusy}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
              <Button ref={offboardConfirmRef} type="submit" disabled={offboardBusy}>
                {offboardBusy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                {translateNow("source.offboard.agent.f673bf87e3")}
              </Button>
            </div>
          </form>
        )}
      </Dialog>

      <Dialog
        open={roleTarget !== null}
        onClose={() => {
          if (!roleBusy) setRoleTarget(null);
        }}
        titleId="agent-roles-title"
        descriptionId="agent-roles-description"
        closeOnBackdropClick={false}
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(92vw,30rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        {roleTarget && (
          <form
            className="grid gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              void grantRoles();
            }}
          >
            <div>
              <h2 id="agent-roles-title" className="text-title font-semibold">
                {t("agents.roles.title", { name: roleTarget.name })}
              </h2>
              <p id="agent-roles-description" className="mt-1 text-sm text-muted-foreground">
                {t("agents.roles.description")}
              </p>
            </div>
            <fieldset className="grid gap-2 rounded-md border border-border p-3">
              <legend className="px-1 text-sm font-medium">{translateNow("source.agent.role.a2r0le0001")}</legend>
              {AGENT_ROLE_CHOICES.map((choice) => (
                <label key={choice.value} htmlFor={`agent-grant-role-${choice.value}`} className="flex items-start gap-2 text-sm">
                  <Checkbox
                    id={`agent-grant-role-${choice.value}`}
                    className="mt-1"
                    checked={roleChoice.includes(choice.value)}
                    onChange={(event) => {
                      const checked = event.target.checked;
                      setRoleChoice((current) =>
                        AGENT_ROLE_CHOICES.map((option) => option.value).filter((role) => (role === choice.value ? checked : current.includes(role))),
                      );
                    }}
                    disabled={roleBusy}
                  />
                  <span>
                    <span className="font-medium">{translateNow(choice.labelKey)}</span>
                    <span className="block text-muted-foreground">{translateNow(choice.helpKey)}</span>
                  </span>
                </label>
              ))}
              {roleChoice.includes("network") && <p className="text-sm text-status-warning">{translateNow("source.agent.role.relay.warning.a2r0le0007")}</p>}
              {roleChoice.length === 0 && <p className="text-sm text-muted-foreground">{t("agents.roles.empty")}</p>}
              <p className="text-sm text-muted-foreground">{t("agents.roles.permission")}</p>
            </fieldset>
            <label className="grid gap-1 text-sm font-medium">
              {translateNow("source.reason.f81ab834de")}
              <textarea
                className="min-h-20 rounded-control border border-border bg-background px-3 py-2 text-sm font-normal"
                value={roleReason}
                onChange={(event) => setRoleReason(event.target.value)}
                disabled={roleBusy}
              />
            </label>
            {roleError && <p className="text-sm font-medium text-risk-critical">{roleError}</p>}
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setRoleTarget(null)} disabled={roleBusy}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
              <Button type="submit" disabled={roleBusy || roleChoice.length === 0}>
                {roleBusy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                {t("agents.roles.confirm")}
              </Button>
            </div>
          </form>
        )}
      </Dialog>

      <Dialog
        open={revokeTarget !== null}
        onClose={() => {
          if (!revokeBusy) setRevokeTarget(null);
        }}
        titleId="agent-revoke-cert-title"
        descriptionId="agent-revoke-cert-description"
        role="alertdialog"
        closeOnBackdropClick={false}
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(92vw,30rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        {revokeTarget && (
          <form
            className="grid gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              void revokeCert();
            }}
          >
            <div>
              <h2 id="agent-revoke-cert-title" className="text-title font-semibold">
                {translateNow("source.revoke.certificate.for.a0ed3562dc")} {revokeTarget.name}
              </h2>
              <p id="agent-revoke-cert-description" className="mt-1 text-sm text-muted-foreground">
                {t("agents.revoke.effect")}
              </p>
            </div>
            <label className="grid gap-1 text-body font-medium" htmlFor="agent-revoke-which">
              {t("agents.revoke.which")}
              <Select id="agent-revoke-which" value={revokeOne ? "one" : "all"} onChange={(event) => setRevokeOne(event.target.value === "one")}>
                <option value="all">{t("agents.revoke.all")}</option>
                <option value="one">{t("agents.revoke.one")}</option>
              </Select>
            </label>
            <label className="grid gap-1 text-body font-medium" htmlFor="agent-revoke-reason">
              {translateNow("source.reason.f81ab834de")}
              <select
                id="agent-revoke-reason"
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body font-normal"
                value={revokeReason}
                onChange={(event) => setRevokeReason(event.target.value)}
              >
                {certRevocationReasons.map((reason) => (
                  <option key={reason} value={reason}>
                    {reason}
                  </option>
                ))}
              </select>
            </label>
            {revokeOne && (
              <>
                <p className="text-xs text-muted-foreground">
                  {t("agents.revoke.inspectHelp")} <code>{t("agents.revoke.inspectCommand")}</code>
                </p>
                <label className="grid gap-1 text-body font-medium" htmlFor="agent-revoke-serial">
                  {t("agents.revoke.serialLabel")}
                  <input
                    id="agent-revoke-serial"
                    className="min-h-9 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs font-normal"
                    value={revokeSerial}
                    onChange={(event) => setRevokeSerial(event.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                  />
                </label>
                <label className="grid gap-1 text-body font-medium" htmlFor="agent-revoke-fingerprint">
                  {t("agents.revoke.fingerprintLabel")}
                  <input
                    id="agent-revoke-fingerprint"
                    className="min-h-9 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs font-normal"
                    value={revokeFingerprint}
                    onChange={(event) => setRevokeFingerprint(event.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                  />
                </label>
              </>
            )}
            <label className="flex items-start gap-2 text-body font-medium" htmlFor="agent-revoke-confirm">
              <input
                id="agent-revoke-confirm"
                type="checkbox"
                className="mt-1 h-4 w-4 rounded-sm border-border"
                checked={revokeConfirmed}
                onChange={(event) => setRevokeConfirmed(event.target.checked)}
              />
              {t("parity.iUnderstandThisRevocationCannotBe_92d164")}
            </label>
            {revokeError && <p className="text-sm font-medium text-risk-critical">{revokeError}</p>}
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setRevokeTarget(null)} disabled={revokeBusy}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
              <Button type="submit" disabled={revokeBusy || !revokeConfirmed || (revokeOne && !revokeSerial.trim() && !revokeFingerprint.trim())}>
                {revokeBusy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                {t("parity.revokeCertificate_338ad7")}
              </Button>
            </div>
          </form>
        )}
      </Dialog>
    </section>
  );
}

// bringIntoView shows the agent that a link named: the link may sit far below it.
function bringIntoView(element: HTMLElement | null) {
  element?.scrollIntoView?.({ block: "start" });
}

function AgentDetails({ title, open, onToggle, children }: { title: string; open: boolean; onToggle: (open: boolean) => void; children: ReactNode }) {
  return (
    <details className="rounded-panel border border-border bg-card shadow-elevation1" open={open} onToggle={(event) => onToggle(event.currentTarget.open)}>
      <summary className="cursor-pointer px-4 py-3 font-semibold text-foreground">{title}</summary>
      <div className="border-t border-border p-4">{open ? children : null}</div>
    </details>
  );
}

function AgentOperationsEvidence({
  campaign,
  posture,
  loading,
  error,
}: {
  campaign: AgentUpgradeCampaign | null;
  posture: AgentJobPosture | null;
  loading: boolean;
  error: string | null;
}) {
  const { t, formatDateTime: formatAgentTime } = useTranslation();
  const words = rolloutWords(t);
  if (loading) return <LoadingState>{t("agents.design.operationsLoading")}</LoadingState>;
  if (error) return <ErrorState title={t("agents.design.operationsError")}>{error}</ErrorState>;
  if (!campaign) return <p className="text-sm text-muted-foreground">{t("agents.design.operationsWaiting")}</p>;

  const rings = Object.entries(campaign.rings ?? {});
  const versions = Object.entries(campaign.versions ?? {});
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <section aria-labelledby="agent-version-evidence" className="grid content-start gap-3 rounded-control border border-border p-4">
        <div>
          <h2 id="agent-version-evidence" className="text-title font-semibold">
            {t("agents.design.versionHeading")}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("agents.design.versionHelp")}</p>
        </div>
        <dl className="grid gap-2 text-sm">
          <div>
            <dt className="font-medium text-muted-foreground">{t("agents.design.campaignState")}</dt>
            <dd>{campaign.active ? (campaign.status ? words.status(campaign.status) : t("agents.design.campaignActive")) : t("agents.design.noCampaign")}</dd>
          </div>
          {campaign.target_version && (
            <div>
              <dt className="font-medium text-muted-foreground">{t("agents.design.targetVersion")}</dt>
              <dd className="font-mono text-xs">{campaign.target_version}</dd>
            </div>
          )}
        </dl>
        {versions.length > 0 && (
          <div>
            <h3 className="text-sm font-semibold">{t("agents.design.reportedVersions")}</h3>
            <ul className="mt-1 grid gap-1 text-sm text-muted-foreground">
              {versions.map(([version, count]) => (
                <li key={version}>
                  <span className="font-mono text-xs">{version}</span> — {String(count)}
                </li>
              ))}
            </ul>
          </div>
        )}
        {rings.length > 0 && (
          <p className="text-sm text-muted-foreground">
            {t("agents.design.rings", {
              rings: rings
                .map(([ring, count]) =>
                  t("agents.rollout.stateCount", { state: ring === "unassigned" ? t("agents.rollout.unassigned") : words.ring(ring), count: String(count) }),
                )
                .join(", "),
            })}
          </p>
        )}
        {campaign.guidance && <p className="text-sm text-muted-foreground">{campaign.guidance}</p>}
      </section>

      <section aria-labelledby="agent-queue-evidence" className="grid content-start gap-3 rounded-control border border-border p-4">
        <div>
          <h2 id="agent-queue-evidence" className="text-title font-semibold">
            {t("agents.design.queueHeading")}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("agents.design.queueHelp")}</p>
        </div>
        {!posture ? (
          <p className="text-sm text-status-warning">{t("agents.rollout.ledgerMissing")}</p>
        ) : (
          <>
            {" "}
            {!posture.served ? (
              <p className="text-sm text-status-warning">{t("agents.design.queueUnavailable")}</p>
            ) : posture.queues.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("agents.design.queueEmpty")}</p>
            ) : (
              <ul className="grid gap-2">
                {posture.queues.map((queue) => (
                  <li key={queue.kind} className="rounded-control border border-border p-3 text-sm">
                    <span className="font-mono text-xs">{queue.kind}</span>
                    <span className="mt-1 block text-muted-foreground">
                      {t("agents.design.queueCounts", { pending: String(queue.pending), claimed: String(queue.claimed) })}
                    </span>
                    {!queue.enabled && <span className="mt-1 block text-status-warning">{t("agents.design.queueDisabled")}</span>}
                  </li>
                ))}
              </ul>
            )}
            <p className="text-sm text-muted-foreground">
              {t("agents.design.receipts", {
                verified: String(posture.receipts.verified),
                rejected: String(posture.receipts.rejected),
                live: String(posture.redemptions.live),
              })}
            </p>
            {posture.claimable_kinds.length > 0 && (
              <p className="wrap-break-word text-xs text-muted-foreground">
                {t("agents.design.claimableKinds")} <span className="font-mono">{posture.claimable_kinds.join(", ")}</span>
              </p>
            )}
            {posture.generated_at && (
              <p className="text-xs text-muted-foreground">{t("agents.design.measuredAt", { date: formatAgentTime(posture.generated_at) })}</p>
            )}
          </>
        )}
      </section>
    </div>
  );
}

function AgentDetail({ agent, onChanged }: { agent: Agent; onChanged: () => void }) {
  const { t, formatDateTime: formatAgentTime } = useTranslation();
  // Capability comes from the served response only. The console used to fall back
  // to its own hardcoded list — which named PKCS#11, the Windows certificate
  // store, and Kubernetes Secrets, none of which the agent binary can collect —
  // so an agent that reported nothing still rendered as covering a Windows
  // estate. If the server advertises nothing, the panel says nothing
  // (truth-integrity 1).
  const capabilities = agent.discovery_capabilities ?? [];
  const reportPath = agent.inventory_report_path || "agent.mtls.ReportInventory";
  const connection = agentConnection(agent);

  return (
    <div role="region" aria-labelledby="agent-detail-heading" className="grid content-start gap-3 border-y border-border py-4">
      <div>
        <h2 id="agent-detail-heading" className="text-title font-semibold">
          {agent.name}
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">{translateNow("source.agent.profile.heartbeat.and.version.detail.fbb4a88e48")}</p>
      </div>
      <dl className="grid gap-2 text-sm">
        <div>
          <dt className="font-medium text-muted-foreground">{t("agents.connection.heading")}</dt>
          <dd>
            <ConnectionBadge state={connection.state} />
            {connection.detail && <p className="text-xs text-muted-foreground">{connection.detail}</p>}
          </dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("source.last.seen.21fd79c7de")}</dt>
          <dd>{agent.last_seen_at ? formatAgentTime(agent.last_seen_at) : t("source.no.heartbeat.timestamp.7c01a4e0ea")}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("agents.connection.enrollment")}</dt>
          <dd className="capitalize">{enrollmentStatus(agent)}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.agent.id.510bce732d")}</dt>
          <dd className="mt-0.5">
            <CredentialChip value={agent.id} label="agent ID" />
          </dd>
        </div>
        <div>
          {agent.clock_skew && (
            <>
              <dt className="font-medium text-muted-foreground">{t("agents.clock.heading")}</dt>
              <dd className={agent.clock_skew.state === "warning" ? "font-medium text-status-warning" : undefined}>{agent.clock_skew.detail}</dd>
            </>
          )}
          <dt className="font-medium text-muted-foreground">{translateNow("source.agent.role.a2r0le0001")}</dt>
          <dd>
            <AgentRoleBadges agent={agent} />
            <span className="mt-1 block text-xs text-muted-foreground">{translateNow("source.agent.role.source.a2r0le0010")}</span>
          </dd>
          {agent.roles?.some((role) => role === "host" || role === "network") ? (
            <>
              <dt className="font-medium text-muted-foreground">{t("agents.claims.heading")}</dt>
              <dd>
                {(agent.live_claims ?? []).length === 0 ? (
                  <span className="text-xs text-muted-foreground">{t("agents.claims.none")}</span>
                ) : (
                  <ul className="grid gap-1">
                    {(agent.live_claims ?? []).map((claim) => (
                      <li key={"claim-" + claim.job_id}>
                        <span className="font-mono text-xs">{claim.kind}</span>{" "}
                        <span className="text-xs text-muted-foreground">
                          {t("agents.claims.lease", {
                            job: String(claim.job_id),
                            attempt: String(claim.attempt),
                            until: claim.lease_expires_at ? formatAgentTime(claim.lease_expires_at) : "?",
                          })}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
                <span className="mt-1 block text-xs text-muted-foreground">
                  {(agent.claim_quota ?? 0) > 0
                    ? t("agents.claims.quota", { held: String((agent.live_claims ?? []).length), quota: String(agent.claim_quota) })
                    : t("agents.claims.noQuota")}
                </span>
                {agent.claim_quota_reached ? <span className="block text-xs text-status-warning">{t("agents.claims.quotaReached")}</span> : null}
                <AgentHeldJobs agent={agent} onChanged={onChanged} />
              </dd>
              <dt className="font-medium text-muted-foreground">{t("agents.executors.reportedHeading")}</dt>
              <dd>
                {agent.capability_source === "reported" && agent.reported_capabilities ? (
                  <>
                    <span className="block text-xs text-muted-foreground">
                      {t("agents.executors.reportedBy", {
                        version: agent.reported_executor_version || agent.version || "?",
                        at: agent.capabilities_reported_at ? formatAgentTime(agent.capabilities_reported_at) : "?",
                      })}
                    </span>
                    {agent.reported_pending_report_error ? (
                      <span className="block text-xs text-status-warning">
                        {t("agents.executors.claimsPaused", { reason: agent.reported_pending_report_error })}
                      </span>
                    ) : null}
                    {agent.reported_host_profile_error ? (
                      <span className="block text-xs text-status-warning">
                        {t("agents.executors.hostProfileError", { reason: agent.reported_host_profile_error })}
                      </span>
                    ) : null}
                    {agent.reported_relay_ca_bundle ? (
                      <span className="block text-xs text-muted-foreground">
                        {t("agents.executors.relayCABundle", {
                          digest: agent.reported_relay_ca_bundle.sha256.slice(0, 16),
                          at: formatAgentTime(agent.reported_relay_ca_bundle.loaded_at),
                        })}
                        {agent.reported_relay_ca_bundle.error ? (
                          <span className="block text-status-warning">
                            {t("agents.executors.relayCABundleError", { error: agent.reported_relay_ca_bundle.error })}
                          </span>
                        ) : null}
                      </span>
                    ) : null}
                    {agent.reported_relay_egress ? (
                      agent.reported_relay_egress.restricted ? (
                        <span className="block text-xs text-muted-foreground">
                          {t("agents.executors.relayEgressAllowlist", { allow: agent.reported_relay_egress.allow.join(", ") })}
                          {agent.reported_relay_egress.truncated ? <span className="block">{t("agents.executors.relayEgressTruncated")}</span> : null}
                        </span>
                      ) : (
                        <span className="block text-xs text-status-warning">{t("agents.executors.relayEgressOpen")}</span>
                      )
                    ) : null}
                    {agent.reported_capabilities.length === 0 ? (
                      <span className="text-xs text-muted-foreground">{t("agents.executors.reportedNone")}</span>
                    ) : (
                      <ul className="grid gap-1">
                        {agent.reported_capabilities.map((capability) => (
                          <li key={"reported-" + capability.kind}>
                            <span className="font-mono text-xs">{capability.kind}</span>{" "}
                            <span className={capability.enabled ? "text-xs text-status-success" : "text-xs text-status-warning"}>
                              {capability.enabled ? t("agents.executors.enabled") : t("agents.executors.disabled")}
                            </span>
                            <span className="block text-xs text-muted-foreground">{(capability.connectors ?? []).join(", ")}</span>
                            {(capability.missing_flags ?? []).length > 0 ? (
                              <span className="block text-xs text-status-warning">
                                {t("agents.executors.missingFlags")} <span className="font-mono">{(capability.missing_flags ?? []).join(" ")}</span>
                              </span>
                            ) : null}
                          </li>
                        ))}
                      </ul>
                    )}
                  </>
                ) : (
                  <span className="text-xs text-muted-foreground">{t("agents.executors.notReported")}</span>
                )}
              </dd>
              <dt className="font-medium text-muted-foreground">{translateNow("source.relay.executes.a3rel0001")}</dt>
              <dd>
                {(agent.relay_capabilities ?? []).length === 0 ? (
                  <span className="text-xs text-muted-foreground">{translateNow("source.relay.none.a3rel0002")}</span>
                ) : (
                  <ul className="grid gap-1">
                    {(agent.relay_capabilities ?? []).map((capability) => (
                      <li key={capability.kind}>
                        <span className="font-mono text-xs">{capability.kind}</span>
                        <span className="block text-xs text-muted-foreground">{(capability.connectors ?? []).join(", ")}</span>
                        {(capability.enable_flags ?? []).length > 0 ? (
                          <span className="block text-xs text-status-warning">
                            {translateNow("source.relay.flags.a3rel0003")} <span className="font-mono">{(capability.enable_flags ?? []).join(" ")}</span>
                          </span>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                )}
                <span className="mt-1 block text-xs text-muted-foreground">{translateNow("source.relay.help.a3rel0004")}</span>
              </dd>
            </>
          ) : null}
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.version.dd167905de")}</dt>
          <dd className="font-mono text-xs">{agent.version || "-"}</dd>
        </div>
        {isOffboarded(agent) && (
          <>
            {agent.offboarded_at && (
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.offboarded.bc5f0c93d1")}</dt>
                <dd>{formatAgentTime(agent.offboarded_at)}</dd>
              </div>
            )}
            {agent.offboarded_by && (
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.offboarded.by.4c49b0d40c")}</dt>
                <dd className="break-all font-mono text-xs">{who(agent.offboarded_by, agent.offboarded_by_person)}</dd>
              </div>
            )}
            {agent.offboard_reason && (
              <div>
                <dt className="font-medium text-muted-foreground">{translateNow("source.offboard.reason.6c2b7a820c")}</dt>
                <dd>{agent.offboard_reason}</dd>
              </div>
            )}
          </>
        )}
      </dl>
      <section aria-labelledby="endpoint-discovery-heading" className="grid gap-2 border-t border-border pt-3 text-sm">
        <div>
          <h3 id="endpoint-discovery-heading" className="font-semibold">
            {t("agents.endpointDiscovery.heading")}
          </h3>
          <p className="mt-1 text-muted-foreground">{t("agents.endpointDiscovery.description", { path: reportPath })}</p>
        </div>
        <dl className="grid gap-1">
          <div>
            <dt className="font-medium text-muted-foreground">{t("agents.endpointDiscovery.reportPath")}</dt>
            <dd className="break-all font-mono text-xs">{reportPath}</dd>
          </div>
        </dl>
        {capabilities.length === 0 ? <p className="text-sm text-muted-foreground">{t("agents.endpointDiscovery.none")}</p> : null}
        <ul className="grid gap-2">
          {capabilities.map((capability) => (
            <li key={capability.source_kind} className="grid gap-1 border-l-2 border-brand-accent/60 pl-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs">{capability.source_kind}</span>
                <span className="text-xs text-muted-foreground">
                  {capability.metadata_only ? t("agents.endpointDiscovery.metadataOnly") : t("agents.endpointDiscovery.payload")}
                </span>
                {!capability.private_key_bytes && <span className="text-xs text-muted-foreground">{t("agents.endpointDiscovery.noKeyBytes")}</span>}
              </div>
              <span className="text-muted-foreground">{capability.label}</span>
              {capability.enable_flags?.length ? <span className="font-mono text-2xs text-muted-foreground">{capability.enable_flags.join(" ")}</span> : null}
            </li>
          ))}
        </ul>
        <div className="flex flex-wrap gap-2">
          <Link className="text-sm font-medium text-brand-accent underline-offset-4 hover:underline" to="/discovery?tab=runs">
            {t("agents.endpointDiscovery.viewRuns")}
          </Link>
          <Link className="text-sm font-medium text-brand-accent underline-offset-4 hover:underline" to="/discovery">
            {t("agents.endpointDiscovery.viewFindings")}
          </Link>
        </div>
        {connection.state === "offline" && (
          <p className="rounded-control border border-status-warning/35 bg-status-warning/5 p-3 text-sm text-muted-foreground">
            {t("agents.endpointDiscovery.staleRecovery")}
          </p>
        )}
      </section>
      <section aria-labelledby="agent-service-posture-heading" className="grid gap-3 border-t border-border pt-3 text-sm">
        <div>
          <h3 id="agent-service-posture-heading" className="font-semibold">
            {t("agents.design.servicePostureHeading")}
          </h3>
          <p className="mt-1 text-muted-foreground">{t("agents.design.servicePostureHelp")}</p>
        </div>
        {agent.workload_api ? (
          <div className="rounded-control border border-border p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium">{t("agents.design.workloadAPI")}</span>
              <span>{agent.workload_api.state}</span>
            </div>
            <p className="mt-1 text-muted-foreground">{agent.workload_api.detail}</p>
            <p className="mt-1 text-xs text-muted-foreground">{t("agents.design.svidsIssued", { count: String(agent.workload_api.svids_issued) })}</p>
            {agent.workload_api.reported_at && (
              <p className="mt-1 text-xs text-muted-foreground">{t("agents.design.reportedAt", { date: formatAgentTime(agent.workload_api.reported_at) })}</p>
            )}
          </div>
        ) : (
          <p className="text-muted-foreground">{t("agents.design.workloadAPIUnreported")}</p>
        )}
        {agent.enrollment_proxy ? (
          <div className="rounded-control border border-border p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium">{t("agents.design.enrollmentProxy")}</span>
              <span>{agent.enrollment_proxy.state}</span>
            </div>
            <p className="mt-1 text-muted-foreground">{agent.enrollment_proxy.detail}</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {t("agents.design.proxyUpstreams", {
                healthy: String(agent.enrollment_proxy.healthy_upstreams),
                unhealthy: String(agent.enrollment_proxy.unhealthy_upstreams),
                unknown: String(agent.enrollment_proxy.unknown_upstreams),
              })}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              {t("agents.design.proxyRequests", {
                forwarded: String(agent.enrollment_proxy.forwarded_requests),
                refused: String(agent.enrollment_proxy.refused_requests),
                failures: String(agent.enrollment_proxy.upstream_failures),
              })}
            </p>
            {agent.enrollment_proxy.reported_at && (
              <p className="mt-1 text-xs text-muted-foreground">
                {t("agents.design.reportedAt", { date: formatAgentTime(agent.enrollment_proxy.reported_at) })}
              </p>
            )}
          </div>
        ) : (
          <p className="text-muted-foreground">{t("agents.design.enrollmentProxyUnreported")}</p>
        )}
      </section>
    </div>
  );
}

const connectionLabels = {
  online: "agents.connection.online",
  offline: "agents.connection.offline",
  unknown: "agents.connection.unknown",
  offboarded: "agents.connection.offboarded",
} as const satisfies Record<string, MessageKey>;
type ConnectionState = keyof typeof connectionLabels;

// The control plane owns the heartbeat interval. An active enrollment or a
// recent-looking timestamp alone never establishes a live connection.
function agentConnection(agent: Agent): { state: ConnectionState; detail: string } {
  const p = agent.presence;
  if (isOffboarded(agent)) return { state: "offboarded", detail: p?.state === "offboarded" ? p.detail : "" };
  if (p?.state === "online" && p.online === true) return { state: "online", detail: p.detail };
  if (p?.online === false) {
    if (p.state === "stale" || p.state === "clock_skew") return { state: "offline", detail: p.detail };
    if (p.state === "unreported") return { state: "unknown", detail: p.detail };
  }
  return { state: "unknown", detail: translateNow("agents.connection.unavailable") };
}

function ConnectionBadge({ state }: { state: ConnectionState }) {
  const { t } = useTranslation();
  const tone = state === "online" ? "success" : state === "offline" ? "warning" : "neutral";
  return <StatusBadge vocabulary="agent" value={state} label={t(connectionLabels[state])} tone={tone} />;
}

function enrollmentStatus(agent: Agent): string {
  return isOffboarded(agent) ? "offboarded" : agent.status || translateNow("agents.connection.unknown");
}

function isOffboarded(agent: Agent): boolean {
  return Boolean(agent.offboarded_at) || agent.status?.toLowerCase() === "offboarded" || agent.presence?.state === "offboarded";
}
