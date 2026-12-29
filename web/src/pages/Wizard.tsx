import { RecordingNotices } from "@/components/RecordingNotices";
import { GovernanceSummary } from "@/components/GovernanceSummary";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Cable, CheckCircle2, Loader2, Network, RotateCcw, Server, ShieldCheck } from "lucide-react";
import {
  ApiError,
  api,
  type Agent,
  type ConnectorCatalogItem,
  type DeploymentTarget,
  type EnrollmentToken,
  type Identity,
  type ProtocolProfileStatus,
  type TenantSetupChecklist,
} from "@/lib/api";
import { useAuth } from "@/auth/AuthProvider";
import { WizardLeaseProof, type WizardLeaseAttempt } from "@/pages/wizard/WizardLeaseProof";
import { WarningsStep } from "@/pages/wizard/WarningsStep";
import { warningChannelReady } from "@/lib/warningsReminder";
import { FirstCertificateStep } from "@/pages/wizard/FirstCertificateStep";
import type { WizardRecordedCertificate } from "@/lib/wizardFirstCertificate";
import { PageHeader } from "@/components/PageHeader";
import { AgentInstallInstructions } from "@/components/AgentInstallInstructions";
import { HostDeployChoice } from "@/components/HostDeployChoice";
import { AgentChannelSetup } from "@/components/AgentChannelSetup";
import { Button } from "@/components/ui/button";
import { StepShell, type CarouselStep } from "@/components/wizard/StepShell";
import { forgetIssuedIdentity, tenantSetupQueryKey } from "@/lib/onboardingState";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { hasPermission } from "@/lib/access";
import { useCan } from "@/components/rbac";
import { OrganizationStep } from "@/pages/wizard/OrganizationStep";
import { DestinationFields } from "@/pages/connectors/DestinationFields";
import { EndpointBindingWorkflow } from "@/pages/connectors/EndpointBindingWorkflow";
import { defaultTargetConfig } from "@/lib/connectorTargetTemplates";
import { SetupHealthSummary } from "@/pages/wizard/SetupHealthSummary";
import { SetupIssuerChoice } from "@/pages/wizard/SetupIssuerChoice";
import { SetupKeyBackup } from "@/pages/wizard/SetupKeyBackup";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { useRuntimeOperationExecution, useCapabilityExecution } from "@/lib/capabilities";
import { buildAgentInstallPlan } from "@/lib/agentInstall";
import { useRetryKey } from "@/lib/useRetryKey";

type WizardStepID = "organization" | "issuer" | "protocols" | "certificate" | "integrations" | "agent" | "warnings" | "complete";

/** The first step whose recorded setup is unfinished. A reload resumes there
 * instead of replaying steps the server already records as done. */
export function resumeStepID(checklist: TenantSetupChecklist): WizardStepID {
  if (!checklist.organization_named) return "organization";
  const source = checklist.setup_issuer_source;
  const chosen = source === "deferred" || ((source === "private" || source === "external") && Boolean(checklist.setup_issuer_id?.trim()));
  if (!chosen || !checklist.key_backup_confirmed) return "issuer";
  if (!checklist.first_workload_certificate) return "protocols";
  return checklist.agent_seen ? "complete" : "integrations";
}

function optionalCatalogIsUnavailable(reason: unknown): boolean {
  return reason instanceof ApiError && [404, 501, 503].includes(reason.status);
}

function optionalCatalog<T>(result: PromiseSettledResult<T>): T | undefined {
  if (result.status === "fulfilled") return result.value;
  if (optionalCatalogIsUnavailable(result.reason)) return undefined;
  throw result.reason;
}

export function onboardingSteps(t: ReturnType<typeof useTranslation>["t"]): CarouselStep[] {
  return [
    { id: "organization", label: t("wizard.organization.heading"), description: t("wizard.organization.description") },
    {
      id: "issuer",
      label: t("wizard.issuer.stepLabel"),
      description: t("wizard.issuer.stepDescription"),
    },
    { id: "protocols", label: t("wizard.protocols.stepLabel"), description: t("wizard.protocols.stepDescription") },
    {
      id: "certificate",
      label: translateNow("source.issue.certificate.ff84c7ec37"),
      description: translateNow("source.create.the.first.workload.identity.and.iss.e199fc813f"),
    },
    {
      id: "integrations",
      label: t("wizard.integrations.stepLabel"),
      description: t("wizard.integrations.stepDescription"),
    },
    {
      id: "agent",
      label: t("wizard.agent.stepLabel"),
      description: t("wizard.agent.stepDescription"),
    },
    {
      id: "warnings",
      label: t("wizard.warnings.stepLabel"),
      description: t("wizard.warnings.stepDescription"),
    },
    {
      id: "complete",
      label: translateNow("source.complete.143b270a32"),
      description: t("wizard.organization.finishStep"),
    },
  ];
}

/** The guide records tenant setup choices on the server and checks the
 * actual signer, issued certificate and enrolled agent as the operator proceeds. */
export function Wizard({ pollMs = 4000 }: { pollMs?: number }) {
  const { user, preview } = useAuth();
  const scope = JSON.stringify([user?.tenant_id, user?.subject, preview]);
  return <WizardBody key={scope} pollMs={pollMs} />;
}

function WizardBody({ pollMs }: { pollMs: number }) {
  const { t } = useTranslation();
  const [agentFirst, setAgentFirst] = useState(false);
  const steps = onboardingSteps(t)
    .filter((step) => !agentFirst || step.id !== "integrations")
    .map((step) => (agentFirst && step.id === "certificate" ? { ...step, label: t("wizard.firstLeaf.firstTask") } : step));
  const [stepIndex, setStepIndex] = useState(0);
  const [issuerReady, setIssuerReady] = useState(false);
  const [issuerProof, setIssuerProof] = useState<string | null>(null);
  const [deploymentKeyLoaded, setDeploymentKeyLoaded] = useState<boolean | undefined>();
  const [protocolSummary, setProtocolSummary] = useState<string | null>(null);
  const [recorded, setRecorded] = useState<WizardRecordedCertificate | null>(null);
  const certificate = recorded?.result.certificate.status === "active" ? recorded.identity : null;
  const onRecorded = useCallback((value: WizardRecordedCertificate | null) => setRecorded(value), []);
  const [integrationSummary, setIntegrationSummary] = useState<string | null>(null);
  const [lease, setLease] = useState<WizardLeaseAttempt | null>(null);
  const [agent, setAgent] = useState<Agent | null>(null);
  const [agentDeferred, setAgentDeferred] = useState(false);
  const [warningsDeferred, setWarningsDeferred] = useState(false);
  const warningChannels = useApiQuery(["alert-center", "channels"], () => api.notificationChannels(), { retry: false });
  const warningsAnswered = warningsDeferred || warningChannelReady(warningChannels.data?.items);
  const onAgent = useCallback(
    (nextAgent: Agent | null) => {
      setAgent(nextAgent);
      setAgentDeferred(false);
    },
    [setAgent, setAgentDeferred],
  );
  const { user, preview } = useAuth();
  const canConfigure = useCan("*") && !preview;
  const queryClient = useQueryClient();
  const setupKey = tenantSetupQueryKey(user?.tenant_id);
  const setup = useApiQuery(setupKey, () => api.tenantSetupChecklist(), { enabled: !preview && Boolean(user?.tenant_id), retry: false });
  const [savingCompletion, setSavingCompletion] = useState(false);
  const [savingOrganization, setSavingOrganization] = useState(false);
  const [completionError, setCompletionError] = useState("");
  const completionRequest = useRef<{ value: boolean; key: string } | null>(null);
  const completed = setup.data?.guide_complete === true;
  const [editingIssuer, setEditingIssuer] = useState(false);
  const source = setup.data?.setup_issuer_source;
  const id = setup.data?.setup_issuer_id?.trim() ?? "";
  const pinned = (source === "private" || source === "external") && Boolean(id);
  const useSetupIssuer = source === "deferred" && !id;
  const selectionReady = !setup.error && !editingIssuer && (pinned || useSetupIssuer);

  const currentStep = steps[stepIndex]?.id as WizardStepID;

  // Resume once, when the recorded checklist first arrives.
  const resumed = useRef(false);
  useEffect(() => {
    if (resumed.current || !setup.data || completed) return;
    resumed.current = true;
    const index = steps.findIndex((step) => step.id === resumeStepID(setup.data!));
    if (index > 0) setStepIndex(index);
  }, [setup.data, completed, steps]);

  // The old browser-local identity ID has no CSR or request-key binding.
  // It cannot establish delivery. The new workflow retains an exact attempt
  // in memory only and explains reload uncertainty instead of minting on mount.
  useEffect(() => {
    forgetIssuedIdentity();
  }, []);

  const nextEnabled =
    currentStep === "organization" ||
    (currentStep === "issuer" && issuerReady && selectionReady) ||
    (currentStep === "protocols" && Boolean(protocolSummary)) ||
    (currentStep === "certificate" && selectionReady && ((useSetupIssuer && Boolean(certificate)) || setup.data?.first_workload_certificate === true)) ||
    (currentStep === "integrations" && Boolean(integrationSummary)) ||
    (currentStep === "agent" && (Boolean(agent) || agentDeferred)) ||
    (currentStep === "warnings" && warningsAnswered);

  function startWithAgent() {
    setAgentFirst(true);
    setStepIndex((current) => current + 1);
  }

  function resetWizard() {
    setStepIndex(0);
    setAgentFirst(false);
    setIssuerReady(false);
    setEditingIssuer(false);
    setIssuerProof(null);
    setDeploymentKeyLoaded(undefined);
    setProtocolSummary(null);
    setRecorded(null);
    setIntegrationSummary(null);
    setAgent(null);
    setAgentDeferred(false);
    setWarningsDeferred(false);
    forgetIssuedIdentity();
  }

  async function setGuideCompletion(value: boolean) {
    if (!canConfigure || savingCompletion) return;
    setSavingCompletion(true);
    setCompletionError("");
    if (completionRequest.current?.value !== value) completionRequest.current = { value, key: newIdempotencyKey() };
    try {
      const saved = await api.setSetupGuideCompletion(value, completionRequest.current.key);
      queryClient.setQueryData(setupKey, saved);
      completionRequest.current = null;
      if (!value) resetWizard();
    } catch (error) {
      setCompletionError(error instanceof Error ? error.message : String(error));
    } finally {
      setSavingCompletion(false);
    }
  }

  const importLink =
    !preview && hasPermission(user, "certs:read") && hasPermission(user, "certs:write") ? (
      <Link className="text-primary underline" to="/certificates?import=new">
        {t("certImport.open")}
      </Link>
    ) : undefined;

  if (completed) {
    return (
      <section aria-labelledby="wizard-heading" className="mx-auto grid max-w-3xl gap-6">
        <PageHeader
          title={translateNow("source.set.up.trstctl.b56c208e41")}
          titleId="wizard-heading"
          description={t("wizard.organization.guideFinished")}
          actions={importLink}
        />
        <section className="ui-panel grid gap-4 p-comfortable" aria-labelledby="setup-complete-heading">
          <div className="flex items-start gap-3">
            <CheckCircle2 className="mt-1 h-5 w-5 shrink-0 text-status-success" aria-hidden="true" />
            <div>
              <h2 id="setup-complete-heading" className="text-title font-semibold">
                {translateNow("source.setup.complete.aadaf35950")}
              </h2>
              {setup.data?.first_workload_certificate && <p className="mt-1 text-sm text-muted-foreground">{t("wizard.firstLeaf.completed")}</p>}
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Link
              to="/certificates"
              className="inline-flex min-h-10 items-center justify-center rounded-control bg-primary px-3 py-2 text-sm font-medium text-primary-foreground shadow-elevation1 transition hover:brightness-110 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-background"
            >
              {translateNow("source.track.and.renew.certificates.f0f36882b6")}
            </Link>
            <Button type="button" variant="outline" disabled={!canConfigure || savingCompletion} onClick={() => void setGuideCompletion(false)}>
              <RotateCcw className="h-4 w-4" aria-hidden="true" />
              {translateNow("source.reopen.setup.guide.0f10355fd2")}
            </Button>
          </div>
          <SetupHealthSummary />
          {completionError && <p role="alert">{completionError}</p>}
        </section>
      </section>
    );
  }

  return (
    <section aria-labelledby="wizard-heading" className="mx-auto grid max-w-3xl gap-6">
      <PageHeader
        title={translateNow("source.set.up.trstctl.b56c208e41")}
        titleId="wizard-heading"
        description={t("wizard.header.description")}
        actions={importLink}
        technicalDetails={t("wizard.header.technicalDetails")}
      />
      <GovernanceSummary />
      <RecordingNotices notices={setup.data?.recording_notices} />

      <StepShell
        steps={steps}
        currentIndex={stepIndex}
        onPrevious={() => {
          if (currentStep === "agent" && agentFirst) setAgentFirst(false);
          setStepIndex((current) => Math.max(0, current - 1));
        }}
        onNext={currentStep === "complete" ? undefined : () => setStepIndex((current) => Math.min(steps.length - 1, current + 1))}
        nextDisabled={!nextEnabled || savingOrganization}
        nextHint={
          nextEnabled ? undefined : currentStep !== "issuer" ? t("wizard.next.finish") : t(issuerReady ? "wizard.next.authority" : "wizard.next.signing")
        }
        nextLabel={nextLabel(currentStep, t)}
      >
        {currentStep === "organization" && (
          <OrganizationStep
            checklist={setup.data}
            readError={setup.error}
            canConfigure={canConfigure}
            preview={preview}
            onRetry={setup.refetch}
            onSaving={setSavingOrganization}
            onSaved={(value) => queryClient.setQueryData(setupKey, value)}
            onContinue={() => setStepIndex(1)}
          />
        )}
        {currentStep === "issuer" && (
          <>
            <IssuerStep
              ready={issuerReady}
              proof={issuerProof}
              onKeyStatus={setDeploymentKeyLoaded}
              onReady={(_name, proof) => {
                setIssuerProof(proof);
                setIssuerReady(true);
              }}
            />
            {setup.error || !setup.data || !user?.tenant_id ? (
              <div role="status">
                <p>{t(setup.loading && !setup.error ? "wizard.health.loading" : "wizard.authority.unreadableChoice")}</p>
                {setup.error && <p>{setup.error}</p>}
                <Button type="button" variant="outline" disabled={setup.fetching} onClick={setup.refetch}>
                  {t("wizard.authority.retryChoice")}
                </Button>
              </div>
            ) : (
              <SetupIssuerChoice
                user={{ tenant_id: user.tenant_id, subject: user.subject, email: user.email }}
                checklist={setup.data}
                canConfigure={canConfigure}
                onEditing={setEditingIssuer}
                onSaved={(value) => {
                  queryClient.setQueryData(setupKey, value);
                  setRecorded(null);
                  setIntegrationSummary(null);
                }}
              />
            )}
            <SetupKeyBackup
              keyLoaded={deploymentKeyLoaded}
              canConfirm={canConfigure && Boolean(setup.data) && !setup.error}
              confirmed={setup.data?.key_backup_confirmed === true}
              onSaved={(value) => queryClient.setQueryData(setupKey, value)}
            />
          </>
        )}
        {currentStep === "protocols" && <ProtocolProfileStep onReady={setProtocolSummary} />}
        {currentStep === "certificate" &&
          (!selectionReady ? (
            <div role="alert">
              <p>{t(setup.error || !setup.data ? "wizard.authority.unreadableChoice" : "wizard.authority.choiceMissing")}</p>
              <Button type="button" variant="outline" onClick={() => setStepIndex(1)}>
                {t("wizard.authority.chooseOther")}
              </Button>
            </div>
          ) : pinned ? (
            <section className="grid gap-3" aria-labelledby="setup-pinned-request">
              <h3 id="setup-pinned-request" className="text-title font-semibold">
                {t("wizard.authority.pinTitle")}
              </h3>
              <p>{t("wizard.authority.pinBody", { source, id })}</p>
              <Link className="text-link underline" to={"/request?setup_issuer=" + encodeURIComponent(source + ":" + id)}>
                {t("wizard.authority.pinAction")}
              </Link>
              <Button type="button" variant="outline" onClick={startWithAgent}>
                {t("wizard.authority.laterTask")}
              </Button>
            </section>
          ) : (
            <FirstCertificateStep onRecorded={onRecorded} onAgentFirst={startWithAgent} />
          ))}
        {currentStep === "integrations" && certificate && (
          <IntegrationProofStep identity={certificate} onReady={setIntegrationSummary} lease={lease} setLease={setLease} />
        )}
        {currentStep === "agent" && <AgentStep pollMs={pollMs} agent={agent} deferred={agentDeferred} onAgent={onAgent} onDefer={setAgentDeferred} />}
        {currentStep === "warnings" && <WarningsStep deferred={warningsDeferred} onDefer={setWarningsDeferred} />}
        {currentStep === "complete" && (
          <CompleteStep
            certificateName={certificate?.name ?? null}
            issuerName={recorded?.result.certificate.issuer ?? null}
            protocolSummary={protocolSummary}
            integrationSummary={integrationSummary}
            agent={agent}
            agentDeferred={agentDeferred}
            onComplete={() => void setGuideCompletion(true)}
            disabled={!canConfigure || savingCompletion}
          />
        )}
      </StepShell>
      {completionError && <p role="alert">{completionError}</p>}
    </section>
  );
}

function ProtocolProfileStep({ onReady }: { onReady: (summary: string) => void }) {
  const { t } = useTranslation();
  // A server without the evaluation profile has nothing to read, so it is not asked.
  const profileRead = useRuntimeOperationExecution("getProtocolProfile");
  const notOffered = profileRead.enforced && !profileRead.checking && profileRead.state === "unavailable";
  const [status, setStatus] = useState<ProtocolProfileStatus | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [loading, setLoading] = useState(true);
  const [activating, setActivating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadStatus() {
    setLoading(true);
    setError(null);
    try {
      const next = await api.protocolProfileStatus();
      setStatus(next);
      setUnavailable(false);
      if (next.active) onReady(t("wizard.protocols.summaryActive"));
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        // Production deployments keep protocols config-controlled. A missing
        // eval control is expected there and must not trap first-run setup.
        setUnavailable(true);
        onReady(t("wizard.protocols.summaryOperator"));
      } else {
        setError(t("wizard.protocols.statusError", { error: String(err instanceof Error ? err.message : err) }));
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (profileRead.checking) return;
    if (!notOffered) {
      void loadStatus();
      return;
    }
    setUnavailable(true);
    setLoading(false);
    onReady(t("wizard.protocols.summaryOperator"));
    // This is a one-time server-state read when the carousel mounts this step.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profileRead.checking, notOffered]);

  async function activate() {
    setActivating(true);
    setError(null);
    try {
      const next = await api.activateProtocolProfile();
      if (!next.active) throw new Error(t("wizard.protocols.inactiveError"));
      setStatus(next);
      onReady(t("wizard.protocols.summaryActive"));
    } catch (err) {
      setError(t("wizard.protocols.activationError", { error: String(err instanceof Error ? err.message : err) }));
    } finally {
      setActivating(false);
    }
  }

  return (
    <section aria-labelledby="step-protocols-heading" className="grid gap-4">
      <div className="flex items-start gap-3">
        <Network className="mt-1 h-5 w-5 shrink-0 text-brand-accent" aria-hidden="true" />
        <div>
          <h3 id="step-protocols-heading" className="text-title font-semibold">
            {t("wizard.protocols.heading")}
          </h3>
          {status && <p className="mt-1 text-sm text-muted-foreground">{t("wizard.protocols.description")}</p>}
        </div>
      </div>

      {loading && (
        <p className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          {t("wizard.protocols.loading")}
        </p>
      )}
      {status && (
        <div className="grid gap-3">
          <p className="text-sm text-muted-foreground">{t("wizard.protocols.responders", { protocols: status.protocols.join(", ") })}</p>
          {status.active ? (
            <div className="grid gap-1">
              <p className="flex items-center gap-2 text-sm font-medium text-status-success">
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                {t("wizard.protocols.active")}
              </p>
              <p className="text-xs text-muted-foreground">{t("wizard.protocols.readinessNote")}</p>
            </div>
          ) : (
            <Button type="button" className="justify-self-start" onClick={() => void activate()} disabled={activating}>
              {activating && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
              {t("wizard.protocols.activate")}
            </Button>
          )}
        </div>
      )}
      {unavailable && (
        <div className="grid justify-items-start gap-2">
          <p className="text-sm text-muted-foreground">{t("wizard.protocols.unavailable")}</p>
          <p className="text-sm text-muted-foreground">{t("wizard.protocols.validateHost")}</p>
          <code className="text-sm">{t("wizard.protocols.checkCommand")}</code>
        </div>
      )}
      {(unavailable || status?.active) && (
        <Link
          className="justify-self-start text-sm font-medium underline underline-offset-2"
          to="/protocols#protocol-guide-heading"
          target="_blank"
          rel="noopener noreferrer"
        >
          {t("wizard.protocols.openGuide")}
        </Link>
      )}
      {error && (
        <div className="grid justify-items-start gap-2">
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
          <Button type="button" variant="outline" onClick={() => void loadStatus()} disabled={loading}>
            {t("wizard.protocols.retry")}
          </Button>
        </div>
      )}
    </section>
  );
}

function IssuerStep({
  onReady,
  onKeyStatus,
  proof,
  ready,
}: {
  onReady: (name: string, proof: string) => void;
  onKeyStatus: (value: boolean | undefined) => void;
  proof: string | null;
  ready: boolean;
}) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function confirmIssuer() {
    setBusy(true);
    setError(null);
    try {
      const system = await api.platformSystem();
      onKeyStatus(system.deployment_key_loaded);
      const signer = system.dependencies.find((dependency) => dependency.name.toLowerCase() === "signer");
      if (system.signer_mode === "none" || !signer?.ready) {
        throw new Error(t("wizard.issuer.signerUnhealthy", { error: signer?.error ?? t("wizard.issuer.signerMissing") }));
      }
      onReady(t("wizard.firstLeaf.signerOnly"), t("wizard.firstLeaf.signerHealth"));
    } catch (err) {
      setError(t("wizard.issuer.error", { error: String(err instanceof Error ? err.message : err) }));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="step-issuer-heading" className="grid gap-4">
      <div className="flex items-start gap-3">
        <Server className="mt-1 h-5 w-5 shrink-0 text-brand-accent" aria-hidden="true" />
        <div>
          <h3 id="step-issuer-heading" className="text-title font-semibold">
            {t("wizard.issuer.heading")}
          </h3>
          <p className="mt-1 text-sm text-muted-foreground">{t("wizard.firstLeaf.signerDescription")}</p>
        </div>
      </div>
      {ready ? (
        <p className="flex items-center gap-2 text-sm font-medium text-status-success">
          <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
          {proof ?? t("wizard.firstLeaf.signerHealth")}
        </p>
      ) : (
        <Button type="button" className="justify-self-start" onClick={() => void confirmIssuer()} disabled={busy}>
          {busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          {t("wizard.issuer.check")}
        </Button>
      )}
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
    </section>
  );
}

function IntegrationProofStep({
  identity,
  onReady,
  lease,
  setLease,
}: {
  identity: Identity;
  onReady: (summary: string) => void;
  lease: WizardLeaseAttempt | null;
  setLease: (attempt: WizardLeaseAttempt | null) => void;
}) {
  const { t } = useTranslation();
  const externalCAList = useCapabilityExecution("F4", "listExternalCAs");
  const externalCAIssue = useCapabilityExecution("F4", "issueExternalCA");
  const issueRetry = useRetryKey();
  const [connectorKinds, setConnectorKinds] = useState<ConnectorCatalogItem[]>([]);
  const [externalCAs, setExternalCAs] = useState<Array<{ id: string; name: string }>>([]);
  const [connectorKind, setConnectorKind] = useState("nginx");
  const [targetName, setTargetName] = useState("first-nginx");
  const [targetConfig, setTargetConfig] = useState(() => defaultTargetConfig("nginx"));
  const [savedDestination, setSavedDestination] = useState<DeploymentTarget | null>(null);
  const targetAttempt = useRef<{ body: string; key: string } | null>(null);
  const destination = connectorKinds.find((item) => item.name === connectorKind);
  const [externalCAID, setExternalCAID] = useState("");
  const [csrPEM, setCSRPEM] = useState("");
  const [dnsNames, setDNSNames] = useState("");
  const [connectorStatus, setConnectorStatus] = useState<string | null>(null);
  const [externalCAStatus, setExternalCAStatus] = useState<string | null>(null);
  const leaseStatus = lease?.state === "issued";
  const [loadingCatalogs, setLoadingCatalogs] = useState(true);
  const [catalogFailed, setCatalogFailed] = useState(false);
  const [catalogAttempt, setCatalogAttempt] = useState(0);
  const [otherBusy, setBusy] = useState<"connector" | "external-ca" | null>(null);
  const busy = lease?.state === "sending" ? "lease" : otherBusy;
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (externalCAList.checking) return;
    let active = true;
    setLoadingCatalogs(true);
    setCatalogFailed(false);
    setConnectorKinds([]);
    setExternalCAs([]);
    const externalCARead = externalCAList.runnable ? api.externalCAs() : Promise.resolve([]);
    void Promise.allSettled([api.connectorCatalog(), externalCARead])
      .then(([catalogResult, caResult]) => {
        if (!active) return;
        try {
          const kinds = optionalCatalog(catalogResult)?.items ?? [];
          const availableCAs = (optionalCatalog(caResult) ?? []).map(({ id, name }) => ({ id, name }));
          setConnectorKinds(kinds);
          if (kinds.length > 0) {
            const name = kinds.find((item) => item.name === "nginx")?.name ?? kinds[0].name;
            setConnectorKind(name);
            setTargetName("first-" + name);
            setTargetConfig(defaultTargetConfig(name));
          }
          setExternalCAs(availableCAs);
          setExternalCAID(availableCAs[0]?.id ?? "");
        } catch {
          setExternalCAID("");
          setCatalogFailed(true);
        }
      })
      .finally(() => {
        if (active) setLoadingCatalogs(false);
      });
    return () => {
      active = false;
    };
    // Catalog discovery is one served read when this optional carousel step mounts.
  }, [catalogAttempt, externalCAList.checking, externalCAList.runnable]);

  useEffect(() => {
    if (connectorStatus && externalCAStatus && leaseStatus) {
      onReady(t("wizard.destination.result"));
    }
  }, [connectorStatus, externalCAStatus, leaseStatus, onReady, t]);

  async function saveDestination(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || savedDestination || !destination) return;
    setBusy("connector");
    setError(null);
    try {
      const parsed = JSON.parse(targetConfig) as unknown;
      if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") throw new Error(t("connectors.host.invalidConfig"));
      const payload = { name: targetName.trim(), connector: destination.name, config: parsed as Record<string, unknown> };
      const body = JSON.stringify(payload);
      if (targetAttempt.current?.body !== body) targetAttempt.current = { body, key: newIdempotencyKey() };
      const target = await api.createConnectorTarget(payload, targetAttempt.current.key);
      if (!target.id || target.name !== payload.name || target.connector !== destination.name || !target.enabled)
        throw new Error(t("wizard.destination.review"));
      setSavedDestination(target);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function issueExternalCA(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    if (!externalCAIssue.runnable) {
      setError(
        `External-CA issuance is unavailable: ${
          externalCAIssue.unavailable?.detail ??
          (externalCAIssue.state === "denied" ? translateNow("capabilities.reason.permissionBlocked") : translateNow("capabilities.reason.notAttached"))
        }`,
      );
      return;
    }
    setBusy("external-ca");
    try {
      const request = {
        csr_pem: csrPEM,
        dns_names: dnsNames
          .split(",")
          .map((name) => name.trim())
          .filter(Boolean),
        ttl_seconds: 900,
      };
      const issued = await api.issueExternalCA(externalCAID, request, issueRetry.keyFor([externalCAID, request]));
      issueRetry.finish();
      setExternalCAStatus(`${issued.issuer} issued serial ${issued.serial}`);
    } catch (err) {
      setError(`External-CA issuance failed: ${String(err instanceof Error ? err.message : err)}`);
    } finally {
      setBusy(null);
    }
  }

  const noConfiguredCatalogs = !lease && !loadingCatalogs && !catalogFailed && connectorKinds.length === 0 && externalCAs.length === 0;

  return (
    <section aria-labelledby="step-integrations-heading" className="grid gap-5">
      <div className="flex items-start gap-3">
        <Cable className="mt-1 h-5 w-5 shrink-0 text-brand-accent" aria-hidden="true" />
        <div>
          <h3 id="step-integrations-heading" className="text-title font-semibold">
            {t("wizard.integrations.heading")}
          </h3>
          <p className="mt-1 text-sm text-muted-foreground">{t("wizard.integrations.description")}</p>
        </div>
      </div>

      {loadingCatalogs && (
        <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> {t("wizard.integrations.loading")}
        </p>
      )}

      {noConfiguredCatalogs ? (
        <div role="status" className="rounded-control border border-border bg-muted/30 p-4 text-sm">
          <p>{t("wizard.integrations.noneConfigured")}</p>
        </div>
      ) : null}

      {catalogFailed ? (
        <div role="alert" className="rounded-control border border-destructive/30 bg-destructive/10 p-4 text-sm text-destructive">
          <p className="font-medium">{t("wizard.integrations.catalogError")}</p>
          <Button type="button" variant="outline" className="mt-3" onClick={() => setCatalogAttempt((current) => current + 1)}>
            {t("admin.system.tryAgain")}
          </Button>
        </div>
      ) : null}

      {savedDestination ? (
        <section className="grid gap-3" aria-label={translateNow("source.deploy.through.connector.47966b95ca")}>
          <EndpointBindingWorkflow
            targets={[savedDestination]}
            identities={[]}
            defaults={{ owner_id: identity.owner_id }}
            onComplete={(binding) => {
              if (
                binding.target.id !== savedDestination.id ||
                binding.target.connector !== savedDestination.connector ||
                !binding.identity.id ||
                binding.identity.id === identity.id ||
                !binding.queued_lifecycle_intents.includes("ca.issue") ||
                !binding.queued_lifecycle_intents.includes("connector.deploy")
              ) {
                setError(t("wizard.destination.review"));
                return;
              }
              setConnectorStatus(binding.identity.id);
            }}
          />
          {connectorStatus && (
            <p role="status">
              {t("wizard.destination.queued")}{" "}
              <Link className="text-link underline" to={"/identities?identity=" + encodeURIComponent(connectorStatus)}>
                {connectorStatus}
              </Link>
            </p>
          )}
        </section>
      ) : connectorKinds.length > 0 ? (
        <form onSubmit={saveDestination} className="grid gap-3 rounded-control border border-border p-4" aria-labelledby="connector-proof-heading">
          <h4 id="connector-proof-heading" className="font-semibold">
            {t("wizard.integrations.connector.heading")}
          </h4>
          <p className="text-sm">{t("wizard.destination.custody")}</p>
          <fieldset className="grid gap-3" disabled={busy !== null}>
            <div className="grid gap-3 sm:grid-cols-2">
              <label htmlFor="wizard-connector-kind" className="grid gap-1 text-sm font-medium">
                {translateNow("source.connector.8f0d706fff")}
                <select
                  id="wizard-connector-kind"
                  value={connectorKind}
                  onChange={(event) => {
                    setConnectorKind(event.target.value);
                    setTargetConfig(defaultTargetConfig(event.target.value));
                    setTargetName(`first-${event.target.value}`);
                  }}
                  className="rounded-control border border-border bg-background px-3 py-2"
                >
                  {connectorKinds.map((item) => (
                    <option key={item.name} value={item.name}>
                      {item.name} ({item.kind})
                    </option>
                  ))}
                </select>
              </label>
              <label htmlFor="wizard-connector-target" className="grid gap-1 text-sm font-medium">
                {t("wizard.integrations.connector.targetName")}
                <input
                  id="wizard-connector-target"
                  value={targetName}
                  onChange={(event) => setTargetName(event.target.value)}
                  className="rounded-control border border-border bg-background px-3 py-2"
                />
              </label>
            </div>
            <label htmlFor="wizard-connector-config" className="grid gap-1 text-sm font-medium">
              {t("wizard.integrations.connector.config")}
              <textarea
                id="wizard-connector-config"
                value={targetConfig}
                onChange={(event) => setTargetConfig(event.target.value)}
                rows={3}
                spellCheck={false}
                className="rounded-control border border-border bg-background px-3 py-2 font-mono text-caption"
              />
            </label>
            <DestinationFields item={destination} config={targetConfig} onChange={setTargetConfig} required />
            <Button type="submit" className="justify-self-start" disabled={busy !== null || !targetName.trim() || !destination}>
              {busy === "connector" && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
              {t("wizard.destination.save")}
            </Button>
          </fieldset>
        </form>
      ) : null}

      {externalCAs.length > 0 ? (
        <form onSubmit={issueExternalCA} className="grid gap-3 rounded-control border border-border p-4" aria-labelledby="external-ca-proof-heading">
          <h4 id="external-ca-proof-heading" className="font-semibold">
            {t("wizard.integrations.externalCA.heading")}
          </h4>
          <label htmlFor="wizard-external-ca" className="grid gap-1 text-sm font-medium">
            {t("wizard.integrations.externalCA.label")}
            <select
              id="wizard-external-ca"
              value={externalCAID}
              onChange={(event) => setExternalCAID(event.target.value)}
              className="rounded-control border border-border bg-background px-3 py-2"
            >
              {externalCAs.length === 0 && <option value="">{t("wizard.integrations.externalCA.none")}</option>}
              {externalCAs.map((ca) => (
                <option key={ca.id} value={ca.id}>
                  {ca.name}
                </option>
              ))}
            </select>
          </label>
          <label htmlFor="wizard-external-ca-csr" className="grid gap-1 text-sm font-medium">
            {t("wizard.integrations.externalCA.csr")}
            <textarea
              id="wizard-external-ca-csr"
              value={csrPEM}
              onChange={(event) => setCSRPEM(event.target.value)}
              rows={4}
              spellCheck={false}
              placeholder={translateNow("source.begin.certificate.request.929bb0afef")}
              className="rounded-control border border-border bg-background px-3 py-2 font-mono text-caption"
            />
          </label>
          <label htmlFor="wizard-external-ca-dns" className="grid gap-1 text-sm font-medium">
            {t("wizard.integrations.externalCA.dns")}
            <input
              id="wizard-external-ca-dns"
              value={dnsNames}
              onChange={(event) => setDNSNames(event.target.value)}
              placeholder={t("wizard.integrations.externalCA.dnsPlaceholder")}
              className="rounded-control border border-border bg-background px-3 py-2"
            />
          </label>
          {externalCAStatus ? (
            <ProofStatus text={externalCAStatus} />
          ) : (
            <Button type="submit" className="justify-self-start" disabled={busy !== null || !externalCAID || !csrPEM.trim()}>
              {busy === "external-ca" && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}{" "}
              {translateNow("source.issue.through.external.ca.671d1a629f")}
            </Button>
          )}
        </form>
      ) : null}

      <WizardLeaseProof attempt={lease} onChange={setLease} disabled={busy !== null} />

      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
      <Button
        type="button"
        variant="ghost"
        className="justify-self-start"
        disabled={busy !== null}
        onClick={() => onReady("Integration proof skipped; configure systems and reopen setup")}
      >
        {t("wizard.integrations.skip")}
      </Button>
    </section>
  );
}

function ProofStatus({ text }: { text: string }) {
  return (
    <p className="flex items-center gap-2 text-sm font-medium text-status-success">
      <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
      {text}
    </p>
  );
}

const defaultAgentName = "edge-agent-1";

function AgentStep({
  agent,
  deferred,
  onAgent,
  onDefer,
  pollMs,
}: {
  agent: Agent | null;
  deferred: boolean;
  onAgent: (agent: Agent | null) => void;
  onDefer: (deferred: boolean) => void;
  pollMs: number;
}) {
  const { t } = useTranslation();
  const [enrollment, setEnrollment] = useState<{ token: EnrollmentToken; name: string; lookupKey: string } | null>(null);
  const token = enrollment?.token;
  const [agentIdentity, setAgentIdentity] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [minting, setMinting] = useState(false);
  const [deployHere, setDeployHere] = useState(true);
  const lookup = useApiQuery(["first-run-agent", enrollment?.lookupKey, enrollment?.name], () => api.agents(enrollment?.name), {
    enabled: Boolean(enrollment) && !agent && !deferred,
    live: { intervalMs: pollMs },
    retry: false,
  });
  useEffect(() => {
    if (!enrollment || agent || deferred) return;
    const matched = lookup.data?.find((row) => row.name === enrollment.name && row.status !== "offboarded" && row.first_heartbeat_at);
    if (matched) onAgent(matched);
  }, [agent, deferred, enrollment, lookup.data, onAgent]);

  async function mintToken() {
    setError(null);
    setMinting(true);
    try {
      const name = agentIdentity.trim() || defaultAgentName;
      const result = await api.createEnrollmentToken({ allowed_identity: name, require_unused_identity: true });
      setEnrollment({ token: result, name, lookupKey: newIdempotencyKey() });
      onAgent(null);
    } catch (err) {
      setError(`Could not mint an enrollment token: ${String(err instanceof Error ? err.message : err)}`);
    } finally {
      setMinting(false);
    }
  }

  const origin = typeof window !== "undefined" ? window.location.origin : "https://trstctl.example";
  const nameArg = enrollment?.name ?? (agentIdentity.trim() || defaultAgentName);
  const installPlan = buildAgentInstallPlan({
    origin,
    agentName: nameArg,
    roles: token?.roles,
    agentServer: token?.agent_server,
    agentServerName: token?.agent_server_name,
    publicOrigin: token?.public_origin,
  });

  return (
    <section aria-labelledby="step-agent-heading" className="grid gap-4">
      <div className="flex items-start gap-3">
        <ShieldCheck className="mt-1 h-5 w-5 shrink-0 text-brand-accent" aria-hidden="true" />
        <div>
          <h3 id="step-agent-heading" className="text-title font-semibold">
            {t("wizard.agent.heading")}
          </h3>
          <p className="mt-1 text-sm text-muted-foreground">{t("wizard.agent.description")}</p>
        </div>
      </div>
      <div className="grid gap-2 sm:grid-cols-[minmax(12rem,18rem)_auto] sm:items-end">
        <label className="grid gap-1 text-sm font-medium">
          {translateNow("source.agent.identity.698c87920a")}
          <input
            className="rounded-control border border-border bg-background px-3 py-2 text-sm font-normal"
            placeholder={defaultAgentName}
            value={agentIdentity}
            onChange={(event) => setAgentIdentity(event.target.value)}
            disabled={minting}
            autoComplete="off"
            spellCheck={false}
          />
        </label>
        {!token && <HostDeployChoice deploy={deployHere} onChange={setDeployHere} disabled={minting} />}
        <Button type="button" className="justify-self-start" onClick={() => void mintToken()} disabled={minting}>
          {minting && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          {translateNow("source.mint.enrollment.token.b50d28fa1d")}
        </Button>
      </div>
      {token && (
        <div>
          <p className="text-caption font-medium text-muted-foreground">{translateNow("source.bootstrap.token.2996dc8b78")}</p>
          <code className="mt-1 block break-all rounded-control bg-muted px-3 py-2 text-caption">{token.token}</code>
        </div>
      )}
      {!token && !agent && <AgentChannelSetup />}
      <p className="text-caption text-muted-foreground">{t("wizard.agent.commandIntro")}</p>
      {!token ? (
        <p className="rounded-control border border-border bg-muted/40 p-3 text-caption text-muted-foreground" role="status">
          {t("wizard.agent.commandPending")}
        </p>
      ) : installPlan.blockedReason ? (
        <p className="rounded-control border border-status-warning/40 bg-status-warning/10 p-3 text-caption" role="alert">
          {installPlan.blockedReason}
        </p>
      ) : (
        <AgentInstallInstructions key={enrollment?.lookupKey} plan={installPlan} deploy={deployHere} />
      )}
      {agent ? (
        <p className="flex items-center gap-2 text-sm font-medium text-status-success">
          <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
          {translateNow("source.agent.11b39c9377")} {agent.name} {translateNow("source.registered.dfd1beafbf")}
        </p>
      ) : enrollment && !deferred && !lookup.error && token?.agent_server && !installPlan.blockedReason ? (
        <p className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
          {lookup.fetching && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          {t("wizard.agent.awaitingHeartbeat", { name: enrollment.name, endpoint: token.agent_server })}
        </p>
      ) : null}
      <Button type="button" variant="outline" className="justify-self-start" disabled={!enrollment || deferred} onClick={lookup.refetch}>
        {translateNow("source.check.for.agent.1649b814df")}
      </Button>
      {deferred ? (
        <div className="grid justify-items-start gap-2 border-s-2 border-border ps-3 text-sm text-muted-foreground">
          <p>{t("wizard.agent.skipped")}</p>
          <Button type="button" variant="ghost" onClick={() => onDefer(false)}>
            {t("wizard.agent.resume")}
          </Button>
        </div>
      ) : (
        <Button type="button" variant="ghost" className="justify-self-start" onClick={() => onDefer(true)}>
          {t("wizard.agent.skip")}
        </Button>
      )}
      {(error || lookup.error) && (
        <p role="alert" className="text-sm text-destructive">
          {error || lookup.error}
        </p>
      )}
    </section>
  );
}

function CompleteStep({
  agent,
  agentDeferred,
  certificateName,
  integrationSummary,
  issuerName,
  protocolSummary,
  onComplete,
  disabled,
}: {
  agent: Agent | null;
  agentDeferred: boolean;
  certificateName: string | null;
  integrationSummary: string | null;
  issuerName: string | null;
  protocolSummary: string | null;
  onComplete: () => void;
  disabled: boolean;
}) {
  const { t } = useTranslation();
  return (
    <section aria-labelledby="step-complete-heading" className="grid gap-4">
      <h3 id="step-complete-heading" className="flex items-center gap-2 text-title font-semibold">
        <CheckCircle2 className="h-5 w-5 text-status-success" aria-hidden="true" />
        {t("wizard.firstLeaf.reviewSetup")}
      </h3>
      <dl className="grid gap-3 sm:grid-cols-2">
        <SummaryItem label={t("wizard.firstLeaf.issuerLabel")} value={issuerName ?? t("wizard.firstLeaf.unknownAuthority")} />
        <SummaryItem label="Protocols" value={protocolSummary ?? "Not configured"} />
        <SummaryItem label="Certificate" value={certificateName ?? t("wizard.firstLeaf.deferred")} />
        <SummaryItem label="Integrations" value={integrationSummary ?? "Not exercised"} />
        <SummaryItem label="Agent" value={agent?.name ?? t(agentDeferred ? "wizard.agent.summaryDeferred" : "wizard.agent.summaryMissing")} />
      </dl>
      {certificateName && <p className="text-sm text-muted-foreground">{t("wizard.firstLeaf.completed")}</p>}
      <SetupHealthSummary />
      <Button type="button" className="justify-self-start" disabled={disabled} onClick={onComplete}>
        {translateNow("source.complete.setup.fe3da4e70b")}
      </Button>
    </section>
  );
}

function SummaryItem({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-control border border-border bg-muted/40 p-3">
      <dt className="text-caption text-muted-foreground">{label}</dt>
      <dd className="mt-1 truncate text-sm font-medium">{value}</dd>
    </div>
  );
}

function nextLabel(step: WizardStepID, t: ReturnType<typeof useTranslation>["t"]): string {
  if (step === "organization") return t("wizard.organization.skip");
  if (step === "issuer") return t("wizard.protocols.next");
  if (step === "protocols") return "Next: issue certificate";
  if (step === "certificate") return "Next: prove integrations";
  if (step === "integrations") return t("wizard.agent.nextOptional");
  if (step === "agent") return t("wizard.warnings.next");
  if (step === "warnings") return t("wizard.agent.nextReview");
  return "Next";
}
