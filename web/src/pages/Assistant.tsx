import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Bot, Search, ShieldAlert, Wrench } from "lucide-react";
import { api, ApiError, type AIAnswer, type AIStatus, type EnterpriseSupportStatus } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { AssistantTools } from "./AssistantTools";
import { PageHeader } from "@/components/PageHeader";
import { SupportAddendumAction } from "@/components/SupportAddendumAction";
import { UnavailableState } from "@/components/StatePrimitives";
import { cn } from "@/lib/utils";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useCapabilityExecution } from "@/lib/capabilities";
import { useTranslation, type I18nContextValue, translateNow } from "@/i18n/I18nProvider";

type Tab = "query" | "rca" | "mcp";

type MCPTools = Awaited<ReturnType<typeof api.mcpTools>>;

const troubleshootingURL = "https://github.com/ctlplne/trstctl/blob/main/docs/troubleshooting.md";
const defectReportURL = "https://github.com/ctlplne/trstctl/issues/new/choose";
const securityReportURL = "https://github.com/ctlplne/trstctl/security/advisories/new";

interface LazyResource<T> {
  data: T | null;
  loading: boolean;
  loaded: boolean;
  errorCause: unknown | null;
}

function idleResource<T>(): LazyResource<T> {
  return { data: null, loading: false, loaded: false, errorCause: null };
}

const surfaceOptions = [
  { value: "certificates", label: translateNow("source.certificates.16f637921e") },
  { value: "owners", label: translateNow("source.owners.58f5df9b24") },
  { value: "graph", label: translateNow("source.graph.32ab018fd3") },
  { value: "cbom", label: translateNow("source.cbom.b79109c7e7") },
  { value: "log", label: translateNow("source.audit.log.e4d36f9a4e") },
];

function formatError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403) return "Permission denied for this evidence scope.";
    if (err.status === 404) return "Tool is not available.";
    if (err.status === 429) {
      return err.retryAfterSeconds != null ? `Rate limited. Try again in ${err.retryAfterSeconds}s.` : "Rate limited. Try again later.";
    }
    if (err.status === 503) return "Product help is not enabled.";
    return apiProblemMessage(err, "Product help could not answer the question.");
  }
  return err instanceof Error ? err.message : String(err);
}

function ToggleTab({
  active,
  children,
  disabled = false,
  icon,
  onClick,
}: {
  active: boolean;
  children: ReactNode;
  disabled?: boolean;
  icon: ReactNode;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className={cn(
        "inline-flex h-9 items-center gap-2 rounded-control border px-3 text-body font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
        active ? "border-foreground/25 bg-muted text-foreground shadow-elevation1" : "border-border hover:border-brand-accent/40 hover:bg-muted/60",
      )}
      aria-pressed={active}
    >
      {icon}
      {children}
    </button>
  );
}

type AvailabilityReason = "disabled" | "permission" | "unknown";

function ProductHelpHandoff({ reason, support, onRetry }: { reason: AvailabilityReason; support: EnterpriseSupportStatus | null; onRetry: () => void }) {
  const { t } = useTranslation();
  const licensedSupport = support != null && support.tier !== "community" && support.support_mode !== "off";
  const title =
    reason === "unknown"
      ? t("assistant.availability.unknownTitle")
      : reason === "permission"
        ? t("assistant.availability.permissionTitle")
        : t("assistant.availability.disabledTitle");
  const body =
    reason === "unknown"
      ? t("assistant.availability.unknownBody")
      : reason === "permission"
        ? t("assistant.availability.permissionBody")
        : t("assistant.availability.disabledBody");

  return (
    <section aria-labelledby="product-help-availability-heading" className="mt-6 ui-panel p-comfortable">
      <h2 id="product-help-availability-heading" className="text-title font-semibold">
        {title}
      </h2>
      <div className="mt-3">
        <p className="text-body">{t("assistant.availability.nothingSent")}</p>
        <p className="mt-2 max-w-3xl text-body text-muted-foreground">{body}</p>
        {reason === "unknown" && (
          <Button className="mt-4" type="button" variant="secondary" onClick={onRetry}>
            {t("assistant.availability.checkAgain")}
          </Button>
        )}

        <h3 className="mt-6 text-body font-semibold">{t("assistant.availability.nextTitle")}</h3>
        <div className="mt-3 grid gap-3 lg:grid-cols-3">
          <a
            aria-label={t("assistant.availability.troubleshootLink")}
            className="rounded-control border border-border bg-background p-4 text-body transition-colors hover:border-brand-accent/40 hover:bg-muted/60"
            href={troubleshootingURL}
            target="_blank"
            rel="noreferrer"
          >
            <span className="block font-semibold text-foreground underline underline-offset-4">{t("assistant.availability.troubleshootLink")}</span>
            <span className="mt-2 block text-muted-foreground">{t("assistant.availability.troubleshootBody")}</span>
          </a>
          <a
            aria-label={t("assistant.availability.defectLink")}
            className="rounded-control border border-border bg-background p-4 text-body transition-colors hover:border-brand-accent/40 hover:bg-muted/60"
            href={defectReportURL}
            target="_blank"
            rel="noreferrer"
          >
            <span className="block font-semibold text-foreground underline underline-offset-4">{t("assistant.availability.defectLink")}</span>
            <span className="mt-2 block text-muted-foreground">{t("assistant.availability.defectBody")}</span>
          </a>
          <a
            aria-label={t("assistant.availability.securityLink")}
            className="rounded-control border border-border bg-background p-4 text-body transition-colors hover:border-brand-accent/40 hover:bg-muted/60"
            href={securityReportURL}
            target="_blank"
            rel="noreferrer"
          >
            <span className="block font-semibold text-foreground underline underline-offset-4">{t("assistant.availability.securityLink")}</span>
            <span className="mt-2 block text-muted-foreground">{t("assistant.availability.securityBody")}</span>
          </a>
        </div>

        <div className="mt-4 rounded-control border border-border bg-background p-4 text-body">
          <p className="font-semibold">{t("assistant.availability.bundleTitle")}</p>
          <p className="mt-1 text-muted-foreground">{t("assistant.availability.bundleWarning")}</p>
          <p className="mt-2 text-muted-foreground">{t("assistant.availability.designPartner")}</p>
          <SupportAddendumAction />
        </div>

        {licensedSupport && (
          <div className="mt-4 rounded-control border border-brand-accent/30 bg-brand-accent/5 p-4 text-body">
            <h3 className="font-semibold">{t("assistant.availability.licensedTitle")}</h3>
            <p className="mt-1 text-muted-foreground">{t("assistant.availability.licensedBody")}</p>
            <p className="mt-2 text-caption text-muted-foreground">{t("assistant.availability.licensedBoundary")}</p>
          </div>
        )}
      </div>
    </section>
  );
}

function HelpTerm({ children, title }: { children: ReactNode; title: string }) {
  return (
    <span className="underline decoration-dotted underline-offset-2" title={title}>
      {children}
    </span>
  );
}

function personalDataEgressCopy(mode: string | undefined, t: I18nContextValue["t"]): { label: string; detail: string } {
  switch (mode) {
    case "block":
      return {
        label: t("assistant.runtime.piiEgress.blockLabel"),
        detail: t("assistant.runtime.piiEgress.blockDetail"),
      };
    case "allow":
      return {
        label: t("assistant.runtime.piiEgress.allowLabel"),
        detail: t("assistant.runtime.piiEgress.allowDetail"),
      };
    case "redact":
      return {
        label: t("assistant.runtime.piiEgress.redactLabel"),
        detail: t("assistant.runtime.piiEgress.redactDetail"),
      };
    default:
      return {
        label: t("assistant.runtime.piiEgress.unknownLabel"),
        detail: t("assistant.runtime.piiEgress.unknownDetail"),
      };
  }
}

function AnswerPanel({ answer, expectsSummary = false }: { answer: AIAnswer | null; expectsSummary?: boolean }) {
  if (!answer) return null;
  const citations = answer.citations ?? [];
  return (
    <section aria-label={translateNow("source.assistant.answer.ba33c88efb")} className="mt-5 ui-panel p-comfortable">
      <div className="mb-3 flex flex-wrap items-center gap-2 text-caption font-medium">
        <span className="rounded-control border border-border px-2 py-1">
          <HelpTerm title={translateNow("source.grounded.means.the.answer.cites.tenant.evi.0c488b912f")}>
            {answer.grounded ? translateNow("source.grounded.5b6f73f04f") : translateNow("source.no.cited.evidence.e48d4838c2")}
          </HelpTerm>
        </span>
        <span className="rounded-control border border-border px-2 py-1">
          <HelpTerm title={translateNow("source.sufficient.means.the.cited.evidence.is.eno.07cb72f36c")}>
            {answer.sufficient ? translateNow("source.sufficient.211fa4c5d7") : translateNow("source.insufficient.ca57f7a4da")}
          </HelpTerm>
        </span>
      </div>
      {/* The records-only answer opens with "Evidence:"; other answers were never meant for the model. */}
      {expectsSummary && !answer.model_generated && answer.text.startsWith("Evidence:") ? (
        <p role="status" className="mb-3 rounded-control border border-status-warning/40 p-2 text-body">
          {translateNow("assistant.model.none")}
        </p>
      ) : null}
      <p className="whitespace-pre-wrap text-body wrap-anywhere" data-testid="assistant-answer">
        {answer.text}
      </p>
      <div className="mt-4">
        <h3 className="text-body font-semibold">{translateNow("assistant.design.references")}</h3>
        {citations.length === 0 ? (
          <p className="mt-2 text-body text-muted-foreground">{translateNow("assistant.design.noReferences")}</p>
        ) : (
          <ul className="mt-2 space-y-1 text-body">
            {citations.map((citation) => (
              <li key={citation} className="rounded-control border border-border px-2 py-1 font-mono text-caption wrap-anywhere">
                {citation}
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}

function AssistantRuntimeDisclosure({
  status,
  error,
  loading,
  onOpen,
  onRetry,
}: {
  status: AIStatus | null;
  error: unknown | null;
  loading: boolean;
  onOpen: () => void;
  onRetry: () => void;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const enabled = status?.enabled ? "enabled" : "disabled";
  const model = status?.model_configured ? (status.model_name ? `${status.model_mode}: ${status.model_name}` : status.model_mode) : "not configured";
  const egress = status?.egress ?? "none";
  const personalData = personalDataEgressCopy(status?.pii_egress, t);
  const endpoint = status?.endpoint_host ?? "not disclosed";
  return (
    <details
      className="group border-t border-border pt-4"
      open={open}
      onToggle={(event) => {
        const nextOpen = event.currentTarget.open;
        setOpen(nextOpen);
        if (nextOpen) onOpen();
      }}
    >
      <summary className="inline-flex cursor-pointer items-center rounded-control border border-border px-3 py-2 text-body font-medium hover:border-brand-accent/40 hover:bg-muted/60">
        {translateNow("assistant.design.runtimeDetails")}
      </summary>
      {open && (
        <div className="mt-4 grid gap-3">
          <div>
            <h2 id="assistant-runtime-heading" className="text-title font-semibold">
              {translateNow("source.ai.runtime.boundary.0126aa890a")}
            </h2>
            <p className="mt-1 max-w-3xl text-body text-muted-foreground">{translateNow("source.query.rca.and.mcp.fail.closed.when.disable.255478de84")}</p>
          </div>
          {error == null && (
            <>
              <dl className="grid gap-3 md:grid-cols-2 xl:grid-cols-5">
                <div className="ui-panel p-comfortable">
                  <dt className="text-caption text-muted-foreground">{translateNow("source.surface.0905f7f590")}</dt>
                  <dd className="mt-1 text-title font-semibold">{loading ? translateNow("source.loading.b4a070a2d3") : enabled}</dd>
                </div>
                <div className="ui-panel p-comfortable">
                  <dt className="text-caption text-muted-foreground">{translateNow("source.model.5e2c614c23")}</dt>
                  <dd className="mt-1 text-title font-semibold">{loading ? translateNow("source.loading.b4a070a2d3") : model}</dd>
                </div>
                <div className="ui-panel p-comfortable">
                  <dt className="text-caption text-muted-foreground">{translateNow("source.egress.66a3afae15")}</dt>
                  <dd className="mt-1 text-title font-semibold">{loading ? translateNow("source.loading.b4a070a2d3") : egress}</dd>
                </div>
                <div className="ui-panel p-comfortable">
                  <dt className="text-caption text-muted-foreground">{t("assistant.runtime.personalData")}</dt>
                  <dd className="mt-1 text-title font-semibold">{loading ? translateNow("source.loading.b4a070a2d3") : personalData.label}</dd>
                  <p className="mt-2 text-caption text-muted-foreground">{loading ? t("assistant.runtime.statusLoading") : personalData.detail}</p>
                </div>
                <div className="ui-panel p-comfortable">
                  <dt className="text-caption text-muted-foreground">{translateNow("source.endpoint.host.4f0d916bb9")}</dt>
                  <dd className="mt-1 wrap-break-word text-title font-semibold">{loading ? translateNow("source.loading.b4a070a2d3") : endpoint}</dd>
                </div>
              </dl>
              <p className="text-body text-muted-foreground">
                {translateNow("source.redaction.boundary.134ed7be9f")} {status?.redaction ?? translateNow("source.default.redactor.fa0bdd3f61")}; residual
                refusal gate: {status?.residual_refusal_gate === false ? translateNow("source.inactive.d1022618b9") : translateNow("source.active.9687961165")}.
              </p>
            </>
          )}
          {error != null && (
            <UnavailableState title={translateNow("source.ai.runtime.status.unavailable.b36957005d")}>
              <p>{translateNow("source.the.console.could.not.read.runtime.status.a01258a71d")}</p>
              <Button className="mt-3" type="button" variant="secondary" onClick={onRetry}>
                {translateNow("assistant.design.retryRuntime")}
              </Button>
            </UnavailableState>
          )}
        </div>
      )}
    </details>
  );
}

function QueryPreview({ surfaces, subject }: { surfaces: string[]; subject: string }) {
  return (
    <section aria-labelledby="query-preview-heading" className="mb-4 ui-panel p-comfortable text-body">
      <h3 id="query-preview-heading" className="font-semibold">
        {translateNow("source.structured.query.preview.706d53d9be")}
      </h3>
      <p className="mt-2">
        {translateNow("source.surfaces.fbb4dbb2d8")}: {surfaces.join(", ") || translateNow("source.none.selected.d2a589f7f4")};{" "}
        {translateNow("source.subject.6897128384")}: {subject.trim() || translateNow("source.not.scoped.dcd55e3956")}; {translateNow("source.limit.674b0ed54b")}
        : {translateNow("source.25.cited.records.8fedaba2c8")}.
      </p>
    </section>
  );
}

function RCAWorkspaceDisclosure() {
  return (
    <section aria-labelledby="rca-workspace-heading" className="mb-4 ui-panel p-comfortable text-body">
      <h3 id="rca-workspace-heading" className="font-semibold">
        {translateNow("source.rca.evidence.workspace.418f458f5f")}
      </h3>
      <p className="mt-2 text-muted-foreground">{translateNow("source.rca.answers.are.sufficient.or.insufficient.5a9397d141")}</p>
    </section>
  );
}

function MCPBoundary({ readOnly }: { readOnly?: boolean }) {
  return (
    <section aria-labelledby="mcp-boundary-heading" className="mb-4 ui-panel p-comfortable text-body">
      <h3 id="mcp-boundary-heading" className="font-semibold">
        {translateNow("assistant.design.readOnlyBoundary")}
      </h3>
      <p className="mt-2 text-muted-foreground">
        <HelpTerm title={translateNow("source.model.context.protocol.read.only.assistant.6c1913a3c9")}>{translateNow("source.mcp.53f13ae99e")}</HelpTerm>.{" "}
        {translateNow("source.tools.are.7c933884d0")}{" "}
        {readOnly ? translateNow("source.read.only.4fed3970dc") : translateNow("source.treated.as.unavailable.until.policy.allows.0794a88921")}{" "}
        {translateNow("source.and.cannot.remediate.or.mutate.credentials.564b159ab9")}
      </p>
    </section>
  );
}

export function Assistant() {
  const { user, loading, preview } = useAuth();
  return <ScopedAssistant key={JSON.stringify([loading, preview, user?.tenant_id, user?.subject, user?.signed_in_at, user?.permissions])} />;
}

function ScopedAssistant() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const graph = hasPermission(user, "graph:read");
  const supportAllowed = hasPermission(user, "access:read");
  const queryExecution = useCapabilityExecution("F75", "aiQuery");
  const rcaExecution = useCapabilityExecution("F77", "aiRCA");
  const mcpListExecution = useCapabilityExecution("F78", "listMCPTools");
  const mcpCallExecution = useCapabilityExecution("F78", "callMCPTool");
  const [workspaceOpen, setWorkspaceOpen] = useState(false);
  const [tab, setTab] = useState<Tab>("query");
  const [question, setQuestion] = useState("");
  const [subject, setSubject] = useState("");
  const [surfaces, setSurfaces] = useState<string[]>(["certificates", "owners", "graph"]);
  const [queryAnswer, setQueryAnswer] = useState<AIAnswer | null>(null);
  const [rcaQuestion, setRCAQuestion] = useState("");
  const [rcaSubject, setRCASubject] = useState("");
  const [rcaAnswer, setRCAAnswer] = useState<AIAnswer | null>(null);
  const [loading, setLoading] = useState<Tab | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submissionDisabled, setSubmissionDisabled] = useState(false);
  const [runtime, setRuntime] = useState<LazyResource<AIStatus>>(idleResource);
  const [support, setSupport] = useState<LazyResource<EnterpriseSupportStatus>>(idleResource);
  const [tools, setTools] = useState<LazyResource<MCPTools>>(idleResource);
  const submission = useRef(0);
  const workspaceHeadingRef = useRef<HTMLHeadingElement>(null);
  const runtimeRequestActive = useRef(false);
  const supportRequestActive = useRef(false);
  const toolsRequestActive = useRef(false);
  const mcpToolCount = tools.data?.tools.length ?? 0;
  const mcpToolsAreReadOnly = tools.data?.read_only === true;

  let availabilityReason: AvailabilityReason | null = null;
  if (submissionDisabled || (runtime.loaded && !runtime.loading && runtime.data?.enabled === false)) availabilityReason = "disabled";
  else if (runtime.loaded && !runtime.loading && runtime.errorCause != null) availabilityReason = "unknown";
  else if (runtime.data?.enabled === true && queryExecution.enforced && !queryExecution.checking && !queryExecution.runnable) {
    availabilityReason = queryExecution.state === "denied" ? "permission" : queryExecution.state === "unavailable" ? "disabled" : "unknown";
  }
  const checkingAvailability = !runtime.loaded || runtime.loading || queryExecution.checking;
  const productHelpReady = runtime.data?.enabled === true && availabilityReason == null && queryExecution.runnable;

  useEffect(() => {
    if (!graph) return;
    let cancelled = false;
    runtimeRequestActive.current = true;
    supportRequestActive.current = supportAllowed;
    setRuntime({ data: null, loading: true, loaded: true, errorCause: null });
    if (supportAllowed) setSupport({ data: null, loading: true, loaded: true, errorCause: null });
    void api
      .aiStatus()
      .then(
        (data) => {
          if (!cancelled) setRuntime({ data, loading: false, loaded: true, errorCause: null });
        },
        (errorCause) => {
          if (!cancelled) setRuntime({ data: null, loading: false, loaded: true, errorCause });
        },
      )
      .finally(() => {
        runtimeRequestActive.current = false;
      });
    if (supportAllowed)
      void api
        .enterpriseSupportStatus()
        .then(
          (data) => {
            if (!cancelled) setSupport({ data, loading: false, loaded: true, errorCause: null });
          },
          (errorCause) => {
            if (!cancelled) setSupport({ data: null, loading: false, loaded: true, errorCause });
          },
        )
        .finally(() => {
          supportRequestActive.current = false;
        });
    return () => {
      cancelled = true;
    };
  }, [graph, supportAllowed]);

  useEffect(() => {
    if (workspaceOpen) workspaceHeadingRef.current?.focus();
  }, [workspaceOpen]);

  function toggleSurface(value: string) {
    setSurfaces((current) => (current.includes(value) ? current.filter((v) => v !== value) : [...current, value]));
  }

  async function loadRuntime(force = false) {
    if (runtimeRequestActive.current || (!force && runtime.loaded && runtime.errorCause == null)) return;
    runtimeRequestActive.current = true;
    setRuntime((current) => ({ ...current, loading: true, loaded: true, errorCause: null }));
    try {
      const data = await api.aiStatus();
      setRuntime({ data, loading: false, loaded: true, errorCause: null });
    } catch (errorCause) {
      setRuntime({ data: null, loading: false, loaded: true, errorCause });
    } finally {
      runtimeRequestActive.current = false;
    }
  }

  async function loadSupport(force = false) {
    if (!supportAllowed || supportRequestActive.current || (!force && support.loaded && support.errorCause == null)) return;
    supportRequestActive.current = true;
    setSupport((current) => ({ ...current, loading: true, loaded: true, errorCause: null }));
    try {
      const data = await api.enterpriseSupportStatus();
      setSupport({ data, loading: false, loaded: true, errorCause: null });
    } catch (errorCause) {
      setSupport({ data: null, loading: false, loaded: true, errorCause });
    } finally {
      supportRequestActive.current = false;
    }
  }

  async function retryAvailability() {
    setSubmissionDisabled(false);
    await Promise.all([loadRuntime(true), loadSupport(true)]);
  }

  async function loadTools(force = false) {
    if (toolsRequestActive.current || (!force && tools.loaded && tools.errorCause == null)) return;
    toolsRequestActive.current = true;
    setTools((current) => ({ ...current, loading: true, loaded: true, errorCause: null }));
    try {
      const data = await api.mcpTools();
      setTools({ data, loading: false, loaded: true, errorCause: null });
    } catch (errorCause) {
      setTools({ data: null, loading: false, loaded: true, errorCause });
    } finally {
      toolsRequestActive.current = false;
    }
  }

  // A reply only describes the form that was submitted. Edits and tab changes
  // also invalidate in-flight responses, including their errors and loading state.
  function invalidateSubmission(form?: "query" | "rca") {
    submission.current++;
    setError(null);
    setLoading(null);
    if (form === "query") setQueryAnswer(null);
    if (form === "rca") setRCAAnswer(null);
  }

  function selectTab(nextTab: Tab) {
    if (nextTab !== tab) invalidateSubmission();
    setTab(nextTab);
    if (nextTab === "mcp") void loadTools();
  }

  async function runQuery(e: FormEvent) {
    e.preventDefault();
    const request = ++submission.current;
    setError(null);
    setLoading("query");
    setQueryAnswer(null);
    try {
      if (!queryExecution.runnable) throw new Error(queryExecution.unavailable?.detail ?? t("assistant.availability.permissionBody"));
      if (surfaces.length === 0) throw new Error("Choose at least one evidence surface.");
      const answer = await api.aiQuery({
        question: question.trim(),
        subject: subject.trim() || undefined,
        surfaces,
        limit: 25,
      });
      if (request === submission.current) setQueryAnswer(answer);
    } catch (err) {
      if (request !== submission.current) return;
      if (err instanceof ApiError && err.status === 503) setSubmissionDisabled(true);
      setError(formatError(err));
    } finally {
      if (request === submission.current) setLoading(null);
    }
  }

  async function runRCA(e: FormEvent) {
    e.preventDefault();
    const request = ++submission.current;
    setError(null);
    setLoading("rca");
    setRCAAnswer(null);
    try {
      if (!rcaExecution.runnable) throw new Error(rcaExecution.unavailable?.detail ?? t("assistant.availability.permissionBody"));
      const answer = await api.aiRCA({
        question: rcaQuestion.trim(),
        subject: rcaSubject.trim() || undefined,
      });
      if (request === submission.current) setRCAAnswer(answer);
    } catch (err) {
      if (request !== submission.current) return;
      if (err instanceof ApiError && err.status === 503) setSubmissionDisabled(true);
      setError(formatError(err));
    } finally {
      if (request === submission.current) setLoading(null);
    }
  }

  const toolsCard = (
    <Card>
      <CardHeader>
        <CardTitle>{t("assistant.design.useReadOnlyTools")}</CardTitle>
      </CardHeader>
      <CardContent>
        <MCPBoundary readOnly={tools.data?.read_only} />
        {tools.loading && (
          <p role="status" className="text-body text-muted-foreground">
            {translateNow("source.loading.tools.efc190cd4c")}
          </p>
        )}
        {tools.errorCause != null && (
          <UnavailableState title={t("assistant.toolsUnavailableTitle")}>
            <p>{apiProblemMessage(tools.errorCause, t("assistant.design.toolsLoadFailure"))}</p>
            <Button className="mt-3" type="button" variant="secondary" onClick={() => void loadTools(true)}>
              {t("assistant.design.retryTools")}
            </Button>
          </UnavailableState>
        )}
        {tools.data && mcpToolCount === 0 && (
          <p className="text-body text-muted-foreground">{translateNow("source.no.mcp.tools.are.available.for.this.tenant.66ea7cda3e")}</p>
        )}
        {tools.data && !mcpToolsAreReadOnly && mcpToolCount > 0 && (
          <UnavailableState title={t("assistant.mcp.writeToolsNeedControls")}>{t("assistant.mcp.writeToolsSubjectFormDisabled")}</UnavailableState>
        )}
        {tools.data && mcpToolsAreReadOnly && mcpToolCount > 0 && (
          <AssistantTools
            catalog={tools.data}
            runnable={mcpCallExecution.runnable && !runtime.loading}
            recheck={() => (graph ? loadRuntime(true) : loadTools(true))}
          />
        )}
      </CardContent>
    </Card>
  );
  // Graph access controls natural-language queries. A scoped reader can
  // still inspect the tool catalog and call an individually authorized read.
  if (!graph && hasPermission(user, "mcp:tools"))
    return (
      <section aria-labelledby="assistant-heading">
        <PageHeader title={t("assistant.design.title")} titleId="assistant-heading" description={t("assistant.records.scopedTools")} />
        {tools.loaded ? (
          toolsCard
        ) : (
          <Button type="button" disabled={!mcpListExecution.runnable} onClick={() => void loadTools()}>
            {t("assistant.design.useReadOnlyTools")}
          </Button>
        )}
      </section>
    );
  return (
    <section aria-labelledby="assistant-heading">
      <PageHeader
        title={t("assistant.design.title")}
        titleId="assistant-heading"
        description={t("assistant.design.answer")}
        technicalDetails={t("assistant.design.technicalDetails")}
        actions={
          !workspaceOpen && productHelpReady ? (
            <>
              {mcpListExecution.runnable && hasPermission(user, "mcp:tools") && (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setWorkspaceOpen(true);
                    selectTab("mcp");
                  }}
                >
                  <Wrench aria-hidden="true" className="h-4 w-4" />
                  {t("assistant.design.useReadOnlyTools")}
                </Button>
              )}
              <Button type="button" onClick={() => setWorkspaceOpen(true)}>
                <Bot aria-hidden="true" className="h-4 w-4" />
                {t("assistant.design.askQuestion")}
              </Button>
            </>
          ) : !workspaceOpen && checkingAvailability ? (
            <Button type="button" disabled>
              {t("assistant.availability.checking")}
            </Button>
          ) : undefined
        }
      />
      <section aria-labelledby="product-help-overview-heading" className="ui-panel p-comfortable">
        <h2 id="product-help-overview-heading" className="text-title font-semibold">
          {t("assistant.design.startTitle")}
        </h2>
        <p className="mt-2 max-w-3xl text-body text-muted-foreground">{t("assistant.design.startBody")}</p>
        <dl className="mt-5 grid gap-5 border-t border-border pt-5 md:grid-cols-3">
          <div>
            <dt className="text-body font-semibold">{t("assistant.design.sourcesTitle")}</dt>
            <dd className="mt-1 text-body text-muted-foreground">{t("assistant.design.sourcesBody")}</dd>
          </div>
          <div>
            <dt className="text-body font-semibold">{t("assistant.design.permissionsTitle")}</dt>
            <dd className="mt-1 text-body text-muted-foreground">{t("assistant.design.permissionsBody")}</dd>
          </div>
          <div>
            <dt className="text-body font-semibold">{t("assistant.design.referencesTitle")}</dt>
            <dd className="mt-1 text-body text-muted-foreground">{t("assistant.design.referencesBody")}</dd>
          </div>
        </dl>
      </section>

      {availabilityReason && <ProductHelpHandoff reason={availabilityReason} support={support.data} onRetry={() => void retryAvailability()} />}

      {workspaceOpen && productHelpReady && (
        <section aria-labelledby="product-help-workspace-heading" className="mt-6">
          <div className="mb-4">
            <h2 ref={workspaceHeadingRef} id="product-help-workspace-heading" tabIndex={-1} className="text-title font-semibold outline-hidden">
              {t("assistant.design.workspaceTitle")}
            </h2>
            <p className="mt-1 max-w-3xl text-body text-muted-foreground">{t("assistant.design.workspaceBoundary")}</p>
          </div>

          <div className="mb-5 flex flex-wrap gap-2" role="group" aria-label={t("assistant.design.workflowLabel")}>
            <ToggleTab
              active={tab === "query"}
              disabled={!queryExecution.runnable}
              onClick={() => selectTab("query")}
              icon={<Search aria-hidden="true" className="h-4 w-4" />}
            >
              {t("assistant.design.askQuestion")}
            </ToggleTab>
            <ToggleTab
              active={tab === "rca"}
              disabled={!rcaExecution.runnable}
              onClick={() => selectTab("rca")}
              icon={<ShieldAlert aria-hidden="true" className="h-4 w-4" />}
            >
              {t("assistant.design.investigateCause")}
            </ToggleTab>
            <ToggleTab
              active={tab === "mcp"}
              disabled={!mcpListExecution.runnable}
              onClick={() => selectTab("mcp")}
              icon={<Wrench aria-hidden="true" className="h-4 w-4" />}
            >
              {t("assistant.design.useReadOnlyTools")}
            </ToggleTab>
          </div>

          {error && (
            <p role="alert" className="mb-4 rounded-control border border-destructive/40 bg-destructive/10 p-3 text-body text-destructive">
              {error}
            </p>
          )}

          {tab === "query" && (
            <Card>
              <CardHeader>
                <CardTitle>{t("assistant.design.queryTitle")}</CardTitle>
              </CardHeader>
              <CardContent>
                <form onChange={() => invalidateSubmission("query")} onSubmit={runQuery} className="space-y-4">
                  <label className="block space-y-2 text-body font-medium">
                    {translateNow("source.question.289aff12b0")}
                    <textarea
                      className="min-h-24 w-full rounded-control border border-border bg-background p-3 text-body font-normal"
                      value={question}
                      onChange={(event) => setQuestion(event.target.value)}
                      placeholder={t("assistant.design.expiryQuestionExample")}
                      required
                      aria-describedby="product-help-question-examples"
                    />
                  </label>
                  <p id="product-help-question-examples" className="text-body text-muted-foreground">
                    {t("assistant.design.questionExamples")}
                  </p>
                  <details className="rounded-control border border-border p-3">
                    <summary className="cursor-pointer text-body font-medium">{t("assistant.design.evidenceDetails")}</summary>
                    <div className="mt-4 space-y-4">
                      <QueryPreview surfaces={surfaces} subject={subject} />
                      <label className="block space-y-2 text-body font-medium">
                        {translateNow("source.subject.6897128384")}
                        <input
                          className="w-full rounded-control border border-border bg-background px-3 py-2 text-body font-normal"
                          aria-describedby="assistant-query-filter"
                          value={subject}
                          onChange={(event) => setSubject(event.target.value)}
                          placeholder={translateNow("source.optional.59be71333c")}
                        />
                      </label>
                      <div id="assistant-query-filter" className="space-y-1 text-body text-muted-foreground">
                        <p>{t("assistant.filter.question")}</p>
                        <ul className="list-disc pl-5">
                          {surfaces.includes("certificates") && <li>{t("assistant.filter.certificates")}</li>}
                          {surfaces.includes("owners") && <li>{t("assistant.filter.owners")}</li>}
                          {surfaces.includes("graph") && <li>{t("assistant.filter.graph")}</li>}
                          {surfaces.includes("cbom") && <li>{t("assistant.filter.cbom")}</li>}
                          {surfaces.includes("log") && <li>{t("assistant.filter.log")}</li>}
                        </ul>
                      </div>
                      <fieldset className="space-y-2">
                        <legend className="text-body font-medium">{translateNow("source.evidence.surfaces.6acbb05a44")}</legend>
                        <div className="flex flex-wrap gap-3">
                          {surfaceOptions.map((surface) => (
                            <label key={surface.value} className="inline-flex items-center gap-2 text-body">
                              <input type="checkbox" checked={surfaces.includes(surface.value)} onChange={() => toggleSurface(surface.value)} />
                              {surface.value === "cbom" ? (
                                <HelpTerm title={translateNow("source.cryptographic.bill.of.materials.an.invento.b2a4a4fd81")}>
                                  {translateNow("source.cbom.b79109c7e7")}
                                </HelpTerm>
                              ) : (
                                surface.label
                              )}
                            </label>
                          ))}
                        </div>
                      </fieldset>
                    </div>
                  </details>
                  <Button type="submit" loading={loading === "query"}>
                    <Bot aria-hidden="true" className="h-4 w-4" />
                    {loading === "query" ? translateNow("source.asking.744700ab93") : translateNow("source.ask.b8c209cdea")}
                  </Button>
                </form>
                <AnswerPanel answer={queryAnswer} />
              </CardContent>
            </Card>
          )}

          {tab === "rca" && (
            <Card>
              <CardHeader>
                <CardTitle>{t("assistant.design.investigateCause")}</CardTitle>
              </CardHeader>
              <CardContent>
                <RCAWorkspaceDisclosure />
                <form onChange={() => invalidateSubmission("rca")} onSubmit={runRCA} className="space-y-4">
                  <div className="grid gap-4 md:grid-cols-[2fr_1fr]">
                    <label className="space-y-2 text-body font-medium">
                      {translateNow("source.question.289aff12b0")}
                      <textarea
                        className="min-h-24 w-full rounded-control border border-border bg-background p-3 text-body font-normal"
                        value={rcaQuestion}
                        onChange={(event) => setRCAQuestion(event.target.value)}
                        placeholder={translateNow("source.why.did.this.identity.become.high.risk.d0f95f73e1")}
                        required
                      />
                    </label>
                    <label className="space-y-2 text-body font-medium">
                      {translateNow("source.subject.6897128384")}
                      <input
                        className="w-full rounded-control border border-border bg-background px-3 py-2 text-body font-normal"
                        value={rcaSubject}
                        onChange={(event) => setRCASubject(event.target.value)}
                        placeholder={translateNow("source.optional.59be71333c")}
                      />
                    </label>
                  </div>
                  <Button type="submit" loading={loading === "rca"}>
                    <ShieldAlert aria-hidden="true" className="h-4 w-4" />
                    {loading === "rca" ? translateNow("source.analyzing.0141ee9533") : translateNow("source.analyze.cad5bf29c7")}
                  </Button>
                </form>
                <AnswerPanel answer={rcaAnswer} expectsSummary={runtime.data?.model_configured === true} />
              </CardContent>
            </Card>
          )}

          {tab === "mcp" && toolsCard}

          <div className="mt-6">
            <AssistantRuntimeDisclosure
              status={runtime.data}
              error={runtime.errorCause}
              loading={runtime.loading}
              onOpen={() => void loadRuntime()}
              onRetry={() => void loadRuntime(true)}
            />
          </div>
        </section>
      )}
    </section>
  );
}
