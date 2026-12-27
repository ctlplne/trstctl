import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, ApiError, type AuditBundle, type AuditEvent, type AuditQuery, type AuditWindow, type AuditReadableEvent } from "@/lib/api";
// This page renders errors in the fallback-prefixed shape ("Could not export
// evidence: <detail>"), pinned by __tests__/operations_surface.test.tsx.
import { apiProblemContext as apiProblemMessage } from "@/lib/apiProblem";
import { deliveryFailureKey } from "@/lib/notificationAttention";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { DataGridToolbar } from "@/components/DataGridToolbar";
import { PageHeader } from "@/components/PageHeader";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Field } from "@/components/ui/field";
import { Card } from "@/components/ui/card";
import { auditToolLabelKey, moduleAuditTool } from "@/lib/navigation";
import { auditQueryParams } from "@/lib/auditQuery";
import { AppQueryProvider, useApiQuery, useHasAppQueryProvider, useQueryClient } from "@/lib/query";
import { useAuth } from "@/auth/AuthProvider";
import { who } from "@/lib/people";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { AuditEvidenceBundle, AuditEvidenceParts } from "@/pages/audit/AuditEvidenceBundle";
import { signedEvidence, wholeSelection } from "@/lib/auditExport";
import { PaidPanel } from "@/edition/PaidPanel";
import { AuditArchivePanel } from "@/pages/audit/AuditArchivePanel";
import { AuditLegalHoldsPanel } from "@/pages/audit/AuditLegalHoldsPanel";
import { AuditReportsPanel } from "@/pages/audit/AuditReportsPanel";
import { AuditFeedPanel } from "@/pages/audit/AuditFeedPanel";
import { SlowAuditRead } from "@/pages/audit/SlowAuditRead";
import { auditPresentation, type AuditPresentation } from "@/pages/audit/presentation";

type Notice = { kind: "permission" | "error"; message: string };
type Disclosure = "search" | "evidence" | "reports" | "collectors";
const noReadableEvents: readonly AuditReadableEvent[] = [];

interface FilterState {
  featureID: string;
  action: string;
  type: string;
  since: string;
  until: string;
  asOf: string;
  q: string;
  about: string;
  limit: string;
  window: "earliest" | "latest";
}

const defaultFilters: FilterState = {
  featureID: "",
  action: "",
  type: "",
  since: "",
  until: "",
  asOf: "",
  q: "",
  about: "",
  limit: "50",
  window: "latest",
};

export function Audit() {
  const hasProvider = useHasAppQueryProvider();
  return hasProvider ? (
    <AuditWorkspace />
  ) : (
    <AppQueryProvider>
      <AuditWorkspace />
    </AppQueryProvider>
  );
}

function AuditWorkspace() {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialFilters = useMemo(() => filtersFromSearchParams(searchParams), [searchParams]);
  const explicitlyScoped = hasExplicitAuditScope(searchParams);
  const [filters, setFilters] = useState<FilterState>(initialFilters);
  // URL, cache key, visible chip and exports use the same server predicate.
  // Keep unknown deep-link selectors so the server rejects them; never silently
  // widen an unknown tool to the entire tenant stream.
  const module = searchParams.get("module") ?? "";
  const moduleScope = searchParams.get("tool") || moduleAuditTool(module) || module;
  const moduleScopeLabelKey = auditToolLabelKey(moduleScope);
  const applied = toAuditQuery(initialFilters, moduleScope);
  const filtersChanged = JSON.stringify(toAuditQuery(filters, moduleScope)) !== JSON.stringify(applied);
  const queryKey = ["audit", user?.tenant_id ?? null, user?.subject ?? null, (user?.permissions ?? []).join("|"), applied];
  const scopeKey = JSON.stringify(queryKey);
  const scopeRef = useRef(scopeKey);
  const result = useApiQuery<AuditWindow>(queryKey, ({ signal }) => api.auditWindow(applied, signal), { retry: false });
  const events = result.error ? null : (result.data?.events ?? null);
  const archivedPrefix = result.data?.archived_prefix;
  const readableEvents = result.data?.readable_events ?? noReadableEvents;
  const loading = result.loading || result.fetching;
  const queryClient = useQueryClient();
  const [stoppedScope, setStoppedScope] = useState<string | null>(null);
  // A stopped first read leaves nothing to show; say so instead of showing no changes.
  const stopped = stoppedScope === scopeKey && !loading && !result.error && events === null;
  function stopSearch() {
    setStoppedScope(scopeKey);
    void queryClient.cancelQueries({ queryKey, exact: true });
  }
  function searchAgain() {
    setStoppedScope(null);
    result.refetch();
  }
  const aboutStatement = auditAboutStatement(result.data?.about, t);
  const error = result.errorValue ? noticeFor(result.errorValue, "Could not load audit events") : null;

  function clearModuleScope() {
    applyFilters(filters, true);
  }
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  const [evidence, setEvidence] = useState<AuditBundle[] | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  // J1: the export encoding. The signed bundle stays the default because it is
  // the only format that is itself verifiable; the rest exist so a SOC can
  // ingest the trail into tooling that would notice something at the time,
  // rather than it being exported once for an audit and never read.
  const [exportFormat, setExportFormat] = useState<string>("jws");
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<Record<Disclosure, boolean>>({ search: explicitlyScoped, evidence: false, reports: false, collectors: false });
  const searchInputRef = useRef<HTMLInputElement>(null);
  const exportController = useRef<AbortController | null>(null);

  useLayoutEffect(() => {
    scopeRef.current = scopeKey;
    setFilters(initialFilters);
    setSelected(null);
    setEvidence(null);
    setExportError(null);
    setBusy(false);
    return () => exportController.current?.abort();
  }, [scopeKey, initialFilters]);

  function applyFilters(next: FilterState, clearTool = false) {
    const params = auditQueryParams(toAuditQuery(next));
    if (!clearTool) {
      if (searchParams.has("module")) params.set("module", module);
      if (searchParams.has("tool")) params.set("tool", searchParams.get("tool") ?? "");
    }
    if (params.get("limit") === "50") params.delete("limit");
    if (params.get("window") === "latest") params.delete("window");
    setStoppedScope(null);
    if (params.toString() === searchParams.toString()) result.refetch();
    else setSearchParams(params);
  }

  async function exportEvidence() {
    if (loading || error || events === null || busy) return;
    const startedScope = scopeKey;
    const controller = new AbortController();
    exportController.current = controller;
    setBusy(true);
    setExportError(null);
    setEvidence(null);
    try {
      if (exportFormat !== "jws") {
        // A record stream is a file, not something to render: a year of audit
        // events pasted into the page would hang the browser and help nobody.
        await api.downloadAuditExport(wholeSelection(applied), exportFormat, controller.signal);
        return;
      }
      const exported = await signedEvidence(applied, (query) => api.exportAudit(query, controller.signal));
      if (!controller.signal.aborted && scopeRef.current === startedScope) setEvidence(exported);
    } catch (err) {
      if (!controller.signal.aborted && scopeRef.current === startedScope) setExportError(apiProblemMessage(err, "Could not export evidence"));
    } finally {
      if (scopeRef.current === startedScope) setBusy(false);
    }
  }

  function stopExport() {
    exportController.current?.abort();
    setBusy(false);
  }

  function updateFilter(key: keyof FilterState, value: string) {
    setFilters((current) => ({ ...current, [key]: value }));
  }

  function applyTypePreset(type: string) {
    const next = { ...filters, type };
    setFilters(next);
    applyFilters(next);
  }

  function openSearch() {
    setOpen((current) => ({ ...current, search: true }));
    window.setTimeout(() => searchInputRef.current?.focus(), 0);
  }

  const lastShown = lastAuditEventShown(events);
  const lastShownFields = lastShown ? auditPresentation(lastShown, readableEvents) : undefined;
  const selectedCurrent = selected
    ? (events?.find((event) => event.id === selected.id && event.sequence === selected.sequence && event.hash === selected.hash) ?? null)
    : null;
  const summaryTitle = stopped
    ? t("audit.slow.stoppedTitle")
    : loading
      ? t("audit.design.summaryCheckingTitle")
      : error
        ? t("audit.design.summaryUnavailableTitle")
        : events?.length === 0
          ? t(archivedPrefix ? "audit.design.summaryArchivedTitle" : "audit.design.summaryEmptyTitle")
          : events?.length === 1
            ? t("audit.design.summaryOne")
            : t("audit.design.summaryMany", { count: String(events?.length ?? 0) });
  const summaryBody = stopped
    ? t("audit.slow.stoppedBody")
    : loading
      ? t("audit.design.summaryCheckingBody")
      : error
        ? t("audit.design.summaryUnavailableBody")
        : events?.length === 0
          ? archivedPrefix
            ? t("audit.design.summaryArchivedBody", { count: String(archivedPrefix.record_count) })
            : t("audit.design.summaryEmptyBody")
          : t(applied.window === "latest" ? "audit.design.summaryLatestBoundary" : "audit.design.summaryWindowBoundary", {
              count: String(events?.length ?? 0),
            });

  const auditColumns = useMemo<Array<DataGridColumn<AuditEvent>>>(
    () => [
      {
        id: "sequence",
        header: "Sequence",
        sortable: true,
        className: "font-mono text-xs",
        cell: (event) => event.sequence,
      },
      {
        id: "time",
        header: "Time",
        sortable: true,
        cell: (event) => (
          <time dateTime={event.time} title={event.time}>
            {formatDateTime(event.time, undefined, { timeStyle: "long" })}
          </time>
        ),
      },
      {
        id: "type",
        header: "Type",
        sortable: true,
        cell: (event) => {
          const fields = auditPresentation(event, readableEvents);
          const label = expiryDecisionLabel(event, fields) ?? rotationPhaseLabel(event, fields) ?? invitationLabel(event);
          return label ? (
            <>
              <span>{event.type}</span>
              <span className="block text-sm font-medium">{t(label)}</span>
            </>
          ) : (
            event.type
          );
        },
      },
      {
        id: "actor",
        header: "Actor",
        cell: (event) => presentationActorLabel(event, auditPresentation(event, readableEvents), t),
      },
      {
        id: "tenant",
        header: "Tenant",
        className: "font-mono text-xs",
        cell: (event) => event.tenant_id,
      },
      {
        id: "resource",
        header: "Resource",
        cell: (event) => resourceLabel(auditPresentation(event, readableEvents).data),
      },
      {
        id: "hash",
        header: "Hash",
        className: "font-mono text-xs",
        cell: (event) => shortHash(event.hash),
      },
    ],
    [formatDateTime, readableEvents, t],
  );

  return (
    <section aria-labelledby="audit-heading" className="space-y-4">
      <PageHeader
        titleId="audit-heading"
        title={t("nav.item.audit")}
        description={t("audit.design.answer")}
        technicalDetails={t("audit.design.technicalDetails")}
        actions={
          <Button type="button" onClick={openSearch}>
            {t("audit.design.searchAction")}
          </Button>
        }
      />

      {moduleScope && moduleScopeLabelKey && (
        <div className="flex flex-wrap items-center gap-2 text-sm" data-testid="audit-module-scope">
          <span className="inline-flex items-center gap-2 rounded-control border border-brand-accent/40 bg-brand-accent/10 px-2.5 py-1 font-medium text-brand-accent">
            {t("audit.moduleScope.label", { module: t(moduleScopeLabelKey) })}
            <button
              type="button"
              onClick={clearModuleScope}
              className="rounded-control px-1 text-brand-accent/80 hover:text-brand-accent focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-focus"
              aria-label={t("audit.moduleScope.clear")}
            >
              ✕
            </button>
          </span>
          <span className="text-muted-foreground">{t("audit.moduleScope.note")}</span>
        </div>
      )}

      <Card role="region" aria-labelledby="audit-summary-heading" className="grid gap-4 p-comfortable" aria-live="polite">
        <div className="grid gap-1">
          <h2 id="audit-summary-heading" className="text-title font-semibold">
            {summaryTitle}
          </h2>
          <p className="max-w-3xl text-body text-muted-foreground">{summaryBody}</p>
        </div>
        <SlowAuditRead active={loading} messageKey="audit.slow.searching" onStop={stopSearch} />
        {stopped ? (
          <div>
            <Button type="button" variant="outline" onClick={searchAgain}>
              {t("audit.slow.again")}
            </Button>
          </div>
        ) : null}
        {!loading && !error && lastShown ? (
          <dl className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <SummaryFact label={t("audit.design.lastChangeShown")} value={readableEventType(lastShown.type)} />
            <SummaryFact label={t("audit.design.changedBy")} value={presentationActorLabel(lastShown, lastShownFields!, t)} />
            <SummaryFact label={t("audit.design.when")} value={formatDateTime(lastShown.time, undefined, { timeStyle: "long" })} />
            <SummaryFact
              label={t("audit.design.result")}
              value={
                retrySummary(lastShown, t, lastShownFields?.data) ??
                revocationBatchResult(lastShown, t, lastShownFields?.data) ??
                t(eventResultKey(lastShown, lastShownFields))
              }
            />
          </dl>
        ) : null}
      </Card>

      <AuditDisclosure
        title={t("audit.design.disclosure.search")}
        open={open.search}
        onToggle={(value) => setOpen((current) => ({ ...current, search: value }))}
      >
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <form
            onSubmit={(event) => {
              event.preventDefault();
              applyFilters(filters);
            }}
          >
            <DataGrid
              ariaLabel="Tenant audit events"
              rows={events ?? []}
              columns={auditColumns}
              getRowId={eventKey}
              state={
                loading
                  ? "loading"
                  : error?.kind === "permission"
                    ? "permission-denied"
                    : error?.kind === "error"
                      ? "error"
                      : events && events.length === 0
                        ? "empty"
                        : "ready"
              }
              stateTitle={error?.kind === "error" ? "Audit unavailable" : events && events.length === 0 ? "No audit events match these filters" : undefined}
              stateMessage={error?.message ?? (events && events.length === 0 ? t("audit.filter.noMatch") : undefined)}
              showColumnChooser
              toolbar={({ columnChooser }) => (
                <DataGridToolbar
                  searchLabel={t("audit.design.searchAction")}
                  searchInputId="audit-search"
                  searchInputRef={searchInputRef}
                  searchPlaceholder="resource, actor, reason"
                  searchValue={filters.q}
                  onSearchChange={(value) => updateFilter("q", value)}
                  filters={
                    <>
                      <AuditFilterInput
                        id="audit-about"
                        description={t("audit.filter.aboutHelp")}
                        label={t("audit.filter.about")}
                        value={filters.about}
                        onChange={(value) => updateFilter("about", value)}
                        placeholder={t("audit.filter.aboutPlaceholder")}
                      />
                      <AuditFilterInput
                        id="audit-feature"
                        label={t("audit.filter.feature")}
                        value={filters.featureID}
                        onChange={(value) => updateFilter("featureID", value)}
                      />
                      <AuditFilterInput
                        id="audit-action"
                        description={t("audit.filter.actionHelp")}
                        label={t("audit.filter.action")}
                        value={filters.action}
                        onChange={(value) => updateFilter("action", value)}
                      />
                      <AuditFilterInput
                        id="audit-type"
                        description={t("audit.filter.typeHelp")}
                        label="Type"
                        value={filters.type}
                        onChange={(value) => updateFilter("type", value)}
                        placeholder={translateNow("source.identity.issued.08c478fa05")}
                      />
                      <AuditFilterInput
                        id="audit-since"
                        description={t("audit.filter.sinceHelp")}
                        label="Since"
                        value={filters.since}
                        onChange={(value) => updateFilter("since", value)}
                        placeholder={translateNow("source.2026.06.17t00.00.00z.f4debbb70c")}
                      />
                      <AuditFilterInput
                        id="audit-until"
                        description={t("audit.filter.untilHelp")}
                        label="Until"
                        value={filters.until}
                        onChange={(value) => updateFilter("until", value)}
                        placeholder={translateNow("source.2026.06.18t00.00.00z.b4c7e74181")}
                      />
                      <AuditFilterInput
                        id="audit-as-of"
                        description={t("audit.filter.asOfHelp")}
                        label="As of sequence"
                        type="number"
                        value={filters.asOf}
                        onChange={(value) => updateFilter("asOf", value)}
                      />
                      <AuditFilterInput
                        id="audit-limit"
                        label="Limit"
                        type="number"
                        value={filters.limit}
                        onChange={(value) => updateFilter("limit", value)}
                        min="1"
                        max="100"
                        description={t("audit.filter.limitRange")}
                      />
                      <Field label={t("audit.filter.window")} description={t("audit.filter.windowHelp")}>
                        {(control) => (
                          <Select {...control} value={filters.window} onChange={(event) => updateFilter("window", event.target.value)}>
                            <option value="latest">{t("audit.filter.windowLatest")}</option>
                            <option value="earliest">{t("audit.filter.windowEarliest")}</option>
                          </Select>
                        )}
                      </Field>
                    </>
                  }
                  columnChooser={columnChooser}
                  actions={
                    <>
                      <Button type="button" variant="outline" onClick={() => applyTypePreset("policy.decision")}>
                        {translateNow("source.policy.decisions.988b13232e")}
                      </Button>
                      <Button type="button" variant="outline" onClick={() => applyTypePreset("issuance.profile_evaluated")}>
                        {translateNow("source.profile.evaluations.fc73272085")}
                      </Button>
                      <Button type="submit" disabled={loading}>
                        {translateNow("source.apply.filters.d80ab19b7e")}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => {
                          setFilters(defaultFilters);
                          applyFilters(defaultFilters, true);
                        }}
                      >
                        {translateNow("source.reset.daee7606b3")}
                      </Button>
                    </>
                  }
                />
              )}
              onRowOpen={setSelected}
              rowActionLabel={(event) => `View event ${event.sequence}`}
            />
            {!loading &&
            !error &&
            events?.length === 0 &&
            applied.action?.includes(".") &&
            !applied.type &&
            !filters.type.trim() &&
            filters.action.trim() === applied.action ? (
              <div className="flex flex-wrap items-center gap-3 text-sm">
                <p>{t("audit.filter.typeHint")}</p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    const next = { ...filters, type: filters.action.trim(), action: "" };
                    setFilters(next);
                    applyFilters(next);
                  }}
                >
                  {t("audit.filter.tryType")}
                </Button>
              </div>
            ) : null}
            {!loading && !error && aboutStatement ? (
              <p className="text-sm text-muted-foreground" data-testid="audit-about-statement">
                {aboutStatement}
              </p>
            ) : null}
          </form>
          <EventDetail
            filtered={Boolean(applied.tool || applied.featureID || applied.action || applied.type || applied.q || applied.about)}
            event={selectedCurrent}
            presentation={selectedCurrent ? auditPresentation(selectedCurrent, readableEvents) : undefined}
          />
        </div>
      </AuditDisclosure>

      <AuditDisclosure
        title={t("audit.design.disclosure.evidence")}
        open={open.evidence}
        onToggle={(value) => setOpen((current) => ({ ...current, evidence: value }))}
      >
        <div className="grid gap-4">
          <div className="flex flex-wrap items-end gap-2">
            <label htmlFor="audit-export-format" className="grid gap-1 text-sm font-medium">
              {translateNow("source.export.format.j1exp00001")}
              <Select
                id="audit-export-format"
                className="h-9 w-52"
                value={exportFormat}
                onChange={(event) => {
                  setEvidence(null);
                  setExportError(null);
                  setExportFormat(event.target.value);
                }}
                disabled={busy || loading}
              >
                <option value="jws">{translateNow("source.format.jws.j1exp00002")}</option>
                <option value="ndjson">{translateNow("source.format.ndjson.j1exp00003")}</option>
                <option value="csv">{translateNow("source.format.csv.j1exp00004")}</option>
                <option value="splunk-hec">{translateNow("source.format.splunk.j1exp00005")}</option>
                <option value="sentinel">{translateNow("source.format.sentinel.j1exp00006")}</option>
              </Select>
            </label>
            <Button type="button" onClick={() => void exportEvidence()} disabled={busy || loading || !!error || events === null}>
              {translateNow("source.export.evidence.caab91492e")}
            </Button>
          </div>
          <SlowAuditRead active={busy} messageKey="audit.slow.exporting" onStop={stopExport} />
          <p className="max-w-3xl text-sm text-muted-foreground">{t("audit.export.wholeSelection")}</p>
          {filtersChanged ? (
            <p role="status" className="max-w-3xl text-sm font-medium">
              {t("audit.export.filtersNotApplied")}
            </p>
          ) : null}
          <p className="max-w-3xl text-sm text-muted-foreground">
            {t("audit.design.retentionBoundary")}{" "}
            <Link className="font-medium text-link underline" to="/privacy">
              {t("audit.design.reviewRetention")}
            </Link>
          </p>
          {exportError && <ErrorState title={translateNow("source.evidence.export.unavailable.9cb4129ff9")}>{exportError}</ErrorState>}
          {evidence?.length === 1 ? <AuditEvidenceBundle bundle={evidence[0]!} /> : null}
          {evidence && evidence.length > 1 ? <AuditEvidenceParts parts={evidence} /> : null}
          {events && <HashChainPanel events={events} />}
          <PaidPanel place="audit.anchoring" props={{}} />
          <AuditArchivePanel />
          <AuditLegalHoldsPanel />
        </div>
      </AuditDisclosure>

      <AuditDisclosure
        title={t("audit.design.disclosure.reports")}
        open={open.reports}
        onToggle={(value) => setOpen((current) => ({ ...current, reports: value }))}
      >
        <AuditReportsPanel />
      </AuditDisclosure>

      <AuditDisclosure
        title={t("audit.design.disclosure.collectors")}
        open={open.collectors}
        onToggle={(value) => setOpen((current) => ({ ...current, collectors: value }))}
      >
        <AuditFeedPanel />
      </AuditDisclosure>
    </section>
  );
}

function AuditDisclosure({ title, open, onToggle, children }: { title: string; open: boolean; onToggle: (open: boolean) => void; children: ReactNode }) {
  return (
    <details className="rounded-panel border border-border bg-card shadow-elevation1" open={open} onToggle={(event) => onToggle(event.currentTarget.open)}>
      <summary className="cursor-pointer px-4 py-3 font-semibold text-foreground">{title}</summary>
      {open ? <div className="border-t border-border p-4">{children}</div> : null}
    </details>
  );
}

function SummaryFact({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-control border border-border bg-muted/20 p-3">
      <dt className="text-caption font-medium text-muted-foreground">{label}</dt>
      <dd className="mt-1 wrap-break-word font-medium text-foreground">{value}</dd>
    </div>
  );
}

function AuditFilterInput({
  description,
  id,
  label,
  max,
  min,
  onChange,
  placeholder,
  type = "text",
  value,
}: {
  description?: string;
  id: string;
  label: string;
  max?: string;
  min?: string;
  onChange: (value: string) => void;
  placeholder?: string;
  type?: "number" | "text";
  value: string;
}) {
  return (
    <Field label={label} description={description}>
      {(control) => (
        <Input
          {...control}
          data-testid={id}
          type={type}
          min={min}
          max={max}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder={placeholder}
        />
      )}
    </Field>
  );
}

function filtersFromSearchParams(searchParams: URLSearchParams): FilterState {
  return {
    featureID: searchParams.get("feature_id") ?? "",
    action: searchParams.get("action") ?? "",
    type: searchParams.get("type") ?? "",
    since: searchParams.get("since") ?? "",
    until: searchParams.get("until") ?? "",
    asOf: searchParams.get("as_of") ?? "",
    q: searchParams.get("q") ?? "",
    about: searchParams.get("about") ?? "",
    limit: searchParams.get("limit") ?? "50",
    window: searchParams.get("window") === "earliest" ? "earliest" : "latest",
  };
}

function hasExplicitAuditScope(searchParams: URLSearchParams): boolean {
  return ["module", "tool", "feature_id", "action", "type", "since", "until", "as_of", "q", "about", "limit", "window"].some((key) => searchParams.has(key));
}

function lastAuditEventShown(events: AuditEvent[] | null): AuditEvent | null {
  if (!events || events.length === 0) return null;
  return events.reduce((latest, event) => (event.sequence > latest.sequence ? event : latest));
}

// Short names that a reader knows in capitals. Event types are written in lower case.
const capitalized = new Set(
  "acme api ca caa cmp crl ct dns est hsm jwt kmip kms krl ldap mcp ocsp oidc pam pki ra saml scep spiffe ssh sso svid tls tsa".split(" "),
);

export function readableEventType(type: string): string {
  const words = type
    .trim()
    .split(/[._\-\s]+/)
    .filter(Boolean)
    .map((word) => (capitalized.has(word) ? word.toUpperCase() : word))
    .join(" ");
  return words ? `${words.charAt(0).toUpperCase()}${words.slice(1)}` : "—";
}

/** An invitation reads the same whatever role it offers, though its event type says administrator. */
function invitationLabel(event: Pick<AuditEvent, "type">): MessageKey | undefined {
  if (/^auth\.local\.(administrator|member)_invitation\.issued$/.test(event.type)) return "audit.invitation.issued";
  if (/^auth\.local\.(administrator|member)_invitation\.accepted$/.test(event.type)) return "audit.invitation.accepted";
}

function expiryDecisionLabel(event: AuditEvent, fields: AuditPresentation): MessageKey | undefined {
  if (event.type !== "notification.expiry.response" || fields.detailsOmitted || fields.state === "erased" || fields.state === "unavailable") return;
  switch (fields.data?.state) {
    case "resolved":
      return "audit.expiry.resolved";
    case "reopened":
      return "audit.expiry.reopened";
    case "accepted":
      return "audit.expiry.accepted";
    case "handed_off":
      return "audit.expiry.handoff";
    case "escalated":
      return "audit.expiry.escalated";
    case "exhausted":
      return "audit.expiry.exhausted";
    case "changed":
      return "audit.expiry.changed";
  }
}

function rotationPhaseLabel(event: AuditEvent, fields: AuditPresentation): MessageKey | undefined {
  if (fields.detailsOmitted || fields.state === "erased" || fields.state === "unavailable") return;
  if (event.type === "secret.delivery.reported") {
    const report = fields.data;
    if (!report?.consumer || !Array.isArray(report.items) || !report.items.length) return;
    if (report.state === "injected") return "secrets.proof.written";
    if (report.state === "verified") return "audit.rotation.confirmation";
    return;
  }
  if (event.type === "secret.rotated" && Number.isSafeInteger(fields.data?.result_version) && Number(fields.data?.result_version) > 0)
    return "secrets.proof.published";
  if (event.type === "secret.static_rotation.queued") return "audit.rotation.queued";
  if (event.type !== "secret.static_rotation.advanced") return;
  // The signed phase describes this step. Even a completed rotation can have
  // applications still running with the old credential after their deadline.
  switch (fields.data?.phase) {
    case "prepared":
      return "audit.rotation.prepared";
    case "staged":
      return "audit.rotation.staged";
    case "cutover":
      return "audit.rotation.cutover";
    case "verified":
      return "audit.rotation.verified";
    case "completed":
      return "audit.rotation.completed";
    case "failed":
      return "audit.rotation.failed";
    case "rolled_back":
      return "audit.rotation.rolled_back";
    case "rollback_failed":
      return "audit.rotation.rollback_failed";
    case "retire_pending":
      return "audit.rotation.retire_pending";
  }
}

function eventResultKey(event: AuditEvent, fields?: AuditPresentation): MessageKey {
  const presentation = fields ?? auditPresentation(event, []);
  if (presentation.state === "erased") return "audit.protection.detailsErased";
  if (presentation.state === "unavailable") return "audit.protection.detailsUnavailable";
  const data = presentation.data ?? {};
  const rotation = rotationPhaseLabel(event, presentation);
  if (rotation) return rotation;
  if (event.type === "secret.static_rotation.advanced" || event.type === "secret.delivery.reported") return "audit.design.result.recorded";
  const expiry = expiryDecisionLabel(event, presentation);
  if (expiry) return expiry;
  if (event.type === "endpoint.verification.observed") {
    if (data.superseded_expectation === true) return "audit.design.result.superseded";
    if (data.reached === false) return "audit.design.result.unreachable";
    if (data.reached === true && typeof data.expected_fingerprint === "string" && typeof data.observed_fingerprint === "string") {
      return data.expected_fingerprint === data.observed_fingerprint ? "audit.design.result.matched" : "audit.design.result.mismatched";
    }
  }
  const raw = [data.result, data.status, data.outcome, data.decision].find((value) => typeof value === "string") as string | undefined;
  const normalized = raw?.trim().toLowerCase();
  if (normalized === "succeeded" || normalized === "success" || normalized === "completed" || normalized === "ok") return "audit.design.result.succeeded";
  if (normalized === "failed" || normalized === "failure" || normalized === "error") return "audit.design.result.failed";
  if (normalized === "denied" || normalized === "deny" || normalized === "rejected") return "audit.design.result.denied";
  if (normalized === "allowed" || normalized === "allow" || normalized === "approved") return "audit.design.result.allowed";
  if (/\.(failed|failure|rejected|denied)$/.test(event.type)) return "audit.design.result.failed";
  if (/\.(succeeded|completed|approved|issued|created|updated|recorded|deployed)$/.test(event.type)) return "audit.design.result.succeeded";
  return "audit.design.result.recorded";
}

function retrySummary(event: AuditEvent, t: ReturnType<typeof useTranslation>["t"], data: AuditEvent["data"]): string | null {
  if (
    event.type !== "notification.retry.requested" ||
    typeof data?.previous_attempts !== "number" ||
    !Number.isSafeInteger(data.previous_attempts) ||
    data.previous_attempts < 0 ||
    typeof data.failure_class !== "string"
  )
    return null;
  const cause = deliveryFailureKey(data.failure_class);
  return t("audit.design.retrySummary", { count: data.previous_attempts, reason: t(cause ?? "audit.design.priorFailure") });
}

function revocationBatchResult(event: AuditEvent, t: ReturnType<typeof useTranslation>["t"], data: AuditEvent["data"]): string | null {
  if (event.type !== "certificate.revocation.batch.applied" || !Array.isArray(data?.items) || data.items.length === 0) {
    return null;
  }
  const counts = { revoked: 0, queued: 0, skipped: 0, failed: 0 };
  for (const item of data.items) {
    if (!item || typeof item !== "object" || Array.isArray(item) || !("status" in item)) return null;
    const status = item.status;
    if (typeof status !== "string" || (status !== "revoked" && status !== "queued" && status !== "skipped" && status !== "failed")) return null;
    counts[status] += 1;
  }
  return t("audit.design.result.revocationBatch", counts);
}

function HashChainPanel({ events }: { events: AuditEvent[] }) {
  const { t } = useTranslation();
  const hashed = events.filter((event) => event.hash).length;
  const message =
    events.length === 0
      ? t("audit.hash.empty")
      : hashed === events.length
        ? t("audit.hash.complete", { count: String(events.length) })
        : t("audit.hash.partial", { hashed: String(hashed), total: String(events.length) });
  return (
    <section aria-labelledby="hash-chain-heading" className="ui-panel p-comfortable text-sm">
      <h2 id="hash-chain-heading" className="text-title font-semibold">
        {t("audit.hash.heading")}
      </h2>
      <p className="mt-1 text-muted-foreground">{message}</p>
      <p className="mt-2 text-muted-foreground">{t("audit.hash.boundary")}</p>
    </section>
  );
}

function EventDetail({ event, presentation, filtered }: { event: AuditEvent | null; filtered: boolean; presentation?: AuditPresentation }) {
  const { t } = useTranslation();
  if (!event) {
    return (
      <Card role="note" className="p-comfortable text-sm text-muted-foreground">
        {translateNow("source.select.an.audit.event.to.inspect.its.immut.b522affee1")}
      </Card>
    );
  }
  const fields = presentation ?? auditPresentation(event, []);
  const protectedSource = fields.state !== "legacy";
  const resources = affectedResourceLinks(event, fields.data);
  const phase = rotationPhaseLabel(event, fields);
  return (
    <Card role="region" aria-labelledby="audit-event-detail-heading" className="p-comfortable text-sm">
      <h2 id="audit-event-detail-heading" className="text-title font-semibold">
        {translateNow("source.event.detail.097e77abc2")}
      </h2>
      <dl className="mt-3 grid gap-2">
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.sequence.0740f4bade")}</dt>
          <dd className="font-mono text-xs">{event.sequence}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("audit.event.recordedTime")}</dt>
          <dd className="break-all font-mono text-xs">
            <time dateTime={event.time}>{event.time}</time>
          </dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.hash.a91069147f")}</dt>
          <dd className="break-all font-mono text-xs">{event.hash ?? "-"}</dd>
          {filtered && event.hash ? <dd className="mt-1 text-muted-foreground">{t("audit.hash.selection")}</dd> : null}
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.type.baaddf70fb")}</dt>
          <dd>{event.type}</dd>
          {phase && <dd className="font-medium">{t(phase)}</dd>}
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.tenant.e23969d284")}</dt>
          <dd className="break-all font-mono text-xs">{event.tenant_id}</dd>
        </div>
      </dl>
      {resources.length ? (
        <div className="mt-4">
          <h3 className="font-semibold">{t("audit.event.affectedResources")}</h3>
          <div className="mt-2 flex flex-wrap gap-2">
            {resources.map((resource) => (
              <Link key={resource.to} className="rounded-control border border-border px-3 py-2 text-sm font-medium text-link underline" to={resource.to}>
                {t(resource.label)}
              </Link>
            ))}
          </div>
        </div>
      ) : null}
      {protectedSource ? (
        <>
          <h3 className="mt-4 font-semibold">{t("audit.protection.readableDetails")}</h3>
          <p className="mt-2 text-muted-foreground">{t("audit.protection.sourceBinding")}</p>
        </>
      ) : null}
      {fields.detailsOmitted ? (
        <p className="mt-3 text-muted-foreground">
          {t(fields.detailsOmitted === "key_preparing" ? "audit.protection.preparingOmission" : "audit.protection.offboardedOmission")}
        </p>
      ) : null}
      {fields.state === "erased" ? (
        <p className="mt-3 text-muted-foreground">{t("audit.protection.erasedBody")}</p>
      ) : fields.state === "unavailable" ? (
        <p className="mt-3 text-muted-foreground">{t("audit.protection.detailsUnavailable")}</p>
      ) : (
        <>
          <h3 className="mt-4 font-semibold">{translateNow("source.actor.449995c4fe")}</h3>
          {fields.actor && Object.keys(fields.actor).length ? (
            <pre className="mt-2 max-h-40 overflow-auto rounded-md bg-muted p-3 text-xs">{formatJSON(fields.actor)}</pre>
          ) : (
            <p className="mt-2 text-muted-foreground">{presentationActorLabel(event, fields, t)}</p>
          )}
          <h3 className="mt-4 font-semibold">{translateNow("source.data.cec3a9b89b")}</h3>
          <pre className="mt-2 max-h-72 overflow-auto rounded-md bg-muted p-3 text-xs">{formatJSON(fields.data ?? {})}</pre>
        </>
      )}
      {protectedSource ? (
        <details className="mt-4">
          <summary className="cursor-pointer font-semibold">{t("audit.protection.signedSource")}</summary>
          <pre className="mt-2 max-h-72 overflow-auto rounded-md bg-muted p-3 text-xs">{formatJSON(event.data)}</pre>
        </details>
      ) : null}
    </Card>
  );
}

const recordID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function affectedResourceLinks(event: AuditEvent, readable: AuditEvent["data"]): Array<{ label: MessageKey; to: string }> {
  const data = readable ?? {};
  const links: Array<{ label: MessageKey; to: string }> = [];
  const seen = new Set<string>();
  const add = (label: MessageKey, to: string) => {
    if (!seen.has(to)) {
      seen.add(to);
      links.push({ label, to });
    }
  };
  const value = (key: string): string => {
    const candidate = data[key];
    return typeof candidate === "string" ? candidate.trim() : "";
  };

  const fingerprint = value("fingerprint");
  if ((event.type === "certificate.recorded" || event.type === "certificate.revoked") && /^[0-9a-f]{64}$/i.test(fingerprint)) {
    add("audit.event.openCertificate", `/certificates?fingerprint=${fingerprint.toLowerCase()}`);
  }
  const requestIdentity =
    event.type === "approval.requested" && value("resource_kind") === "identity"
      ? value("resource_id")
      : event.type === "approval.decision.recorded" && value("expected_resource_kind") === "identity"
        ? value("expected_resource_id")
        : "";
  // A link is offered only for what its page can open: a record's UUID. A privileged
  // session is named "pam:<id>" where an identity would be, and has its own page.
  const uuid = (candidate: string): string => (recordID.test(candidate) ? candidate : "");
  const ofType = (prefix: string): string => (event.type.startsWith(prefix) ? value("id") : "");
  const subject = value("identity_id") || value("credential_id") || ofType("identity.") || requestIdentity;
  const identityID = uuid(subject);
  if (identityID) add("audit.event.openIdentity", `/identities?identity=${identityID}`);
  const sessionID = uuid(subject.startsWith("pam:") ? subject.slice(4) : value("session_id") || ofType("pam.session."));
  if (sessionID && (subject.startsWith("pam:") || event.type.startsWith("pam.session."))) {
    add("audit.event.openSession", `/admin/privileged-access?session=${sessionID}`);
  }
  const approvalID = event.type.startsWith("approval.") ? uuid(value("request_id") || value("id")) : "";
  if (approvalID) add("audit.event.openApproval", `/approvals?request=${approvalID}`);
  const agentID = uuid(value("agent_id") || ofType("agent."));
  if (agentID) add("audit.event.openAgent", `/agents?agent=${agentID}`);
  if (event.type.startsWith("secret.")) add("audit.event.openSecrets", "/secrets");
  const ownerID = uuid(value("owner_id") || ofType("owner."));
  if (ownerID) add("audit.event.openOwner", `/owners?owner=${ownerID}`);
  const issuerID = uuid(value("issuer_id") || ofType("issuer."));
  if (issuerID) add("audit.event.openIssuer", `/protocols?issuer=${issuerID}`);
  return links;
}

function auditAboutStatement(about: AuditWindow["about"], t: ReturnType<typeof useTranslation>["t"]): string {
  if (!about) return "";
  if (about.matched === "none") return t("audit.about.none");
  const parts = [t("audit.about.resolved", { count: String(about.identifier_count) })];
  if (about.cut?.length) parts.push(t("audit.about.cut"));
  return parts.join(" ");
}

function toAuditQuery(state: FilterState, tool?: string): AuditQuery {
  const query: AuditQuery = { limit: clampLimit(state.limit), window: state.window };
  if (tool) query.tool = tool;
  if (state.featureID.trim()) query.featureID = state.featureID.trim();
  if (state.action.trim()) query.action = state.action.trim();
  if (state.type.trim()) query.type = state.type.trim();
  if (state.since.trim()) query.since = state.since.trim();
  if (state.until.trim()) query.until = state.until.trim();
  if (state.q.trim()) query.q = state.q.trim();
  if (state.about.trim()) query.about = state.about.trim();
  const asOf = Number(state.asOf);
  if (Number.isInteger(asOf) && asOf > 0) query.asOf = asOf;
  return query;
}

function clampLimit(raw: string): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return 50;
  return Math.max(1, Math.min(100, Math.round(n)));
}

function eventKey(event: AuditEvent): string {
  return event.id ?? `${event.sequence}:${event.type}:${event.time}`;
}

function presentationActorLabel(event: AuditEvent, fields: AuditPresentation, t: ReturnType<typeof useTranslation>["t"]): string {
  if (fields.state === "erased") return t("audit.protection.detailsErased");
  if (fields.state === "unavailable") return t("audit.protection.detailsUnavailable");
  if (fields.detailsOmitted) return t("audit.protection.detailsOmitted");
  const actor = fields.actor;
  if (!actor || !Object.keys(actor).length) {
    const decision = expiryDecisionLabel(event, fields);
    if (
      decision === "audit.expiry.escalated" ||
      decision === "audit.expiry.exhausted" ||
      decision === "audit.expiry.reopened" ||
      decision === "audit.expiry.changed"
    )
      return t("audit.expiry.automatic");
    return t("audit.event.noActor");
  }
  for (const key of ["email", "subject", "sub", "id", "name"]) {
    const recorded = actor as Record<string, unknown>;
    const value = recorded[key];
    if (typeof value !== "string" || !value.trim()) continue;
    const named = recorded.subject_person;
    return key === "subject" && typeof named === "string" ? who(value, named) : value;
  }
  return displayValue(actor);
}

function resourceLabel(readable: AuditEvent["data"]): string {
  const data = readable ?? {};
  for (const key of ["resource", "resource_id", "credential_id", "identity_id", "certificate_id", "owner_id", "notification_id", "name"]) {
    const value = data[key];
    if (typeof value === "string" && value) return value;
  }
  return "-";
}

function shortHash(hash?: string): string {
  if (!hash) return "-";
  return hash.length > 18 ? `${hash.slice(0, 18)}...` : hash;
}

function displayValue(value: unknown): string {
  if (value == null) return "-";
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return String(value);
  return formatJSON(value);
}

function formatJSON(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function noticeFor(err: unknown, fallback: string): Notice {
  if (err instanceof ApiError && err.status === 403) {
    return { kind: "permission", message: translateNow("source.your.session.cannot.read.tenant.audit.evid.6c0890fb54") };
  }
  return { kind: "error", message: apiProblemMessage(err, fallback) };
}
