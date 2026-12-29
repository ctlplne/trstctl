import { useEffect, useMemo, useRef, useState, type FormEvent, type RefObject } from "react";
import { readAllDiscoverySources } from "@/lib/discoverySources";
import { Info } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import {
  api,
  type ContextualRiskPriorities,
  type ContextualRiskPriority,
  type CredentialRisk,
  type NHIAttackPathResult,
  type NHIExposureAttackPath,
  type NHIExposurePosture,
  type NHIExposureProbeResult,
  type NHIPostureAutomation,
  type NHIOverPrivilegePosture,
  type NHIPolicyCompliance,
  type NHIStaticPosture,
  type NHIStalePosture,
  type NHIStaleHandoffResult,
  type RiskQuery,
} from "@/lib/api";
import { CryptoReadinessPanel } from "@/components/CryptoReadinessPanel";
import { DataGrid, type DataGridColumn, type DataGridSort } from "@/components/DataGrid";
import { DataGridToolbar } from "@/components/DataGridToolbar";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { StatusBadge } from "@/components/StatusBadge";
import { UnavailableState } from "@/components/StatePrimitives";
import { PageHeader } from "@/components/PageHeader";
import { RiskPosture } from "@/components/risk/posture";
import { MisuseFindingsPanel } from "@/components/risk/MisuseFindingsPanel";
import { MisuseIncidentsPanel } from "@/components/risk/MisuseIncidentsPanel";
import { MisusePolicyPanel } from "@/components/risk/MisusePolicyPanel";
import { Meter, type ChartTone, type MeterSegment } from "@/components/charts";
import { Num } from "@/components/typography";
import { riskBand } from "@/lib/statusVocab";
import { hasPermission } from "@/lib/access";
import { useApiQuery } from "@/lib/query";
import { plainCapability, plainDays, plainValue, plainValueList } from "@/lib/plainValues";
import { useCan } from "@/components/rbac";
import { Checkbox } from "@/components/ui/checkbox";
import { StaleHandoffDialog, StaleHandoffReceipt, maxStaleHandoff } from "@/components/risk/StaleHandoffDialog";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { formatDate as formatDatePolicy } from "@/i18n/format";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";

const privilegeLabel = ["Low", "Standard", "High", "Critical"];
const privilegeNames = ["low", "standard", "high", "critical"] as const;
const sensitivityLabel = ["Public", "Internal", "Confidential", "Restricted"];
const factorKeys = ["age", "rotation", "privilege", "exposure", "owner", "sensitivity"] as const;
const riskThresholds = [
  { value: "critical", label: "90-100" },
  { value: "high", label: "70-89" },
  { value: "medium", label: "40-69" },
  { value: "low", label: "1-39" },
  { value: "none", label: "0" },
] as const;

type RiskFactor = (typeof factorKeys)[number];
type RiskSortColumn = "score" | "expires_at";

const factorLabels: Record<RiskFactor, string> = {
  age: "Age",
  rotation: "Rotation",
  privilege: "Privilege",
  exposure: "Exposure",
  owner: "Owner",
  sensitivity: "Sensitivity",
};

export function Risk() {
  const { t } = useTranslation();
  const [searchParams] = useSearchParams();
  const initialSort = searchParams.get("sort") === "expiry" ? "expiry" : "score";
  const [data, setData] = useState<CredentialRisk[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState<RiskQuery>({ sort: initialSort });
  const [sort, setSort] = useState<DataGridSort>({
    columnId: initialSort === "expiry" ? "expires_at" : "score",
    direction: "desc",
  });
  const [minScore, setMinScore] = useState("");
  const [privilege, setPrivilege] = useState<RiskQuery["privilege"] | "">("");
  const [owner, setOwner] = useState<RiskQuery["owner"] | "">("");
  const [search, setSearch] = useState(searchParams.get("q") ?? "");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [nhiPosture, setNHIPosture] = useState<NHIOverPrivilegePosture | null>(null);
  const [nhiPostureLoading, setNHIPostureLoading] = useState(true);
  const [nhiPostureError, setNHIPostureError] = useState<string | null>(null);
  const [nhiPolicyCompliance, setNHIPolicyCompliance] = useState<NHIPolicyCompliance | null>(null);
  const [nhiPolicyComplianceLoading, setNHIPolicyComplianceLoading] = useState(true);
  const [nhiPolicyComplianceError, setNHIPolicyComplianceError] = useState<string | null>(null);
  const [nhiStalePosture, setNHIStalePosture] = useState<NHIStalePosture | null>(null);
  const [nhiStalePostureLoading, setNHIStalePostureLoading] = useState(true);
  const [nhiStalePostureError, setNHIStalePostureError] = useState<string | null>(null);
  const [nhiStaleReload, setNHIStaleReload] = useState(0);
  const [nhiStaticPosture, setNHIStaticPosture] = useState<NHIStaticPosture | null>(null);
  const [nhiStaticPostureLoading, setNHIStaticPostureLoading] = useState(true);
  const [nhiStaticPostureError, setNHIStaticPostureError] = useState<string | null>(null);
  const [nhiExposurePosture, setNHIExposurePosture] = useState<NHIExposurePosture | null>(null);
  const [nhiExposurePostureLoading, setNHIExposurePostureLoading] = useState(true);
  const [nhiExposurePostureError, setNHIExposurePostureError] = useState<string | null>(null);
  const [nhiAutomation, setNHIAutomation] = useState<NHIPostureAutomation | null>(null);
  const [nhiAutomationLoading, setNHIAutomationLoading] = useState(true);
  const [nhiAutomationError, setNHIAutomationError] = useState<string | null>(null);
  const [contextualRisk, setContextualRisk] = useState<ContextualRiskPriorities | null>(null);
  const [contextualRiskLoading, setContextualRiskLoading] = useState(true);
  const [contextualRiskError, setContextualRiskError] = useState<string | null>(null);
  const [reviewedPriorityID, setReviewedPriorityID] = useState<string | null>(null);
  const topPriorityButtonRef = useRef<HTMLButtonElement>(null);
  const certRows = useMemo(() => (data ?? []).filter(isCertificateRisk), [data]);
  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return certRows;
    return certRows.filter((row) =>
      [row.subject, row.credential_id, row.kind, row.owner_active ? "active" : "orphaned"].join(" ").toLowerCase().includes(needle),
    );
  }, [certRows, search]);
  const expandedRisk = useMemo(() => certRows.find((row) => row.credential_id === expanded) ?? null, [certRows, expanded]);
  const reviewedPriority = useMemo(
    () => contextualRisk?.priorities?.find((priority) => priority.credential_id === reviewedPriorityID) ?? null,
    [contextualRisk, reviewedPriorityID],
  );

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    api
      .risk(query)
      .then((risk) => {
        if (!active) return;
        setData(risk);
      })
      .catch((err) => {
        if (!active) return;
        setData(null);
        setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [query]);

  useEffect(() => {
    let active = true;
    setNHIPostureLoading(true);
    setNHIPostureError(null);
    api
      .nhiOverPrivilegePosture()
      .then((posture) => {
        if (!active) return;
        setNHIPosture(posture);
      })
      .catch((err) => {
        if (!active) return;
        setNHIPosture(null);
        setNHIPostureError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setNHIPostureLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    setNHIPolicyComplianceLoading(true);
    setNHIPolicyComplianceError(null);
    api
      .nhiPolicyCompliance()
      .then((posture) => {
        if (!active) return;
        setNHIPolicyCompliance(posture);
      })
      .catch((err) => {
        if (!active) return;
        setNHIPolicyCompliance(null);
        setNHIPolicyComplianceError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setNHIPolicyComplianceLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    setContextualRiskLoading(true);
    setContextualRiskError(null);
    api
      .contextualRiskPriorities()
      .then((priorities) => {
        if (!active) return;
        setContextualRisk(priorities);
      })
      .catch((err) => {
        if (!active) return;
        setContextualRisk(null);
        setContextualRiskError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setContextualRiskLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    setNHIStaticPostureLoading(true);
    setNHIStaticPostureError(null);
    api
      .nhiStaticPosture()
      .then((posture) => {
        if (!active) return;
        setNHIStaticPosture(posture);
      })
      .catch((err) => {
        if (!active) return;
        setNHIStaticPosture(null);
        setNHIStaticPostureError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setNHIStaticPostureLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    setNHIStalePostureLoading(true);
    setNHIStalePostureError(null);
    api
      .nhiStalePosture()
      .then((posture) => {
        if (!active) return;
        setNHIStalePosture(posture);
      })
      .catch((err) => {
        if (!active) return;
        setNHIStalePosture(null);
        setNHIStalePostureError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setNHIStalePostureLoading(false);
      });
    return () => {
      active = false;
    };
  }, [nhiStaleReload]);

  useEffect(() => {
    let active = true;
    setNHIAutomationLoading(true);
    setNHIAutomationError(null);
    api
      .nhiPostureAutomation()
      .then((plan) => {
        if (!active) return;
        setNHIAutomation(plan);
      })
      .catch((err) => {
        if (!active) return;
        setNHIAutomation(null);
        setNHIAutomationError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setNHIAutomationLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    setNHIExposurePostureLoading(true);
    setNHIExposurePostureError(null);
    api
      .nhiExposurePosture()
      .then((posture) => {
        if (!active) return;
        setNHIExposurePosture(posture);
      })
      .catch((err) => {
        if (!active) return;
        setNHIExposurePosture(null);
        setNHIExposurePostureError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setNHIExposurePostureLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  function applySort(next: DataGridSort) {
    const columnId = next.columnId as RiskSortColumn;
    const serverSort = columnId === "expires_at" ? "expiry" : "score";
    setSort(next);
    setQuery((current) => ({ ...current, sort: serverSort }));
  }

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const parsedMinScore = Number(minScore);
    setQuery((current) => ({
      ...current,
      minScore: minScore.trim() && Number.isFinite(parsedMinScore) ? parsedMinScore : undefined,
      privilege: privilege || undefined,
      owner: owner || undefined,
    }));
  }

  const columns = useMemo<Array<DataGridColumn<CredentialRisk>>>(
    () => [
      { id: "subject", header: "Credential", cell: (risk) => <span data-testid="risk-subject">{risk.subject}</span> },
      {
        id: "score",
        header: "Score",
        sortable: true,
        cell: (risk) => <RiskScoreMeter risk={risk} />,
      },
      { id: "top_factor", header: "Top factor", cell: (risk) => <RiskFactorChips risk={risk} /> },
      { id: "expires_at", header: "Expires", sortable: true, cell: (risk) => formatDate(risk.expires_at) },
      {
        id: "privilege",
        header: "Privilege",
        cell: (risk) => <RiskScaleLabel label={scaleLabel(privilegeLabel, risk.privilege)} raw={risk.privilege} name="privilege" />,
      },
      {
        id: "sensitivity",
        header: "Sensitivity",
        cell: (risk) => <RiskScaleLabel label={scaleLabel(sensitivityLabel, risk.sensitivity)} raw={risk.sensitivity} name="sensitivity" />,
      },
      { id: "owner", header: "Owner", cell: (risk) => (risk.owner_active ? "active" : "orphaned") },
      {
        id: "actions",
        header: "Actions",
        cell: (risk) => {
          const isExpanded = expanded === risk.credential_id;
          return (
            <Button type="button" size="sm" variant="outline" onClick={() => setExpanded(isExpanded ? null : risk.credential_id)}>
              {isExpanded ? translateNow("source.hide.factors.692e022b93") : translateNow("source.show.factors.5508f4f571")}
            </Button>
          );
        },
      },
    ],
    [expanded],
  );

  function reviewTopRisk() {
    topPriorityButtonRef.current?.scrollIntoView?.({ block: "center" });
    topPriorityButtonRef.current?.focus();
  }

  return (
    <section aria-labelledby="risk-heading" className="grid min-w-0 w-full max-w-full gap-6">
      <PageHeader
        titleId="risk-heading"
        title={t("nav.item.risk")}
        description={t("risk.page.answer")}
        technicalDetails={t("risk.page.details")}
        actions={
          <Button type="button" onClick={reviewTopRisk} disabled={contextualRiskLoading || !contextualRisk?.priorities?.length}>
            {t("risk.action.reviewTop")}
          </Button>
        }
      />

      <ContextualRiskPanel
        priorities={contextualRisk}
        loading={contextualRiskLoading}
        error={contextualRiskError}
        reviewedID={reviewedPriorityID}
        onReview={setReviewedPriorityID}
        topReviewRef={topPriorityButtonRef}
      />

      {reviewedPriority && contextualRisk && <ContextualRiskReview priority={reviewedPriority} context={contextualRisk} />}

      <details className="group overflow-hidden rounded-panel border border-border bg-card">
        <summary className="cursor-pointer list-none px-4 py-3 marker:hidden hover:bg-muted/40">
          <span className="block text-sm font-semibold">{t("risk.supporting.title")}</span>
          <span className="mt-0.5 block text-caption text-muted-foreground">{t("risk.supporting.description")}</span>
          <span className="mt-2 block text-xs text-muted-foreground group-open:hidden">{t("risk.supporting.open")}</span>
          <span className="mt-2 hidden text-xs text-muted-foreground group-open:block">{t("risk.supporting.close")}</span>
        </summary>
        <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-5 border-t border-border p-4">
          <RiskPosture summary={contextualRisk?.urgent_summary ?? null} loading={contextualRiskLoading} error={contextualRiskError} />
          <CryptoReadinessPanel />
          <NHIPolicyCompliancePanel posture={nhiPolicyCompliance} loading={nhiPolicyComplianceLoading} error={nhiPolicyComplianceError} />
          <NHIOverPrivilegePanel posture={nhiPosture} loading={nhiPostureLoading} error={nhiPostureError} />
          <NHIStalePanel
            posture={nhiStalePosture}
            loading={nhiStalePostureLoading}
            error={nhiStalePostureError}
            onHandedOver={() => setNHIStaleReload((count) => count + 1)}
          />
          <NHIStaticPanel posture={nhiStaticPosture} loading={nhiStaticPostureLoading} error={nhiStaticPostureError} />
          <NHIExposurePanel posture={nhiExposurePosture} loading={nhiExposurePostureLoading} error={nhiExposurePostureError} />
          <MisuseFindingsPanel />
          <MisuseIncidentsPanel />
          <MisusePolicyPanel />
          <NHIAutomationPanel plan={nhiAutomation} loading={nhiAutomationLoading} error={nhiAutomationError} />

          <section aria-labelledby="certificate-risk-heading" className="min-w-0">
            <h2 id="certificate-risk-heading" className="mb-1 text-title font-semibold">
              {t("risk.certificateWorklist.title")}
            </h2>
            <p className="mb-3 text-sm text-muted-foreground">{t("risk.certificateWorklist.description")}</p>
            <RiskLegend />

            <DataGrid
              ariaLabel="Certificate risk scores"
              rows={rows}
              columns={columns}
              getRowId={(risk) => risk.credential_id}
              state={loading ? "loading" : error ? "error" : rows.length === 0 ? "empty" : "ready"}
              stateTitle={error ? "Could not load risk scores" : "No matching certificate rows"}
              stateMessage={error ?? "No certificate risk scores match the current filter."}
              sort={sort}
              onSort={applySort}
              showColumnChooser
              className="min-w-0"
              toolbar={({ columnChooser }) => (
                <DataGridToolbar
                  searchLabel="Search credential risk rows"
                  searchPlaceholder="Search credential or owner state"
                  searchValue={search}
                  onSearchChange={setSearch}
                  filters={
                    <RiskFilterForm
                      minScore={minScore}
                      privilege={privilege}
                      owner={owner}
                      onMinScore={setMinScore}
                      onPrivilege={setPrivilege}
                      onOwner={setOwner}
                      onSubmit={applyFilters}
                    />
                  }
                  columnChooser={columnChooser}
                />
              )}
            />

            {expandedRisk && (
              <section aria-labelledby="risk-detail-heading" className="mt-4 rounded-panel border border-border bg-card p-4 shadow-elevation1">
                <h2 id="risk-detail-heading" className="mb-2 text-title font-semibold">
                  {translateNow("source.six.factor.breakdown.for.e30661db39")} {expandedRisk.subject}
                </h2>
                <RiskDetail risk={expandedRisk} activeFactor={topFactor(expandedRisk)} />
              </section>
            )}
          </section>
        </div>
      </details>
    </section>
  );
}

function ContextualRiskPanel({
  priorities,
  loading,
  error,
  reviewedID,
  onReview,
  topReviewRef,
}: {
  priorities: ContextualRiskPriorities | null;
  loading: boolean;
  error: string | null;
  reviewedID: string | null;
  onReview: (credentialID: string) => void;
  topReviewRef: RefObject<HTMLButtonElement | null>;
}) {
  const { t } = useTranslation();
  const prioritiesMore = useShowMore(priorities?.priorities ?? [], 5);
  const topPriorities = prioritiesMore.visible;
  return (
    <section aria-labelledby="contextual-risk-heading" className="min-w-0 w-full max-w-full border-b border-border pb-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 id="contextual-risk-heading" className="text-title font-semibold">
            {t("risk.contextual.heading")}
          </h2>
          {priorities && <p className="mt-1 text-sm text-muted-foreground">{t("risk.contextual.decisionSummary", { count: prioritiesMore.total })}</p>}
        </div>
        {priorities && (
          <p className="text-caption text-muted-foreground">
            {t("risk.contextual.analyzedSummary", {
              count: priorities.summary.total_analyzed,
              certificates: priorities.summary.certificates_analyzed,
            })}
          </p>
        )}
      </div>

      {loading && <p className="mt-3 text-sm text-muted-foreground">{t("risk.contextual.loading")}</p>}
      {error && (
        <div className="mt-3">
          <UnavailableState title={t("risk.contextual.unavailableTitle")}>{error}</UnavailableState>
        </div>
      )}
      {!loading && !error && priorities && topPriorities.length === 0 && <p className="mt-3 text-sm text-muted-foreground">{t("risk.contextual.empty")}</p>}
      {!loading && !error && topPriorities.length > 0 && (
        <div className="mt-3 min-w-0 w-full max-w-full overflow-x-auto">
          <table className="ui-table min-w-3xl">
            <caption className="sr-only">{t("risk.contextual.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("risk.contextual.credential")}</th>
                <th scope="col">{t("risk.contextual.why")}</th>
                <th scope="col">{t("risk.contextual.blastRadius")}</th>
                <th scope="col">{t("risk.contextual.action")}</th>
              </tr>
            </thead>
            <tbody>
              {topPriorities.map((priority, index) => {
                const subject = riskPrioritySubject(priority);
                return (
                  <tr
                    key={priority.credential_id}
                    {...prioritiesMore.itemProps(index)}
                    aria-current={reviewedID === priority.credential_id ? "true" : undefined}
                  >
                    <td>
                      <p className="font-medium">{subject}</p>
                      <p className="text-caption text-muted-foreground">{humanCredentialKind(priority.kind)}</p>
                      {priority.reason && <p className="mt-1 text-caption">{priority.reason}</p>}
                      <KeyFindings findings={priority.key_findings} />
                    </td>
                    <td>
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge vocabulary="risk" value={priority.severity} />
                        {priority.priority_reasons.slice(0, 3).map((reason) => (
                          <span key={reason} className="rounded-control border border-border px-2 py-1 text-caption text-muted-foreground">
                            {contextualReasonLabel(reason)}
                          </span>
                        ))}
                        {priority.priority_reasons.length > 3 && (
                          <span className="text-caption text-muted-foreground">{t("showMore.andMore", { count: priority.priority_reasons.length - 3 })}</span>
                        )}
                      </div>
                    </td>
                    <td>{priority.blast_radius}</td>
                    <td>
                      <Button
                        ref={index === 0 ? topReviewRef : undefined}
                        type="button"
                        size="sm"
                        variant={reviewedID === priority.credential_id ? "secondary" : "outline"}
                        aria-label={t("risk.contextual.reviewAria", { subject })}
                        onClick={() => onReview(priority.credential_id)}
                      >
                        {t("risk.contextual.review")}
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {!loading && !error && <ShowMore state={prioritiesMore} />}
    </section>
  );
}

function ContextualRiskReview({ priority, context }: { priority: ContextualRiskPriority; context: ContextualRiskPriorities }) {
  const { t } = useTranslation();
  const subject = riskPrioritySubject(priority);
  return (
    <section aria-labelledby="contextual-review-heading" className="rounded-panel border border-border bg-card p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id="contextual-review-heading" className="text-title font-semibold">
            {t("risk.review.title", { subject })}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{priority.recommended_action}</p>
        </div>
        <StatusBadge vocabulary="risk" value={priority.severity} />
      </div>

      <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
        <RiskFact label={t("risk.review.kind")} value={humanCredentialKind(priority.kind)} />
        <RiskFact label={t("risk.review.affected")} value={String(priority.blast_radius)} />
        <RiskFact label={t("risk.review.owner")} value={priority.owner_active ? t("risk.review.ownerActive") : t("risk.review.ownerMissing")} />
        <RiskFact label={t("risk.review.expires")} value={formatDate(priority.expires_at)} />
      </dl>

      <details className="group mt-4 border-t border-border pt-4">
        <summary className="cursor-pointer text-sm font-medium">{t("risk.review.exactEvidence")}</summary>
        <div className="mt-3 grid gap-4 rounded-control bg-muted/25 p-3">
          <dl className="grid gap-3 text-sm md:grid-cols-2 xl:grid-cols-4">
            <RiskFact label={t("risk.review.credentialId")} value={priority.credential_id} mono />
            <RiskFact label={t("risk.review.rawKind")} value={priority.kind} mono />
            <RiskFact label={t("risk.review.contextualScore")} value={priority.contextual_score.toFixed(1)} />
            <RiskFact label={t("risk.review.baseScore")} value={priority.base_score.toFixed(1)} />
            <RiskFact label={t("risk.review.model")} value={plainCapability(context.capability) || "-"} mono />
            <RiskFact label={t("risk.review.generatedAt")} value={context.generated_at} mono />
            <RiskFact label={t("risk.review.projectionCoverage")} value={context.coverage.join(", ")} mono />
            <RiskFact label={t("risk.review.includedProjections")} value={context.urgent_summary.included_projections.join(", ")} mono />
            <RiskFact label={t("risk.review.rawReasons")} value={priority.priority_reasons.join(", ")} mono />
            <RiskFact
              label={t("risk.review.impactBreakdown")}
              value={`resources=${priority.resource_blast_radius}, workloads=${priority.workload_blast_radius}, credentials=${priority.credential_blast_radius}, cryptography=${priority.crypto_asset_blast_radius}`}
              mono
            />
            <RiskFact
              label={t("risk.review.scoreInputs")}
              value={factorKeys.map((factor) => `${factor}=${factorPercent(priority.components[factor])}`).join(", ")}
              mono
            />
          </dl>
          <div>
            <h3 className="text-sm font-medium">{t("risk.review.evidenceIds")}</h3>
            <ul className="mt-1 grid gap-1 font-mono text-xs text-muted-foreground">
              {priority.evidence_refs.map((reference) => (
                <li key={reference}>{reference}</li>
              ))}
            </ul>
          </div>
        </div>
      </details>
    </section>
  );
}

function RiskFact({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="min-w-0 rounded-control border border-border p-2">
      <dt className="text-caption font-medium text-muted-foreground">{label}</dt>
      <dd className={mono ? "mt-1 break-all font-mono text-xs" : "mt-1 wrap-break-word"}>{value || "—"}</dd>
    </div>
  );
}

function riskPrioritySubject(priority: ContextualRiskPriority): string {
  return priority.subject.trim() || `${translateNow("risk.review.unnamed")} ${humanCredentialKind(priority.kind)} #${priority.rank}`;
}

function humanCredentialKind(kind: string): string {
  switch (kind) {
    case "certificate":
    case "x509_certificate":
      return translateNow("risk.kind.certificate");
    case "ssh_key":
      return translateNow("risk.kind.sshKey");
    case "api_key":
      return translateNow("risk.kind.apiKey");
    case "token":
      return translateNow("risk.kind.token");
    case "secret":
      return translateNow("risk.kind.secret");
    case "spiffe":
    case "workload_identity":
      return translateNow("risk.kind.workloadIdentity");
    default:
      return translateNow("risk.kind.credential");
  }
}

function contextualReasonLabel(reason: string): string {
  switch (reason) {
    case "high_blast_radius":
    case "resource_blast_radius":
      return translateNow("risk.reason.wideImpact");
    case "replace_key":
      return translateNow("risk.reason.replaceKey");
    case "weak_crypto_context":
      return translateNow("risk.reason.weakCrypto");
    case "orphaned_owner":
      return translateNow("risk.reason.noOwner");
    case "near_expiry":
      return translateNow("risk.reason.nearExpiry");
    case "stale_rotation":
      return translateNow("risk.reason.overdueRotation");
    case "privileged_credential":
    case "high_privilege":
      return translateNow("risk.reason.highPrivilege");
    default:
      return translateNow("risk.reason.other");
  }
}

function NHIPolicyCompliancePanel({ posture, loading, error }: { posture: NHIPolicyCompliance | null; loading: boolean; error: string | null }) {
  const { t } = useTranslation();
  const findingsMore = useShowMore(posture?.findings ?? [], 5);
  const topFindings = findingsMore.visible;
  return (
    <section aria-labelledby="nhi-policy-heading" className="mb-4 border-y border-border py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="nhi-policy-heading" className="text-title font-semibold">
            {t("risk.nhiPolicy.heading")}
          </h2>
          {posture && (
            <p className="mt-1 text-sm text-muted-foreground">
              {t("risk.nhiPolicy.summary", {
                violations: posture.summary.violations,
                total: posture.summary.total_analyzed,
                rotation: posture.summary.rotation_violations,
                scope: posture.summary.scope_violations,
                geo: posture.summary.geo_violations,
                expiry: posture.summary.expiry_violations,
                purpose: posture.summary.business_purpose_missing,
              })}
            </p>
          )}
        </div>
        {posture && (
          <StatusBadge
            vocabulary="risk"
            value={posture.summary.critical > 0 ? "critical" : posture.summary.high > 0 ? "high" : posture.summary.medium > 0 ? "medium" : "low"}
          />
        )}
      </div>

      {loading && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiPolicy.loading")}</p>}
      {error && (
        <div className="mt-3">
          <UnavailableState title={t("risk.nhiPolicy.unavailableTitle")}>{error}</UnavailableState>
        </div>
      )}
      {!loading && !error && posture && topFindings.length === 0 && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiPolicy.empty")}</p>}
      {!loading && !error && topFindings.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="ui-table min-w-248">
            <caption className="sr-only">{t("risk.nhiPolicy.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("risk.nhiPolicy.nhi")}</th>
                <th scope="col">{t("risk.nhiPolicy.violations")}</th>
                <th scope="col">{t("risk.nhiPolicy.envelope")}</th>
                <th scope="col">{t("risk.nhiPolicy.recommendation")}</th>
              </tr>
            </thead>
            <tbody>
              {topFindings.map((finding, index) => (
                <tr key={finding.inventory_id} {...findingsMore.itemProps(index)}>
                  <td>
                    <p className="font-medium">{finding.display_name}</p>
                    <p className="text-caption text-muted-foreground">
                      {plainValue("identityKind", finding.kind)} · {plainValue("nhiSource", finding.source)}
                    </p>
                  </td>
                  <td>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge vocabulary="risk" value={finding.severity} />
                      <span>{finding.violation_types.join(", ")}</span>
                    </div>
                  </td>
                  <td>
                    {t("risk.nhiPolicy.envelopeValue", {
                      scopes: finding.disallowed_scopes?.join(", ") || t("risk.nhiPolicy.none"),
                      geos: finding.disallowed_geos?.join(", ") || t("risk.nhiPolicy.none"),
                    })}
                  </td>
                  <td>{finding.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!loading && !error && <ShowMore state={findingsMore} />}
    </section>
  );
}

function NHIStaticPanel({ posture, loading, error }: { posture: NHIStaticPosture | null; loading: boolean; error: string | null }) {
  const { t } = useTranslation();
  const findingsMore = useShowMore(posture?.findings ?? [], 5);
  const topFindings = findingsMore.visible;
  return (
    <section aria-labelledby="nhi-static-heading" className="mb-4 border-b border-border pb-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="nhi-static-heading" className="text-title font-semibold">
            {t("risk.nhiStatic.heading")}
          </h2>
          {posture && (
            <p className="mt-1 text-sm text-muted-foreground">
              {t("risk.nhiStatic.summary", {
                findings: posture.summary.findings,
                total: posture.summary.total_analyzed,
                longLived: posture.summary.long_lived,
                staticCredentials: posture.summary.static_credentials,
              })}
            </p>
          )}
        </div>
        {posture && (
          <StatusBadge
            vocabulary="risk"
            value={posture.summary.critical > 0 ? "critical" : posture.summary.high > 0 ? "high" : posture.summary.medium > 0 ? "medium" : "low"}
          />
        )}
      </div>

      {loading && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiStatic.loading")}</p>}
      {error && (
        <div className="mt-3">
          <UnavailableState title={t("risk.nhiStatic.unavailableTitle")}>{error}</UnavailableState>
        </div>
      )}
      {!loading && !error && posture && topFindings.length === 0 && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiStatic.empty")}</p>}
      {!loading && !error && topFindings.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="ui-table min-w-4xl">
            <caption className="sr-only">{t("risk.nhiStatic.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("risk.nhiStatic.nhi")}</th>
                <th scope="col">{t("risk.nhiStatic.finding")}</th>
                <th scope="col">{t("risk.nhiStatic.lifetime")}</th>
                <th scope="col">{t("risk.nhiStatic.recommendation")}</th>
              </tr>
            </thead>
            <tbody>
              {topFindings.map((finding, index) => (
                <tr key={finding.inventory_id} {...findingsMore.itemProps(index)}>
                  <td>
                    <p className="font-medium">{finding.display_name}</p>
                    <p className="text-caption text-muted-foreground">
                      {plainValue("identityKind", finding.kind)} · {plainValue("nhiSource", finding.source)}
                    </p>
                  </td>
                  <td>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge vocabulary="risk" value={finding.severity} />
                      <span>{plainValueList("findingType", finding.finding_types)}</span>
                    </div>
                  </td>
                  <td>
                    {t(finding.ttl_days > 0 ? "risk.nhiStatic.lifetimeValue" : "risk.nhiStatic.lifetimeNoExpiry", {
                      age: plainDays(finding.credential_age_days),
                      ttl: finding.ttl_days,
                      rotation: plainDays(finding.rotation_age_days),
                    })}
                  </td>
                  <td>{finding.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!loading && !error && <ShowMore state={findingsMore} />}
    </section>
  );
}

const nhiReachabilityKeys = {
  reachable: "risk.nhiExposure.reachability.reachable",
  unreachable: "risk.nhiExposure.reachability.unreachable",
  not_public: "risk.nhiExposure.reachability.notPublic",
} as const;

const nhiAttackPathStageKeys = {
  route: "risk.nhiExposure.pathStage.route",
  network_acl: "risk.nhiExposure.pathStage.network_acl",
  network_acl_return: "risk.nhiExposure.pathStage.network_acl_return",
  security_group: "risk.nhiExposure.pathStage.security_group",
  firewall: "risk.nhiExposure.pathStage.firewall",
  network_security_group: "risk.nhiExposure.pathStage.network_security_group",
  public_ip: "risk.nhiExposure.pathStage.public_ip",
  listener: "risk.nhiExposure.pathStage.listener",
  nat_gateway: "risk.nhiExposure.pathStage.nat_gateway",
} as const;

// A167: the cloud account's verdict on the path from the internet, naming the
// resource that decided it, from the record's first judged address. A167-L1:
// the decider's own sentence follows, because the resource alone can be a
// container (a Google Cloud network whose implied ingress deny or missing
// route decided) rather than a rule.
function NHIAttackPathValue({ path }: { path: NHIExposureAttackPath }) {
  const { t } = useTranslation();
  const decided = path.endpoints.find((endpoint) => endpoint.status === path.status) ?? path.endpoints[0];
  switch (path.status) {
    case "open":
      return <NHIAttackPathVerdict verdict={t("risk.nhiExposure.path.open", { resource: decided?.resource ?? "" })} reason={decided?.reason} />;
    case "blocked":
      return (
        <NHIAttackPathVerdict
          verdict={t("risk.nhiExposure.path.blocked", {
            stage: decided?.blocked_by ? t(nhiAttackPathStageKeys[decided.blocked_by]) : "",
            resource: decided?.resource ?? "",
          })}
          reason={decided?.reason}
        />
      );
    case "not_in_account":
      return <>{t("risk.nhiExposure.path.notInAccount")}</>;
    default:
      return <>{t("risk.nhiExposure.path.unknown", { reason: decided?.reason ?? "" })}</>;
  }
}

function NHIAttackPathVerdict({ verdict, reason }: { verdict: string; reason?: string }) {
  return (
    <>
      <p>{verdict}</p>
      {reason && <p className="text-caption text-muted-foreground">{reason}</p>}
    </>
  );
}

function NHIExposurePanel({ posture, loading, error }: { posture: NHIExposurePosture | null; loading: boolean; error: string | null }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  // A102: probing makes a network relay connect to the endpoints, so it takes
  // the same permission as starting a discovery run.
  const canProbe = hasPermission(user, "discovery:write");
  const [probing, setProbing] = useState(false);
  const [probe, setProbe] = useState<NHIExposureProbeResult | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);
  const findingsMore = useShowMore(posture?.findings ?? [], 5);
  const topFindings = findingsMore.visible;
  const probeable = (posture?.findings ?? []).some((finding) => finding.public_endpoints.length + finding.callback_urls.length > 0);
  // A167: validation reads a cloud account through a cloud_network_path
  // source, so it is offered only where one is configured.
  const sourcesQuery = useApiQuery(["risk", "attack-path-sources"], () => readAllDiscoverySources(api.discoverySources), { retry: false, enabled: canProbe });
  const pathSources = (sourcesQuery.data ?? []).filter((source) => source.kind === "cloud_network_path");
  const [pathSourceID, setPathSourceID] = useState("");
  const [validating, setValidating] = useState(false);
  const [pathResult, setPathResult] = useState<NHIAttackPathResult | null>(null);
  const [pathError, setPathError] = useState<string | null>(null);
  const selectedPathSource = pathSourceID || pathSources[0]?.id || "";

  async function startValidation() {
    setValidating(true);
    setPathError(null);
    try {
      setPathResult(await api.validateNHIAttackPaths({ source_id: selectedPathSource, inventory_ids: [] }));
    } catch (err) {
      setPathResult(null);
      setPathError(err instanceof Error ? err.message : String(err));
    } finally {
      setValidating(false);
    }
  }

  async function startProbe() {
    setProbing(true);
    setProbeError(null);
    try {
      setProbe(await api.probeNHIExposure({ inventory_ids: [] }));
    } catch (err) {
      setProbe(null);
      setProbeError(err instanceof Error ? err.message : String(err));
    } finally {
      setProbing(false);
    }
  }

  return (
    <section aria-labelledby="nhi-exposure-heading" className="mb-4 border-b border-border pb-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="nhi-exposure-heading" className="text-title font-semibold">
            {t("risk.nhiExposure.heading")}
          </h2>
          {posture && (
            <p className="mt-1 text-sm text-muted-foreground">
              {t("risk.nhiExposure.summary", {
                findings: posture.summary.findings,
                total: posture.summary.total_analyzed,
                exposed: posture.summary.internet_exposed,
                weakAuth: posture.summary.weak_authentication,
                insecureTransport: posture.summary.insecure_transport,
              })}
            </p>
          )}
          {posture && (
            <p className="mt-1 text-sm text-muted-foreground">
              {t("risk.nhiExposure.reachabilitySummary", {
                probed: posture.summary.probed ?? 0,
                reachable: posture.summary.live_reachable ?? 0,
              })}
            </p>
          )}
          {posture && (
            <p className="mt-1 text-sm text-muted-foreground">
              {t("risk.nhiExposure.pathSummary", {
                validated: posture.summary.path_validated ?? 0,
                open: posture.summary.path_open ?? 0,
              })}
            </p>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {canProbe && probeable && (
            <Button type="button" size="sm" variant="outline" disabled={probing} onClick={() => void startProbe()}>
              {probing ? t("risk.nhiExposure.probing") : t("risk.nhiExposure.probe")}
            </Button>
          )}
          {canProbe && probeable && pathSources.length > 0 && (
            <>
              <Select
                aria-label={t("risk.nhiExposure.pathSource")}
                className="w-56"
                value={selectedPathSource}
                onChange={(event) => setPathSourceID(event.target.value)}
              >
                {pathSources.map((source) => (
                  <option key={source.id} value={source.id}>
                    {source.name}
                  </option>
                ))}
              </Select>
              <Button type="button" size="sm" variant="outline" disabled={validating || !selectedPathSource} onClick={() => void startValidation()}>
                {validating ? t("risk.nhiExposure.validating") : t("risk.nhiExposure.validatePaths")}
              </Button>
            </>
          )}
          {posture && (
            <StatusBadge
              vocabulary="risk"
              value={posture.summary.critical > 0 ? "critical" : posture.summary.high > 0 ? "high" : posture.summary.medium > 0 ? "medium" : "low"}
            />
          )}
        </div>
      </div>
      {probe && (
        <p role="status" className="mt-2 text-sm text-muted-foreground">
          {probe.omitted > 0
            ? t("risk.nhiExposure.probeQueuedOmitted", { endpoints: probe.endpoints.length, omitted: probe.omitted, run: probe.run_id })
            : t("risk.nhiExposure.probeQueued", { endpoints: probe.endpoints.length, run: probe.run_id })}
        </p>
      )}
      {probeError && (
        <p role="alert" className="mt-2 text-sm text-destructive">
          {t("risk.nhiExposure.probeFailed", { error: probeError })}
        </p>
      )}
      {canProbe && probeable && sourcesQuery.data && pathSources.length === 0 && (
        <p className="mt-2 text-sm text-muted-foreground">{t("risk.nhiExposure.pathNoSource")}</p>
      )}
      {canProbe && probeable && pathSources.length > 0 && (
        // A167-L4: a scheduled run of the source re-validates every exposed
        // endpoint, so a firewall change reaches this column on its own.
        <p className="mt-2 text-sm text-muted-foreground">{t("risk.nhiExposure.pathSchedule")}</p>
      )}
      {pathResult && (
        <p role="status" className="mt-2 text-sm text-muted-foreground">
          {t("risk.nhiExposure.pathQueued", { endpoints: pathResult.endpoints.length, run: pathResult.run_id })}
        </p>
      )}
      {pathError && (
        <p role="alert" className="mt-2 text-sm text-destructive">
          {t("risk.nhiExposure.pathFailed", { error: pathError })}
        </p>
      )}

      {loading && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiExposure.loading")}</p>}
      {error && (
        <div className="mt-3">
          <UnavailableState title={t("risk.nhiExposure.unavailableTitle")}>{error}</UnavailableState>
        </div>
      )}
      {!loading && !error && posture && topFindings.length === 0 && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiExposure.empty")}</p>}
      {!loading && !error && topFindings.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="ui-table min-w-248">
            <caption className="sr-only">{t("risk.nhiExposure.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("risk.nhiExposure.nhi")}</th>
                <th scope="col">{t("risk.nhiExposure.finding")}</th>
                <th scope="col">{t("risk.nhiExposure.exposure")}</th>
                <th scope="col">{t("risk.nhiExposure.reachability")}</th>
                <th scope="col">{t("risk.nhiExposure.cloudPath")}</th>
                <th scope="col">{t("risk.nhiExposure.recommendation")}</th>
              </tr>
            </thead>
            <tbody>
              {topFindings.map((finding, index) => (
                <tr key={finding.inventory_id} {...findingsMore.itemProps(index)}>
                  <td>
                    <p className="font-medium">{finding.display_name}</p>
                    <p className="text-caption text-muted-foreground">
                      {plainValue("identityKind", finding.kind)} · {plainValue("nhiSource", finding.source)}
                    </p>
                  </td>
                  <td>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge vocabulary="risk" value={finding.severity} />
                      <span>{plainValueList("findingType", finding.finding_types)}</span>
                    </div>
                  </td>
                  <td>
                    {t("risk.nhiExposure.exposureValue", {
                      level: finding.exposure_level || t("risk.nhiExposure.unknown"),
                      auth: finding.auth_mode || t("risk.nhiExposure.unknown"),
                      transport: finding.transport_security || t("risk.nhiExposure.unknown"),
                    })}
                  </td>
                  <td>
                    {finding.reachability
                      ? t("risk.nhiExposure.reachabilityValue", {
                          status: t(nhiReachabilityKeys[finding.reachability.status]),
                          probedAt: formatDate(finding.reachability.probed_at),
                        })
                      : t("risk.nhiExposure.notProbed")}
                  </td>
                  <td>{finding.attack_path ? <NHIAttackPathValue path={finding.attack_path} /> : t("risk.nhiExposure.pathNotValidated")}</td>
                  <td>{finding.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!loading && !error && <ShowMore state={findingsMore} />}
    </section>
  );
}

const nhiAutomationActionKeys = {
  revoke: "risk.nhiAutomation.action.revoke",
  right_size: "risk.nhiAutomation.action.right_size",
  revoke_oauth_grant: "risk.nhiAutomation.action.revoke_oauth_grant",
  block_oauth_app: "risk.nhiAutomation.action.block_oauth_app",
  report_only: "risk.nhiAutomation.action.report_only",
  not_applicable: "risk.nhiAutomation.action.not_applicable",
} as const;

// A100: the actions the tenant's nhi_posture rules ask for, as the served plan
// reads them, with the latest automatic playbook run for each (for an OAuth
// grant, A170-L3: the finding's latest provider action of that kind).
function NHIAutomationPanel({ plan, loading, error }: { plan: NHIPostureAutomation | null; loading: boolean; error: string | null }) {
  const { t } = useTranslation();
  const itemsMore = useShowMore(plan?.items ?? [], 8);
  const items = itemsMore.visible;
  return (
    <section aria-labelledby="nhi-automation-heading" className="mb-4 border-b border-border pb-4">
      <div>
        <h2 id="nhi-automation-heading" className="text-title font-semibold">
          {t("risk.nhiAutomation.heading")}
        </h2>
        {plan && (
          <p className="mt-1 text-sm text-muted-foreground">
            {t("risk.nhiAutomation.summary", {
              violations: plan.summary.violations,
              revoke: plan.summary.revoke,
              rightSize: plan.summary.right_size,
              revokeOAuthGrant: plan.summary.revoke_oauth_grant,
              blockOAuthApp: plan.summary.block_oauth_app,
              reportOnly: plan.summary.report_only,
              notApplicable: plan.summary.not_applicable,
              limit: plan.per_tenant_sweep_limit,
            })}
          </p>
        )}
      </div>
      {loading && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiAutomation.loading")}</p>}
      {error && (
        <div className="mt-3">
          <UnavailableState title={t("risk.nhiAutomation.unavailableTitle")}>{error}</UnavailableState>
        </div>
      )}
      {!loading && !error && plan && items.length === 0 && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiAutomation.noRules")}</p>}
      {!loading && !error && items.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="ui-table min-w-248">
            <caption className="sr-only">{t("risk.nhiAutomation.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("risk.nhiAutomation.nhi")}</th>
                <th scope="col">{t("risk.nhiAutomation.rule")}</th>
                <th scope="col">{t("risk.nhiAutomation.action")}</th>
                <th scope="col">{t("risk.nhiAutomation.lastRun")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item, index) => (
                <tr key={`${item.inventory_id}/${item.rule}`} {...itemsMore.itemProps(index)}>
                  <td>
                    <p className="font-medium">{item.display_name}</p>
                    <p className="text-caption text-muted-foreground">{item.posture.join(", ")}</p>
                  </td>
                  <td>
                    <div className="flex flex-wrap items-center gap-2">
                      {item.severity && <StatusBadge vocabulary="risk" value={item.severity} />}
                      <span>{item.rule}</span>
                    </div>
                    {item.reason && <p className="text-caption text-muted-foreground">{item.reason}</p>}
                  </td>
                  <td>
                    <p>{t(nhiAutomationActionKeys[item.action])}</p>
                    {item.detail && <p className="text-caption text-muted-foreground">{item.detail}</p>}
                  </td>
                  <td>{item.last_run ? <span>{item.last_run.status}</span> : t("risk.nhiAutomation.never")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!loading && !error && <ShowMore state={itemsMore} />}
    </section>
  );
}

// NHIStaleUsageCell shows a tracked credential's recorded usage (M1-L3): its
// last use and where from, and each source with the days it was used there;
// a source still new is marked.
function NHIStaleUsageCell({ usage }: { usage?: NHIStalePosture["findings"][number]["usage"] }) {
  const { t, formatDateTime } = useTranslation();
  if (!usage) return <span className="text-muted-foreground">{t("risk.nhiStale.usageNotTracked")}</span>;
  return (
    <div className="grid gap-1">
      <p>
        {usage.last_used_at
          ? t("risk.nhiStale.lastUsed", { at: formatDateTime(usage.last_used_at), source: usage.last_used_source || "-" })
          : usage.tracked_since
            ? t("risk.nhiStale.noUseSince", { since: formatDateTime(usage.tracked_since) })
            : t("risk.nhiStale.noUse")}
      </p>
      {usage.sources.length > 0 && (
        <ul aria-label={t("risk.nhiStale.sources")} className="text-caption text-muted-foreground">
          {usage.sources.map((source) => (
            <li key={source.source}>{t(source.new ? "risk.nhiStale.sourceNew" : "risk.nhiStale.source", { source: source.source, days: source.days_seen })}</li>
          ))}
          {usage.sources_omitted ? <li>{t("risk.nhiStale.sourcesOmitted", { count: usage.sources_omitted })}</li> : null}
        </ul>
      )}
    </div>
  );
}

function neverUsed(finding: NHIStalePosture["findings"][number]): boolean {
  return finding.finding_types.includes("unused_no_activity") && !finding.usage?.last_used_at;
}

function NHIStalePanel({
  posture,
  loading,
  error,
  onHandedOver,
}: {
  posture: NHIStalePosture | null;
  loading: boolean;
  error: string | null;
  onHandedOver: () => void;
}) {
  const { t } = useTranslation();
  const canHandOver = useCan("owners:write");
  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [handoffOpen, setHandoffOpen] = useState(false);
  const [receipt, setReceipt] = useState<NHIStaleHandoffResult | null>(null);
  const handoffButton = useRef<HTMLButtonElement>(null);
  const owners = useApiQuery(["owners"], () => api.owners(), { enabled: canHandOver });
  const selectedFindings = (posture?.findings ?? []).filter((finding) => selected.has(finding.inventory_id));
  const toggle = (id: string) =>
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else if (next.size < maxStaleHandoff) next.add(id);
      return next;
    });
  const findingsMore = useShowMore(posture?.findings ?? [], 5);
  const topFindings = findingsMore.visible;
  return (
    <section aria-labelledby="nhi-stale-heading" className="mb-4 border-b border-border pb-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="nhi-stale-heading" className="text-title font-semibold">
            {t("risk.nhiStale.heading")}
          </h2>
          {posture && (
            <p className="mt-1 text-sm text-muted-foreground">
              {t("risk.nhiStale.summary", {
                findings: posture.summary.findings,
                total: posture.summary.total_analyzed,
                dormant: posture.summary.dormant,
                orphaned: posture.summary.orphaned,
              })}
            </p>
          )}
        </div>
        {posture && (
          <StatusBadge
            vocabulary="risk"
            value={posture.summary.critical > 0 ? "critical" : posture.summary.high > 0 ? "high" : posture.summary.medium > 0 ? "medium" : "low"}
          />
        )}
      </div>

      {loading && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiStale.loading")}</p>}
      {error && (
        <div className="mt-3">
          <UnavailableState title={t("risk.nhiStale.unavailableTitle")}>{error}</UnavailableState>
        </div>
      )}
      {!loading && !error && posture && topFindings.length === 0 && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiStale.empty")}</p>}
      {receipt && (
        <StaleHandoffReceipt
          result={receipt}
          ownerName={owners.data?.find((owner) => owner.id === receipt.owner_id)?.name ?? receipt.owner_id}
          onDismiss={() => setReceipt(null)}
        />
      )}
      {!loading && !error && posture && posture.findings.length > 0 && (
        <div className="mt-3 flex flex-wrap items-center gap-3" data-testid="stale-handoff-bar">
          <Button
            ref={handoffButton}
            type="button"
            size="sm"
            variant="outline"
            disabled={!canHandOver || selectedFindings.length === 0}
            onClick={() => setHandoffOpen(true)}
          >
            {t("risk.nhiHandoff.open", { count: selectedFindings.length })}
          </Button>
          <p className="text-caption text-muted-foreground" role="status">
            {!canHandOver
              ? t("risk.nhiHandoff.needsPermission")
              : selectedFindings.length === 0
                ? t("risk.nhiHandoff.pick", { max: maxStaleHandoff })
                : selected.size >= maxStaleHandoff
                  ? t("risk.nhiHandoff.limit", { max: maxStaleHandoff })
                  : t("risk.nhiHandoff.selected", { count: selectedFindings.length })}
          </p>
        </div>
      )}
      {!loading && !error && topFindings.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="ui-table min-w-4xl">
            <caption className="sr-only">{t("risk.nhiStale.caption")}</caption>
            <thead>
              <tr>
                <th scope="col" className="w-8">
                  <span className="sr-only">{t("risk.nhiHandoff.selectColumn")}</span>
                </th>
                <th scope="col">{t("risk.nhiStale.nhi")}</th>
                <th scope="col">{t("risk.nhiStale.finding")}</th>
                <th scope="col">{t("risk.nhiStale.age")}</th>
                <th scope="col">{t("risk.nhiStale.usage")}</th>
                <th scope="col">{t("risk.nhiStale.recommendation")}</th>
              </tr>
            </thead>
            <tbody>
              {topFindings.map((finding, index) => (
                <tr key={finding.inventory_id} {...findingsMore.itemProps(index)}>
                  <td>
                    <Checkbox
                      checked={selected.has(finding.inventory_id)}
                      disabled={!canHandOver}
                      onChange={() => toggle(finding.inventory_id)}
                      aria-label={t("risk.nhiHandoff.selectRow", { name: finding.display_name })}
                    />
                  </td>
                  <td>
                    <p className="font-medium">{finding.display_name}</p>
                    <p className="text-caption text-muted-foreground">
                      {plainValue("identityKind", finding.kind)} · {plainValue("ownerStatus", finding.owner_status)}
                    </p>
                  </td>
                  <td>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge vocabulary="risk" value={finding.severity} />
                      <span>{plainValueList("findingType", finding.finding_types)}</span>
                    </div>
                  </td>
                  <td>
                    {t(neverUsed(finding) ? "risk.nhiStale.ageNever" : "risk.nhiStale.ageValue", {
                      activity: plainDays(finding.activity_age_days),
                      created: plainDays(finding.created_age_days),
                    })}
                  </td>
                  <td>
                    <NHIStaleUsageCell usage={finding.usage} />
                  </td>
                  <td>{finding.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!loading && !error && <ShowMore state={findingsMore} />}
      {handoffOpen && (
        <StaleHandoffDialog
          findings={selectedFindings}
          onClose={() => {
            setHandoffOpen(false);
            handoffButton.current?.focus();
          }}
          onDone={(result) => {
            setHandoffOpen(false);
            setSelected(new Set());
            setReceipt(result);
            onHandedOver();
          }}
        />
      )}
    </section>
  );
}

function NHIOverPrivilegePanel({ posture, loading, error }: { posture: NHIOverPrivilegePosture | null; loading: boolean; error: string | null }) {
  const { t } = useTranslation();
  const findingsMore = useShowMore(posture?.findings ?? [], 5);
  const topFindings = findingsMore.visible;
  return (
    <section aria-labelledby="nhi-overprivilege-heading" className="mb-4 border-y border-border py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="nhi-overprivilege-heading" className="text-title font-semibold">
            {t("risk.nhiOverprivilege.heading")}
          </h2>
          {posture && (
            <p className="mt-1 text-sm text-muted-foreground">
              {t("risk.nhiOverprivilege.summary", {
                overprivileged: posture.summary.overprivileged,
                total: posture.summary.total_analyzed,
                unused: posture.summary.unused_grants,
              })}
            </p>
          )}
        </div>
        {posture && <StatusBadge vocabulary="risk" value={posture.summary.critical > 0 ? "critical" : posture.summary.high > 0 ? "high" : "low"} />}
      </div>

      {loading && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiOverprivilege.loading")}</p>}
      {error && (
        <div className="mt-3">
          <UnavailableState title={t("risk.nhiOverprivilege.unavailableTitle")}>{error}</UnavailableState>
        </div>
      )}
      {!loading && !error && posture && topFindings.length === 0 && <p className="mt-3 text-sm text-muted-foreground">{t("risk.nhiOverprivilege.empty")}</p>}
      {!loading && !error && topFindings.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <table className="ui-table min-w-4xl">
            <caption className="sr-only">{t("risk.nhiOverprivilege.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("risk.nhiOverprivilege.nhi")}</th>
                <th scope="col">{t("risk.nhiOverprivilege.severity")}</th>
                <th scope="col">{t("risk.nhiOverprivilege.unusedGrants")}</th>
                <th scope="col">{t("risk.nhiOverprivilege.recommendation")}</th>
              </tr>
            </thead>
            <tbody>
              {topFindings.map((finding, index) => (
                <tr key={finding.inventory_id} {...findingsMore.itemProps(index)}>
                  <td>
                    <p className="font-medium">{finding.display_name}</p>
                    <p className="text-caption text-muted-foreground">
                      {plainValue("identityKind", finding.kind)} · {plainValue("nhiSource", finding.source)}
                    </p>
                  </td>
                  <td>
                    <StatusBadge vocabulary="risk" value={finding.severity} />
                  </td>
                  <td>{finding.unused_scopes.join(", ")}</td>
                  <td>{finding.recommendation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!loading && !error && <ShowMore state={findingsMore} />}
    </section>
  );
}

function RiskFilterForm({
  minScore,
  privilege,
  owner,
  onMinScore,
  onPrivilege,
  onOwner,
  onSubmit,
}: {
  minScore: string;
  privilege: RiskQuery["privilege"] | "";
  owner: RiskQuery["owner"] | "";
  onMinScore: (value: string) => void;
  onPrivilege: (value: RiskQuery["privilege"] | "") => void;
  onOwner: (value: RiskQuery["owner"] | "") => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  return (
    <form className="flex flex-wrap items-end gap-2" onSubmit={onSubmit}>
      <label className="grid gap-1 text-sm font-medium">
        {translateNow("source.minimum.score.e7461df96a")}
        <input
          className="min-h-9 w-28 rounded-control border border-border bg-background px-2 text-sm"
          type="number"
          min={0}
          max={100}
          value={minScore}
          onChange={(event) => onMinScore(event.target.value)}
        />
      </label>
      <label className="grid gap-1 text-sm font-medium">
        {translateNow("source.privilege.d4d7c3497b")}
        <select
          className="min-h-9 rounded-control border border-border bg-background px-2 text-sm"
          value={privilege}
          onChange={(event) => onPrivilege(event.target.value as RiskQuery["privilege"] | "")}
        >
          <option value="">{translateNow("source.any.privilege.9e7167aefa")}</option>
          {privilegeLabel.map((label, index) => (
            <option key={label} value={privilegeNames[index]}>
              {label}
            </option>
          ))}
        </select>
      </label>
      <label className="grid gap-1 text-sm font-medium">
        {translateNow("source.owner.4b1b8aa360")}
        <select
          className="min-h-9 rounded-control border border-border bg-background px-2 text-sm"
          value={owner}
          onChange={(event) => onOwner(event.target.value as RiskQuery["owner"] | "")}
        >
          <option value="">{translateNow("risk.filter.ownerAny")}</option>
          <option value="active">{translateNow("risk.filter.ownerActive")}</option>
          <option value="inactive">{translateNow("risk.filter.ownerInactive")}</option>
        </select>
      </label>
      <Button type="submit" size="sm" variant="outline">
        {translateNow("source.apply.risk.filters.8d00abcce9")}
      </Button>
    </form>
  );
}

function RiskDetail({ risk, activeFactor }: { risk: CredentialRisk; activeFactor: RiskFactor }) {
  const encodedCredential = encodeURIComponent(risk.credential_id);
  const graphNode = encodeURIComponent(`cert:${risk.credential_id}`);
  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_16rem]">
      <div>
        <h2 className="mb-2 text-sm font-semibold">{translateNow("source.six.factor.breakdown.a9a77981b1")}</h2>
        <div className="grid gap-2 md:grid-cols-2">
          {factorKeys.map((factor) => (
            <FactorBar key={factor} factor={factor} value={risk.components[factor]} active={factor === activeFactor} />
          ))}
        </div>
        <dl className="mt-4 grid gap-2 text-sm md:grid-cols-2">
          <div className="rounded-md border border-border p-2">
            <dt className="font-medium text-muted-foreground">{translateNow("source.privilege.label.128cc84317")}</dt>
            <dd>
              {scaleLabel(privilegeLabel, risk.privilege)}{" "}
              <span className="text-muted-foreground">
                {translateNow("source.raw.668ba48102")} {risk.privilege})
              </span>
            </dd>
          </div>
          <div className="rounded-md border border-border p-2">
            <dt className="font-medium text-muted-foreground">{translateNow("source.sensitivity.label.8a52af2e9c")}</dt>
            <dd>
              {scaleLabel(sensitivityLabel, risk.sensitivity)}{" "}
              <span className="text-muted-foreground">
                {translateNow("source.raw.668ba48102")} {risk.sensitivity})
              </span>
            </dd>
          </div>
        </dl>
      </div>
      <div>
        <h2 className="mb-2 text-sm font-semibold">{translateNow("source.drilldown.links.66ec8eb823")}</h2>
        <ul className="space-y-1">
          <li>
            <a className="text-primary underline" href={`/certificates?credential=${encodedCredential}`}>
              {translateNow("source.credential.detail.7c1b378919")}
            </a>
          </li>
          <li>
            <a className="text-primary underline" href={`/owners?status=${risk.owner_active ? "active" : "orphaned"}`}>
              {translateNow("source.owner.status.74d91b61ae")}{" "}
              {risk.owner_active ? translateNow("source.active.9687961165") : translateNow("source.orphaned.6f1aaf37cc")}
            </a>
          </li>
          <li>
            <a className="text-primary underline" href={`/graph?node=${graphNode}`}>
              {translateNow("source.graph.blast.radius.c70f3638eb")}
            </a>
          </li>
          <li>
            <a className="text-primary underline" href={`/audit?credential=${encodedCredential}`}>
              {translateNow("source.audit.evidence.74dbcfd2a3")}
            </a>
          </li>
        </ul>
      </div>
    </div>
  );
}

function RiskLegend() {
  const description = riskThresholds.map((band) => `${riskBandLabel(band.value)} ${band.label}`).join(", ");

  return (
    <div className="group relative mb-4 inline-flex">
      <Button type="button" size="sm" variant="outline" aria-describedby="risk-band-tooltip" title={description}>
        <Info className="h-4 w-4" aria-hidden="true" />
        {translateNow("source.risk.bands.1584b73418")}
      </Button>
      <div
        id="risk-band-tooltip"
        role="tooltip"
        className="pointer-events-none absolute inset-s-0 top-full z-20 mt-2 w-72 rounded-panel border border-border bg-card p-3 text-sm opacity-0 shadow-elevation2 transition-opacity group-focus-within:opacity-100 group-hover:opacity-100"
      >
        <p className="mb-2 font-medium">{translateNow("source.risk.band.thresholds.e80274c7e5")}</p>
        <div className="flex flex-wrap gap-2">
          {riskThresholds.map((band) => (
            <span key={band.value} className="inline-flex items-center gap-2 rounded-control border border-border px-2 py-1">
              <StatusBadge vocabulary="risk" value={band.value} />
              <span className="text-muted-foreground">{band.label}</span>
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}

function riskBandLabel(value: (typeof riskThresholds)[number]["value"]): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function RiskScaleLabel({ label, raw, name }: { label: string; raw: number; name: string }) {
  return (
    <span title={translateNow("source.raw.value1.value.value2.95aaab9298", { value1: name, value2: raw })}>
      {label}
      <span className="sr-only">
        {translateNow("source.raw.fec6060499")} {raw}
      </span>
    </span>
  );
}

function FactorBar({ factor, value, active }: { factor: RiskFactor; value: number; active: boolean }) {
  const pct = factorPercent(value);
  return (
    <div data-testid={`risk-factor-${factor}`} className={active ? "rounded-md border border-primary p-2" : "rounded-md border border-border p-2"}>
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="font-medium">{factorLabels[factor]}</span>
        <span>{pct}</span>
      </div>
      <div
        className="h-2 rounded-full bg-background"
        aria-label={translateNow("source.value1.risk.value2.5c614305ad", { value1: factorLabels[factor], value2: pct })}
      >
        <div className="h-2 rounded-full bg-primary" style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function isCertificateRisk(risk: CredentialRisk): boolean {
  return risk.kind === "certificate" || risk.kind === "x509_certificate";
}

function factorPercent(value: number): number {
  const normalized = value <= 1 ? value * 100 : value;
  return Math.max(0, Math.min(100, Math.round(normalized)));
}

// S-C13: the score was a bare number, so 71 and 94 looked equally urgent in a
// scan of the list, and the factors driving them were hidden behind a
// per-row button. The meter makes magnitude readable at a glance (filled
// portion = the score, in the band's own tone) and the chips surface the two
// factors actually driving it, so an operator can triage without expanding
// every row. The expander still holds the full breakdown.
export function riskScoreSegments(score: number): MeterSegment[] {
  const filled = Math.max(0, Math.min(100, Math.round(score)));
  const band = riskBand(score);
  const tone: ChartTone = band === "critical" ? "critical" : band === "high" ? "high" : band === "medium" ? "medium" : band === "low" ? "low" : "neutral";
  return [
    { value: filled, tone, label: `${filled}` },
    // The Meter renders each segment's label in a title attribute, so this is
    // user-visible copy and carries a typed key like the rest.
    { value: 100 - filled, tone: "neutral", label: translateNow("risk.scoreMeter.remaining") },
  ];
}

function RiskScoreMeter({ risk }: { risk: CredentialRisk }) {
  const score = Math.round(risk.score);
  return (
    <div className="flex min-w-30 flex-col gap-1">
      <div className="flex items-center gap-2">
        <Num className="font-medium">{String(score)}</Num>
        <StatusBadge vocabulary="risk" value={riskBand(risk.score)} />
      </div>
      <Meter segments={riskScoreSegments(risk.score)} ariaLabel={translateNow("risk.scoreMeter.ariaLabel", { score: String(score), subject: risk.subject })} />
    </div>
  );
}

// The compact summary answers "why is this row here": the ranked factors with a
// meaningful contribution, biggest first, capped at two so the column stays
// scannable.
export function rankedRiskFactors(risk: CredentialRisk, limit = 2): Array<{ factor: RiskFactor; percent: number }> {
  return factorKeys
    .map((factor) => ({ factor, percent: factorPercent(risk.components[factor]) }))
    .filter((entry) => entry.percent > 0)
    .sort((a, b) => b.percent - a.percent)
    .slice(0, limit);
}

// Why the key itself must be replaced, in the server's words.
function KeyFindings({ findings }: { findings?: string[] }) {
  if (!findings?.length) return null;
  return (
    <p className="text-caption text-destructive" data-testid="risk-key-findings">
      {findings.join(" · ")}
    </p>
  );
}

function RiskFactorChips({ risk }: { risk: CredentialRisk }) {
  // A key finding sets the score by itself; the factors no longer explain it.
  if (risk.key_findings?.length) return <KeyFindings findings={risk.key_findings} />;
  const ranked = rankedRiskFactors(risk);
  if (ranked.length === 0) return <span className="text-caption text-muted-foreground">{translateNow("risk.factorChips.none")}</span>;
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-2xs">
      {ranked.map(({ factor, percent }, index) => (
        <span key={factor} className="contents">
          <span className="inline-flex items-center gap-1" data-testid={`risk-factor-chip-${factor}`}>
            <span className="text-muted-foreground">{factorLabels[factor]}</span>
            <Num>{String(percent)}</Num>
          </span>
          {index < ranked.length - 1 ? (
            <span aria-hidden="true" className="text-muted-foreground">
              ·
            </span>
          ) : null}
        </span>
      ))}
    </div>
  );
}

function scaleLabel(labels: string[], value: number): string {
  return labels[value] ?? `Unknown ${value}`;
}

function formatDate(value?: string): string {
  return formatDatePolicy(value);
}

function topFactor(risk: CredentialRisk): RiskFactor {
  return factorKeys.reduce((best, next) => (factorPercent(risk.components[next]) > factorPercent(risk.components[best]) ? next : best));
}

export { privilegeLabel, sensitivityLabel };
