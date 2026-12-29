import type { ReactNode } from "react";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { Eyebrow, Num } from "@/components/typography";
import { Card } from "@/components/ui/card";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { CryptoRiskItem, CryptoRiskReport, CustomerAssuranceReport, EvidenceReport } from "@/lib/api-types.gen";

type Fact = { label: string; value: string | number };

function Facts({ facts }: { facts: Fact[] }) {
  const { formatNumber } = useTranslation();
  return (
    <dl className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {facts.map((fact) => (
        <div key={fact.label} className="min-w-0">
          <Eyebrow as="dt">{fact.label}</Eyebrow>
          <dd className="mt-1">
            <Num>{typeof fact.value === "number" ? formatNumber(fact.value) : fact.value}</Num>
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Block({ title, headingId, children }: { title: string; headingId: string; children: ReactNode }) {
  return (
    <section aria-labelledby={headingId} className="grid gap-2">
      <h3 id={headingId} className="text-body font-semibold">
        {title}
      </h3>
      {children}
    </section>
  );
}

function TextList({ items }: { items: readonly string[] }) {
  return (
    <ul className="grid list-disc gap-1 ps-5 text-muted-foreground">
      {items.map((item, index) => (
        <li key={`${index}-${item}`}>{item}</li>
      ))}
    </ul>
  );
}

function ResultCard({ headingId, title, period, children }: { headingId: string; title: string; period: string; children: ReactNode }) {
  return (
    <Card role="region" aria-labelledby={headingId} className="grid gap-5 p-comfortable text-sm">
      <div className="grid gap-1">
        <h2 id={headingId} className="text-title font-semibold">
          {title}
        </h2>
        <p className="text-muted-foreground">{period}</p>
      </div>
      {children}
    </Card>
  );
}

export function AssuranceResult({ report }: { report: CustomerAssuranceReport }) {
  const { t, formatDateTime, formatNumber } = useTranslation();
  const { inventory, credentials, verification, incidents, changes } = report;
  const certificateColumns: Array<DataGridColumn<{ id: string; subject: string; owner?: string; not_after?: string }>> = [
    { id: "subject", header: t("audit.reports.col.subject"), cell: (row) => row.subject },
    { id: "owner", header: t("audit.reports.col.owner"), cell: (row) => row.owner || t("audit.reports.noOwner") },
    { id: "expires", header: t("audit.reports.col.expires"), cell: (row) => (row.not_after ? formatDateTime(row.not_after) : "-") },
  ];
  return (
    <ResultCard
      headingId="audit-report-assurance-heading"
      title={t("audit.reports.assurance.title", { name: report.tenant_name })}
      period={t("audit.reports.period", { from: formatDateTime(report.period_from), through: formatDateTime(report.period_through) })}
    >
      <TextList items={report.summary} />
      <Block title={t("audit.reports.assurance.inventory")} headingId="audit-report-assurance-inventory">
        <Facts
          facts={[
            { label: t("audit.reports.assurance.activeCertificates"), value: inventory.active_certificates },
            { label: t("audit.reports.assurance.ownedCertificates"), value: inventory.owned_certificates },
            {
              label: t("audit.reports.assurance.ownershipCoverage"),
              value: inventory.ownership_coverage_percent === undefined ? t("audit.reports.notAvailable") : `${inventory.ownership_coverage_percent}%`,
            },
            { label: t("audit.reports.assurance.cryptoAssets"), value: inventory.crypto_assets },
            { label: t("audit.reports.assurance.unknownAlgorithm"), value: inventory.crypto_assets_unknown_algorithm },
            { label: t("audit.reports.assurance.discoveryRows"), value: inventory.discovery_inventory_rows },
          ]}
        />
        <DataGrid
          ariaLabel={t("audit.reports.assurance.unowned")}
          rows={inventory.unowned}
          columns={certificateColumns}
          getRowId={(row) => row.id}
          state={inventory.unowned.length === 0 ? "empty" : "ready"}
          stateTitle={t("audit.reports.assurance.unownedNone")}
          emptyStateHeadingAs="h4"
        />
      </Block>
      <Block title={t("audit.reports.assurance.credentials")} headingId="audit-report-assurance-credentials">
        <Facts
          facts={[
            { label: t("audit.reports.assurance.expiring", { days: credentials.expiring_within_days }), value: credentials.expiring },
            { label: t("audit.reports.assurance.expiredActive"), value: credentials.expired_active },
            { label: t("audit.reports.assurance.added"), value: credentials.added },
            { label: t("audit.reports.assurance.renewed"), value: credentials.renewed },
            { label: t("audit.reports.assurance.replaced"), value: credentials.replaced },
            { label: t("audit.reports.assurance.revoked"), value: credentials.revoked },
            { label: t("audit.reports.assurance.failedRenewals"), value: credentials.failed_renewals },
            { label: t("audit.reports.assurance.failedDeliveries"), value: credentials.failed_deliveries },
          ]}
        />
        <DataGrid
          ariaLabel={t("audit.reports.assurance.replacements")}
          rows={credentials.replacements}
          columns={[
            { id: "site", header: t("audit.reports.col.where"), cell: (row) => row.site || "-" },
            { id: "subject", header: t("audit.reports.col.subject"), cell: (row) => row.subject },
            { id: "from", header: t("audit.reports.col.from"), cell: (row) => row.from },
            { id: "to", header: t("audit.reports.col.to"), cell: (row) => row.to || "-" },
            { id: "at", header: t("audit.reports.col.when"), cell: (row) => formatDateTime(row.at) },
          ]}
          getRowId={(row) => row.id}
          state={credentials.replacements.length === 0 ? "empty" : "ready"}
          stateTitle={t("audit.reports.assurance.replacementsNone")}
          emptyStateHeadingAs="h4"
        />
        <DataGrid
          ariaLabel={t("audit.reports.assurance.expiringSoonest")}
          rows={credentials.expiring_soonest}
          columns={certificateColumns}
          getRowId={(row) => row.id}
          state={credentials.expiring_soonest.length === 0 ? "empty" : "ready"}
          stateTitle={t("audit.reports.assurance.expiringNone")}
          emptyStateHeadingAs="h4"
        />
        <DataGrid
          ariaLabel={t("audit.reports.assurance.failures")}
          rows={credentials.failures}
          columns={[
            {
              id: "kind",
              header: t("audit.reports.col.kind"),
              cell: (row) => (row.kind === "renewal" ? t("audit.reports.kind.renewal") : t("audit.reports.kind.delivery")),
            },
            { id: "subject", header: t("audit.reports.col.subject"), cell: (row) => row.subject },
            { id: "status", header: t("audit.reports.col.status"), cell: (row) => row.status },
            { id: "at", header: t("audit.reports.col.when"), cell: (row) => formatDateTime(row.at) },
            { id: "reason", header: t("audit.reports.col.reason"), cell: (row) => row.reason || "-" },
          ]}
          getRowId={(row) => `${row.kind}:${row.id}`}
          state={credentials.failures.length === 0 ? "empty" : "ready"}
          stateTitle={t("audit.reports.assurance.failuresNone")}
          emptyStateHeadingAs="h4"
        />
        <p className="text-caption text-muted-foreground">{t("audit.reports.assurance.listCap")}</p>
      </Block>
      <Block title={t("audit.reports.assurance.verification")} headingId="audit-report-assurance-verification">
        <Facts
          facts={[
            { label: t("audit.reports.assurance.independentlyVerified"), value: verification.independently_verified },
            { label: t("audit.reports.assurance.recordedOnly"), value: verification.recorded_only },
            { label: t("audit.reports.assurance.notVerified"), value: verification.not_verified },
            { label: t("audit.reports.assurance.verifiedDeliveries"), value: verification.verified_deliveries },
            { label: t("audit.reports.assurance.endpointsMatching"), value: verification.endpoints_matching },
            { label: t("audit.reports.assurance.endpointsMismatched"), value: verification.endpoints_mismatched },
            { label: t("audit.reports.assurance.endpointsUnreachable"), value: verification.endpoints_unreachable },
          ]}
        />
        {verification.changed_credentials_truncated ? (
          <p role="note" className="text-status-warning">
            {t("audit.reports.assurance.changedTruncated", { count: formatNumber(verification.changed_credentials) })}
          </p>
        ) : null}
        {verification.note ? <p className="text-muted-foreground">{verification.note}</p> : null}
      </Block>
      <Block title={t("audit.reports.assurance.incidents")} headingId="audit-report-assurance-incidents">
        <Facts
          facts={[
            { label: t("audit.reports.assurance.incidentsInPeriod"), value: incidents.in_period },
            { label: t("audit.reports.assurance.incidentsOpened"), value: incidents.opened_in_period },
            { label: t("audit.reports.assurance.incidentsOpen"), value: incidents.open },
          ]}
        />
        <DataGrid
          ariaLabel={t("audit.reports.assurance.incidentTable")}
          rows={incidents.items}
          columns={[
            {
              id: "kind",
              header: t("audit.reports.col.kind"),
              cell: (row) => (row.kind === "issuer_compromise" ? t("audit.reports.kind.issuerCompromise") : t("audit.reports.kind.credentialCompromise")),
            },
            { id: "status", header: t("audit.reports.col.status"), cell: (row) => `${row.status} / ${row.phase}` },
            { id: "opened", header: t("audit.reports.col.opened"), cell: (row) => formatDateTime(row.opened_at) },
            { id: "reason", header: t("audit.reports.col.reason"), cell: (row) => row.reason || "-" },
          ]}
          getRowId={(row) => row.id}
          state={incidents.items.length === 0 ? "empty" : "ready"}
          stateTitle={t("audit.reports.assurance.incidentsNone")}
          emptyStateHeadingAs="h4"
        />
      </Block>
      <Block title={t("audit.reports.assurance.changes")} headingId="audit-report-assurance-changes">
        {changes.comparable ? (
          <TextList items={changes.metrics.map((metric) => metric.sentence)} />
        ) : (
          <p className="text-muted-foreground">{changes.note || t("audit.reports.assurance.notComparable")}</p>
        )}
      </Block>
      <Block title={t("audit.reports.limits")} headingId="audit-report-assurance-limits">
        {report.limits.length > 0 ? <TextList items={report.limits} /> : <p className="text-muted-foreground">{t("audit.reports.limitsNone")}</p>}
      </Block>
    </ResultCard>
  );
}

const exposureKeys: Record<string, MessageKey> = {
  distrusted: "audit.reports.exposure.distrusted",
  weak: "audit.reports.exposure.weak",
  quantum_vulnerable: "audit.reports.exposure.quantumVulnerable",
  out_of_policy: "audit.reports.exposure.outOfPolicy",
  unknown_algorithm: "audit.reports.exposure.unknownAlgorithm",
};

const deadlineKeys: Record<string, MessageKey> = {
  replace_now: "audit.reports.deadline.replaceNow",
  deprecated: "audit.reports.deadline.deprecated",
  upcoming: "audit.reports.deadline.upcoming",
  none: "audit.reports.deadline.none",
};

export function CryptoRiskResult({ report }: { report: CryptoRiskReport }) {
  const { t, formatDateTime, formatNumber } = useTranslation();
  const { summary, changes } = report;
  const columns: Array<DataGridColumn<CryptoRiskItem>> = [
    { id: "priority", header: t("audit.reports.col.priority"), cell: (row) => <Num>{row.priority ?? "-"}</Num> },
    { id: "subject", header: t("audit.reports.col.subject"), cell: (row) => row.subject || row.key },
    { id: "algorithm", header: t("audit.reports.col.algorithm"), cell: (row) => (row.key_bits ? `${row.algorithm} ${row.key_bits}` : row.algorithm) },
    {
      id: "exposures",
      header: t("audit.reports.col.exposures"),
      cell: (row) => row.exposures.map((exposure) => (exposureKeys[exposure] ? t(exposureKeys[exposure]) : exposure)).join(", "),
    },
    {
      id: "deadline",
      header: t("audit.reports.col.deadline"),
      cell: (row) => (deadlineKeys[row.deadline.status] ? t(deadlineKeys[row.deadline.status]) : row.deadline.status),
    },
    { id: "dependents", header: t("audit.reports.col.dependents"), cell: (row) => <Num>{row.dependents.count}</Num> },
    { id: "owners", header: t("audit.reports.col.owner"), cell: (row) => (row.owners.length > 0 ? row.owners.join(", ") : t("audit.reports.noOwner")) },
    {
      id: "plan",
      header: t("audit.reports.col.plan"),
      cell: (row) => (row.plan.actions.length > 0 ? row.plan.recommended || row.plan.actions[0].name : t("audit.reports.noPlan")),
    },
    { id: "why", header: t("audit.reports.col.why"), cell: (row) => row.priority_reason },
  ];
  return (
    <ResultCard
      headingId="audit-report-crypto-heading"
      title={t("audit.reports.crypto.title")}
      period={t("audit.reports.generated", { time: formatDateTime(report.generated_at) })}
    >
      <Facts
        facts={[
          { label: t("audit.reports.crypto.keys"), value: summary.items },
          { label: t("audit.reports.crypto.replaceNow"), value: summary.replace_now },
          { label: t("audit.reports.crypto.distrusted"), value: summary.distrusted },
          { label: t("audit.reports.crypto.weak"), value: summary.weak },
          { label: t("audit.reports.crypto.quantum"), value: summary.quantum_vulnerable },
          { label: t("audit.reports.crypto.unknownAlgorithm"), value: summary.unknown_algorithm },
          { label: t("audit.reports.crypto.deprecated"), value: summary.deprecated },
          { label: t("audit.reports.crypto.upcoming"), value: summary.upcoming },
          { label: t("audit.reports.crypto.withPlan"), value: summary.with_plan },
          { label: t("audit.reports.crypto.withoutPlan"), value: summary.without_plan },
        ]}
      />
      {report.truncated ? (
        <p role="note" className="text-status-warning">
          {t("audit.reports.crypto.truncated", { shown: formatNumber(report.items.length), total: formatNumber(summary.items) })}
        </p>
      ) : null}
      <DataGrid
        ariaLabel={t("audit.reports.crypto.table")}
        rows={report.items}
        columns={columns}
        getRowId={(row) => row.key}
        state={report.items.length === 0 ? "empty" : "ready"}
        stateTitle={t("audit.reports.crypto.none")}
        stateMessage={t("audit.reports.crypto.noneBody")}
        emptyStateHeadingAs="h4"
      />
      <Block title={t("audit.reports.crypto.changes")} headingId="audit-report-crypto-changes">
        {changes.comparable ? (
          <p className="text-muted-foreground">
            {t("audit.reports.crypto.changesBody", {
              added: formatNumber(changes.added.length),
              resolved: formatNumber(changes.resolved.length),
              priority: formatNumber(changes.priority_changed.length),
              deadline: formatNumber(changes.deadline_changed.length),
              plan: formatNumber(changes.plan_changed.length),
            })}
          </p>
        ) : (
          <p className="text-muted-foreground">{changes.note || t("audit.reports.crypto.notComparable")}</p>
        )}
      </Block>
      <Block title={t("audit.reports.limits")} headingId="audit-report-crypto-limits">
        <TextList items={[report.coverage, report.input_limit, report.cnsa_2_0].filter((line): line is string => Boolean(line))} />
      </Block>
    </ResultCard>
  );
}

export function EvidenceResult({ report }: { report: EvidenceReport }) {
  const { t, formatDateTime, formatNumber } = useTranslation();
  const state = Object.entries(report.current_state);
  return (
    <ResultCard
      headingId="audit-report-evidence-heading"
      title={report.title}
      period={t("audit.reports.period", { from: formatDateTime(report.window_from), through: formatDateTime(report.window_through) })}
    >
      <Block title={t("audit.reports.evidence.sections")} headingId="audit-report-evidence-sections">
        <DataGrid
          ariaLabel={t("audit.reports.evidence.table")}
          rows={report.sections}
          columns={[
            { id: "name", header: t("audit.reports.col.section"), cell: (row) => row.name },
            { id: "events", header: t("audit.reports.col.events"), cell: (row) => <Num>{formatNumber(row.events)}</Num> },
            {
              id: "types",
              header: t("audit.reports.col.types"),
              cell: (row) => (row.by_type.length > 0 ? row.by_type.map((entry) => `${entry.type} ${formatNumber(entry.count)}`).join(", ") : "-"),
            },
            {
              id: "outcomes",
              header: t("audit.reports.col.outcomes"),
              cell: (row) => {
                const entries = Object.entries(row.outcomes);
                return entries.length > 0 ? entries.map(([outcome, count]) => `${outcome} ${formatNumber(Number(count))}`).join(", ") : "-";
              },
            },
            {
              id: "subjects",
              header: t("audit.reports.col.subjects"),
              cell: (row) => (
                <span>
                  <Num>{formatNumber(row.subject_ids.length)}</Num>
                  {row.truncated ? <span className="ms-1">{t("audit.reports.evidence.sectionTruncated")}</span> : null}
                </span>
              ),
            },
          ]}
          getRowId={(row) => row.name}
          state={report.sections.length === 0 ? "empty" : "ready"}
          stateTitle={t("audit.reports.evidence.noSections")}
          emptyStateHeadingAs="h4"
        />
        {report.sections.some((section) => section.truncated) ? (
          <p role="note" className="text-status-warning">
            {t("audit.reports.evidence.truncated")}
          </p>
        ) : null}
      </Block>
      <Block title={t("audit.reports.evidence.currentState")} headingId="audit-report-evidence-state">
        {state.length > 0 ? (
          <Facts facts={state.map(([label, value]) => ({ label, value: typeof value === "number" ? value : String(value) }))} />
        ) : (
          <p className="text-muted-foreground">{t("audit.reports.evidence.noState")}</p>
        )}
      </Block>
      <Block title={t("audit.reports.evidence.scope")} headingId="audit-report-evidence-scope">
        <p className="text-muted-foreground">{t("audit.reports.evidence.scopeBody", { count: formatNumber(report.scope.length) })}</p>
        <details>
          <summary className="cursor-pointer font-medium">{t("audit.reports.evidence.scopeList")}</summary>
          <TextList items={report.scope} />
        </details>
      </Block>
      <Block title={t("audit.reports.evidence.unobserved")} headingId="audit-report-evidence-unobserved">
        {report.unobserved.length > 0 ? <TextList items={report.unobserved} /> : <p className="text-muted-foreground">{t("audit.reports.limitsNone")}</p>}
      </Block>
    </ResultCard>
  );
}
