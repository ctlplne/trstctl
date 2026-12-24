import { SectionCard, DashboardGrid } from "@/components/dashboard";
import { StatTile } from "@/components/charts";
import type { DiscoveryFinding, DiscoverySource } from "@/lib/api";
import type { DiscoveryFindingTotals } from "@/lib/api-types.gen";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";

function kindCounts(findings: DiscoveryFinding[]): Array<[string, number]> {
  const map = new Map<string, number>();
  for (const finding of findings) map.set(finding.kind, (map.get(finding.kind) ?? 0) + 1);
  return [...map.entries()].sort((a, b) => b[1] - a[1]);
}

// The server's totals cover every finding; without them the figures count the
// rows the page has loaded.
export function DiscoveryHero({ findings, totals }: { findings: DiscoveryFinding[]; totals?: DiscoveryFindingTotals }) {
  const { t } = useTranslation();
  const unmanaged = findings.filter((finding) => !finding.removed_at && (finding.triage_status ?? "unmanaged") === "unmanaged");
  const kinds = totals?.kinds ?? kindCounts(unmanaged).length;
  const highRisk = totals?.high_risk ?? unmanaged.filter((finding) => (finding.risk_score ?? 0) >= 70).length;
  return (
    <SectionCard title={t("discovery.attention.title")} description={t("discovery.attention.description")}>
      <DashboardGrid>
        <StatTile label={t("discovery.attention.unmanaged")} value={totals?.unmanaged ?? unmanaged.length} />
        <StatTile label={t("discovery.attention.highRisk")} value={highRisk} tone={highRisk ? "high" : undefined} />
        <StatTile label={t("discovery.attention.types")} value={kinds} />
      </DashboardGrid>
    </SectionCard>
  );
}

// C5: certificate transparency used to share this tile with drift detection —
// one number labeled "CT-log & drift findings", which is not a capability, it
// is a footnote. CT monitoring now has its own surface (CTMonitoringPanel) and
// this counts drift alone, so neither number is diluted by the other.
export function DriftPanel({ findings, sources, totals }: { findings: DiscoveryFinding[]; sources: DiscoverySource[]; totals?: DiscoveryFindingTotals }) {
  const driftSourceIds = new Set(sources.filter((source) => source.kind === "drift").map((source) => source.id));
  const drift = totals?.drift ?? findings.filter((finding) => driftSourceIds.has(finding.source_id)).length;
  return (
    <SectionCard title={translateNow("source.configuration.drift.9e0db44c38")} description="credentials that no longer match the state trstctl declared">
      <DashboardGrid>
        <StatTile label="Drift findings" value={drift} tone={drift ? "warning" : undefined} />
      </DashboardGrid>
    </SectionCard>
  );
}

export { CTMonitoringPanel } from "./CTMonitoringPanel";
