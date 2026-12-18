import { StatusBadge } from "@/components/StatusBadge";
import { translateNow } from "@/i18n/I18nProvider";
import { useMemo } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { api, ApiError, type DiscoveryFinding, type DiscoveryMonitoring, type Identity, type Owner } from "@/lib/api";
import { useApiQuery, useQueryClient } from "@/lib/query";

// The picker is a first page. Resolve only linked identities missing from it,
// with bounded concurrency and no requests based on scanner-supplied metadata.
async function linkedIdentities(ids: string[], signal: AbortSignal): Promise<Identity[]> {
  const found: Identity[] = [];
  let next = 0;
  async function read() {
    while (next < ids.length) {
      signal.throwIfAborted();
      const id = ids[next++];
      try {
        const identity = await api.getIdentity(id);
        if (identity.id === id) found.push(identity);
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) continue;
        next = ids.length;
        throw err;
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(3, ids.length) }, read));
  return found;
}

const noIdentities: Identity[] = [];
const noOwners: Owner[] = [];

export function useFindingDirectory(findings: DiscoveryFinding[], active: boolean) {
  const { user } = useAuth();
  const client = useQueryClient();
  const scope = [user?.tenant_id, user?.subject, user?.permissions];
  const canReadIdentities = active && hasPermission(user, "identities:read");
  const canReadOwners = active && hasPermission(user, "owners:read") && canReadIdentities;
  const identitiesKey = ["identities", "discovery", ...scope];
  const ownerKey = ["owners", "discovery", ...scope];
  const initial = useApiQuery(identitiesKey, () => api.identities(), { enabled: canReadIdentities, retry: false });
  const directory = useApiQuery(ownerKey, ({ signal }) => api.owners({ signal }), { enabled: canReadOwners, retry: false });
  const first = canReadIdentities && !initial.error && initial.data ? initial.data : noIdentities;
  const missing = useMemo(() => {
    const ids = new Set(first.map((item) => item.id));
    const linked = new Set<string>();
    for (const finding of findings) {
      const id = finding.managed_identity_id;
      if (id && !ids.has(id)) linked.add(id);
    }
    return [...linked].sort();
  }, [first, findings]);
  const extra = useApiQuery([...identitiesKey, missing], ({ signal }) => linkedIdentities(missing, signal), {
    enabled: canReadIdentities && !!initial.data && !initial.error && missing.length > 0,
    gcTime: 0,
    retry: false,
  });
  const additional = canReadIdentities && initial.data && !initial.error && !extra.error && extra.data ? extra.data : noIdentities;
  const identities = useMemo(() => [...first, ...additional], [first, additional]);
  const owners = canReadOwners && !directory.error && directory.data ? directory.data : noOwners;
  const byIdentity = useMemo(() => new Map(identities.map((item) => [item.id, item])), [identities]);
  const byOwner = useMemo(() => new Map(owners.map((item) => [item.id, item])), [owners]);
  const linkedOwner = useMemo(() => {
    const names = new Map<string, string>();
    for (const identity of identities) {
      const owner = byOwner.get(identity.owner_id);
      if (owner) names.set(identity.id, owner.name);
    }
    return names;
  }, [identities, byOwner]);
  function remember(created: Identity) {
    client.setQueryData<Identity[]>(identitiesKey, (current) => [created, ...(current ?? []).filter((item) => item.id !== created.id)]);
  }
  return {
    identities,
    owners,
    linkedOwner,
    byIdentity,
    byOwner,
    remember,
    error: !!(initial.error || directory.error || extra.error),
    refresh: () => Promise.all([client.invalidateQueries({ queryKey: identitiesKey }), client.invalidateQueries({ queryKey: ownerKey })]),
  };
}

type DiscoveryMonitoringSource = DiscoveryMonitoring["sources"][number];

// S-C15 (extracted per R-09 before editing the Discovery monolith): the
// sources table listed name/kind/targets/updated, so answering "did this
// source actually run, and did it find anything" meant leaving for the Runs
// tab and matching ids by eye. The served monitoring read model already joins
// every source to its last run, its finding counts, and its schedule — this
// folds that answer back into the row.

export type SourceActivity = {
  /** Current server-owned execution readiness; undefined means an older server. */
  executionReady?: boolean;
  connectionOrigin: string;
  blockedReasons: string[];
  lastRunStatus: string;
  lastRunAt: string;
  lastRunError: string;
  openFindings: number;
  findings: number;
  failedRuns: number;
  scheduled: boolean;
  /** Drift: the source is scheduled, has run before, and its most recent run failed. */
  drifting: boolean;
  /** Never ran: a configured source that has produced no run at all. */
  neverRan: boolean;
};

export function sourceActivityByID(monitoring: DiscoveryMonitoringSource[]): Map<string, SourceActivity> {
  const out = new Map<string, SourceActivity>();
  for (const row of monitoring) {
    const lastRunStatus = row.last_run_status ?? "";
    const neverRan = (row.run_count ?? 0) === 0;
    out.set(row.source_id, {
      executionReady: row.execution_ready,
      connectionOrigin: row.connection_origin ?? "",
      blockedReasons: row.blocked_reasons ?? [],
      lastRunStatus,
      lastRunAt: row.last_run_completed_at ?? row.last_discovery_at ?? "",
      lastRunError: row.last_run_error ?? "",
      openFindings: row.open_finding_count ?? 0,
      findings: row.finding_count ?? 0,
      failedRuns: row.failed_run_count ?? 0,
      scheduled: Boolean(row.scheduled),
      drifting: Boolean(row.scheduled) && !neverRan && lastRunStatus.toLowerCase() === "failed",
      neverRan,
    });
  }
  return out;
}

export function SourceActivityCell({ activity, formatDateTime }: { activity?: SourceActivity; formatDateTime: (value: string) => string }) {
  if (!activity) return <span className="text-caption text-muted-foreground">{translateNow("discovery.sourceActivity.noMonitoring")}</span>;
  if (activity.neverRan) {
    return <StatusBadge vocabulary="lifecycle" value="never_run" label={translateNow("discovery.sourceActivity.neverRan")} tone="warning" />;
  }
  return (
    <div className="grid gap-1">
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge vocabulary="lifecycle" value={activity.lastRunStatus || "unknown"} />
        {activity.lastRunAt ? <span className="text-caption text-muted-foreground">{formatDateTime(activity.lastRunAt)}</span> : null}
        {activity.drifting ? <StatusBadge vocabulary="risk" value="drift" label={translateNow("discovery.sourceActivity.drift")} tone="critical" /> : null}
      </div>
      {activity.lastRunError ? <span className="text-caption text-status-critical">{activity.lastRunError}</span> : null}
    </div>
  );
}

export function SourceFindingsCell({ activity }: { activity?: SourceActivity }) {
  if (!activity) return <span className="text-caption text-muted-foreground">—</span>;
  return (
    <span className="text-sm">
      {translateNow("discovery.sourceActivity.findings", { open: String(activity.openFindings), total: String(activity.findings) })}
    </span>
  );
}
