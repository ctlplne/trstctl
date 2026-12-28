import { useState, type FormEvent, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { PageHeader } from "@/components/PageHeader";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { who } from "@/lib/people";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { api } from "@/lib/api";
import type { CAAuthority, EvidenceReport, FleetReissuancePreview, FleetReissuanceRequest, FleetReissuanceRun } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery } from "@/lib/query";

type Site = NonNullable<FleetReissuancePreview["sites"]>[number];
type RunSite = NonNullable<FleetReissuanceRun["sites"]>[number];
type Wave = NonNullable<FleetReissuanceRequest["cohorts"]>[number];

const stateMessages: Record<RunSite["state"], MessageKey> = {
  waiting: "compromise.state.waiting",
  moving: "compromise.state.moving",
  moved: "compromise.state.moved",
  failed: "compromise.state.failed",
  going_back: "compromise.state.goingBack",
  taken_back: "compromise.state.takenBack",
  rolled_back: "compromise.state.rolledBack",
  replaced_revoked: "compromise.state.revoked",
};

const anchorMessages: Record<NonNullable<FleetReissuanceRun["anchors"]>[number]["state"], MessageKey> = {
  can_remove: "compromise.anchorState.canRemove",
  blocked: "compromise.anchorState.blocked",
  removing: "compromise.anchorState.removing",
  removed: "compromise.anchorState.removed",
  failed: "compromise.anchorState.failed",
  by_hand: "compromise.anchorState.byHand",
};

/** The day of one compromised CA of the organization's own hierarchy, step by step. */
export function CACompromise() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const caID = params.get("ca") ?? "";
  const authorities = useApiQuery(["compromise-authorities"], ({ signal }) => api.caAuthorities({ signal }), { retry: false });
  const runs = useApiQuery(["compromise-runs", caID], () => api.fleetReissuanceRuns({ issuerId: caID, limit: 1 }), {
    retry: false,
    enabled: Boolean(caID),
  });
  const items = authorities.data?.items ?? [];
  const ca = items.find((item) => item.id === caID);
  // "new" plans the next run for what an earlier run left.
  const asked = params.get("run");
  const runID = asked === "new" ? "" : (asked ?? runs.data?.items?.[0]?.id ?? "");

  let body: ReactNode;
  if (authorities.loading || (caID && runs.loading)) body = <LoadingState>{t("compromise.loading")}</LoadingState>;
  else if (authorities.error) body = <ErrorState title={t("compromise.loadFailed")}>{authorities.error}</ErrorState>;
  else if (!ca)
    body = (
      <p className="text-sm">
        {t("compromise.chooseCA")}{" "}
        <Link className="text-link underline" to="/ca-hierarchy">
          {t("compromise.openCAs")}
        </Link>
      </p>
    );
  else if (runID) body = <Run ca={ca} runID={runID} onNext={() => setParams({ ca: ca.id, run: "new" })} />;
  else body = <Plan ca={ca} authorities={items} onStarted={(id) => setParams({ ca: ca.id, run: id })} />;

  return (
    <div className="grid gap-4">
      <PageHeader title={ca ? t("compromise.titleFor", { name: ca.common_name }) : t("compromise.title")} description={t("compromise.description")} />
      {body}
    </div>
  );
}

function Step({ number, title, children }: { number: number; title: string; children: ReactNode }) {
  return (
    <section className="grid gap-2 rounded-control border border-border p-3 text-sm" aria-labelledby={`compromise-step-${number}`}>
      <h2 id={`compromise-step-${number}`} className="font-medium">
        {number}. {title}
      </h2>
      {children}
    </section>
  );
}

function Plan({ ca, authorities, onStarted }: { ca: CAAuthority; authorities: CAAuthority[]; onStarted: (id: string) => void }) {
  const { t } = useTranslation();
  const canWrite = useCan("incidents:write");
  const [replacement, setReplacement] = useState("");
  const [reason, setReason] = useState("");
  const [groupBy, setGroupBy] = useState<"host" | "owner">("host");
  const [confirm, setConfirm] = useState(true);
  const [anchorPath, setAnchorPath] = useState("");
  const [untrustedReason, setUntrustedReason] = useState("");
  const [names, setNames] = useState<Record<string, string>>({});
  const [preview, setPreview] = useState<FleetReissuancePreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const choices = authorities.filter((item) => item.id !== ca.id && item.parent_id !== ca.id && item.status === "active");
  const request = (cohorts?: Wave[]): FleetReissuanceRequest => ({
    issuer_id: ca.id,
    replacement_authority_id: replacement,
    mode: "live",
    reason: reason.trim(),
    group_by: groupBy,
    confirm_groups: confirm,
    trust_anchor_path: anchorPath.trim() || undefined,
    accept_untrusted_hosts_reason: untrustedReason.trim() || undefined,
    cohorts,
  });
  // Any change makes the plan stale: the groups on screen are what the start moves.
  const changed = <T,>(set: (value: T) => void) => {
    return (value: T) => {
      setPreview(null);
      setNames({});
      set(value);
    };
  };

  async function review(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      setPreview(await api.previewFleetReissuance(request()));
      setNames({});
    } catch (failure) {
      setError(apiProblemMessage(failure, t("compromise.failed")));
    } finally {
      setBusy(false);
    }
  }

  const proposed = new Map<string, string>();
  for (const wave of preview?.cohorts ?? []) for (const member of wave.members) proposed.set(member.identity_id, wave.id);
  const groupOf = (site: Site) => names[site.identity_id] ?? proposed.get(site.identity_id) ?? "";
  // Groups move in the order in which their names first appear, the first group first.
  const waves: Wave[] = [];
  const order = [...(preview?.sites ?? [])].sort((a, b) => Number(groupOf(b) === "first") - Number(groupOf(a) === "first"));
  for (const site of order) {
    const name = groupOf(site).trim();
    if (!name || !site.movable) continue;
    let wave = waves.find((item) => item.id === name);
    if (!wave) {
      wave = { id: name, ordinal: waves.length + 1, confirm: confirm && waves.length > 0, members: [] };
      waves.push(wave);
    }
    wave.members.push({ identity_id: site.identity_id, agent_id: site.agent_id ?? "", trust_anchor_path: anchorPath.trim() });
  }

  // Every list in an answer is a first part; the counts beside it are complete.
  async function more() {
    if (!preview) return;
    setBusy(true);
    setError("");
    try {
      const next = await api.previewFleetReissuance({
        ...request(),
        sites_after: preview.next_sites_after,
        unmovable_after: preview.next_unmovable_after,
        trusting_after: preview.next_trusting_after,
      });
      setPreview({
        ...preview,
        sites: [...(preview.sites ?? []), ...(preview.next_sites_after ? (next.sites ?? []) : [])],
        unmovable_certificates: [...(preview.unmovable_certificates ?? []), ...(preview.next_unmovable_after ? (next.unmovable_certificates ?? []) : [])],
        trusting_hosts: [...(preview.trusting_hosts ?? []), ...(preview.next_trusting_after ? (next.trusting_hosts ?? []) : [])],
        next_sites_after: next.next_sites_after,
        next_unmovable_after: next.next_unmovable_after,
        next_trusting_after: next.next_trusting_after,
      });
    } catch (failure) {
      setError(apiProblemMessage(failure, t("compromise.failed")));
    } finally {
      setBusy(false);
    }
  }
  const untrusted = (preview?.host_trust ?? []).filter((host) => !host.holds_new_root);
  const chosen = waves.reduce((sum, wave) => sum + wave.members.length, 0);
  const perRun = preview?.sites_per_run ?? 100;

  async function start() {
    setBusy(true);
    setError("");
    try {
      onStarted((await api.startFleetReissuance(request(waves))).id);
    } catch (failure) {
      setError(apiProblemMessage(failure, t("compromise.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Step number={1} title={t("compromise.declare")}>
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={(event) => void review(event)}>
          <Field label={t("compromise.newCA")} required>
            {(control) => (
              <Select {...control} required value={replacement} onChange={(event) => changed(setReplacement)(event.target.value)}>
                <option value="">{t("compromise.choose")}</option>
                {choices.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.common_name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("compromise.reason")} required>
            {(control) => <Input {...control} required maxLength={200} value={reason} onChange={(event) => setReason(event.target.value)} />}
          </Field>
          <Field label={t("compromise.groupBy")}>
            {(control) => (
              <Select {...control} value={groupBy} onChange={(event) => changed(setGroupBy)(event.target.value as "host" | "owner")}>
                <option value="host">{t("compromise.byHost")}</option>
                <option value="owner">{t("compromise.byOwner")}</option>
              </Select>
            )}
          </Field>
          <Field label={t("compromise.anchorPath")} description={t("compromise.anchorPathHelp")}>
            {(control) => <Input {...control} value={anchorPath} onChange={(event) => changed(setAnchorPath)(event.target.value)} />}
          </Field>
          <label className="flex items-center gap-2 sm:col-span-2">
            <Checkbox checked={confirm} onChange={(event) => changed(setConfirm)(event.target.checked)} />
            {t("compromise.confirmGroups")}
          </label>
          {(untrusted.length > 0 || untrustedReason) && (
            <Field label={t("compromise.untrustedReason")} description={t("compromise.untrustedReasonHelp")}>
              {(control) => (
                <Input {...control} maxLength={200} value={untrustedReason} onChange={(event) => changed(setUntrustedReason)(event.target.value)} />
              )}
            </Field>
          )}
          <div>
            <Button type="submit" disabled={busy || !canWrite || !replacement || !reason.trim()}>
              {t("compromise.look")}
            </Button>
            {!canWrite && <p className="text-muted-foreground">{t("compromise.needsAccess")}</p>}
          </div>
        </form>
      </Step>
      {error && <ErrorState title={t("compromise.failed")}>{error}</ErrorState>}
      {preview && (
        <>
          <Step number={2} title={t("compromise.affects")}>
            {preview.blockers.map((blocker) => (
              <p key={blocker} className="text-status-warning">
                {blocker}
              </p>
            ))}
            <p>{t("compromise.below", { names: preview.authorities_below?.map((item) => item.name).join(", ") || t("compromise.none") })}</p>
            <p>{t("compromise.trusting", { names: preview.trusting_hosts?.join(", ") || t("compromise.none") })}</p>
            {Boolean(preview.host_trust?.length) && (
              <>
                <h3 className="font-medium">{t("compromise.newTrust")}</h3>
                <ul className="grid gap-1">
                  {preview.host_trust?.map((host) => (
                    <li key={host.agent_id} className="grid gap-1 wrap-anywhere">
                      <p className={host.holds_new_root ? undefined : "text-status-warning"}>
                        {t(host.holds_new_root ? "compromise.newTrustHeld" : "compromise.newTrustMissing", {
                          host: host.host_name,
                          path: host.path ?? "",
                        })}
                      </p>
                      {host.command && <code className="font-mono text-xs">{host.command}</code>}
                    </li>
                  ))}
                </ul>
                {untrusted.length > 0 && preview.new_root_pem && (
                  <details>
                    <summary>{t("compromise.newRoot")}</summary>
                    <pre className="overflow-x-auto font-mono text-xs">{preview.new_root_pem}</pre>
                  </details>
                )}
              </>
            )}
            <p>{t("compromise.sites", { count: preview.counts?.sites ?? 0 })}</p>
            <p>
              {t("compromise.counts", {
                certificates: preview.counts?.certificates ?? 0,
                hosts: preview.counts?.hosts ?? 0,
                unmovable: preview.counts?.unmovable_certificates ?? 0,
              })}
            </p>
            <ul className="grid gap-2">
              {(preview.sites ?? []).map((site) => (
                <li key={site.identity_id} className="grid gap-1 rounded-control border border-border p-2 wrap-anywhere">
                  <strong>{site.name}</strong>
                  <p>{t("compromise.sitePlace", { service: site.service, host: site.host_name ?? "-", owner: site.owner_name || "-" })}</p>
                  <p className="text-muted-foreground">{t("compromise.siteCertificate", { ca: site.ca_name, serial: site.serial })}</p>
                  {site.movable ? (
                    <Field label={t("compromise.group", { name: site.name })}>
                      {(control) => (
                        <Input {...control} value={groupOf(site)} onChange={(event) => setNames({ ...names, [site.identity_id]: event.target.value })} />
                      )}
                    </Field>
                  ) : (
                    <p className="text-status-warning">{site.reason}</p>
                  )}
                </li>
              ))}
            </ul>
            {Boolean(preview.unmovable_certificates?.length) && (
              <>
                <h3 className="font-medium">{t("compromise.unmovable")}</h3>
                <ul className="grid gap-1">
                  {preview.unmovable_certificates?.map((item) => (
                    <li key={item.certificate_id} className="wrap-anywhere">
                      <strong>{item.names.join(", ") || item.serial}</strong> {item.where} {item.action}
                    </li>
                  ))}
                </ul>
              </>
            )}
            {(preview.next_sites_after || preview.next_unmovable_after || preview.next_trusting_after) && (
              <div>
                <Button type="button" variant="outline" disabled={busy} onClick={() => void more()}>
                  {t("compromise.more")}
                </Button>
              </div>
            )}
          </Step>
          <Step number={3} title={t("compromise.move")}>
            <p>{t("compromise.groupsHelp")}</p>
            {(preview.counts?.movable_sites ?? 0) > perRun && <p>{t("compromise.perRun", { count: perRun, left: preview.sites_left_for_later_runs ?? 0 })}</p>}
            {chosen > perRun && <p className="text-status-warning">{t("compromise.tooMany", { count: perRun })}</p>}
            <ol className="grid gap-1">
              {waves.map((wave) => (
                <li key={wave.id}>
                  {t("compromise.groupLine", { name: wave.id, count: wave.members.length })} {wave.confirm ? t("compromise.waits") : ""}
                </li>
              ))}
            </ol>
            <div>
              <Button type="button" disabled={busy || !canWrite || !preview.ready || waves.length === 0 || chosen > perRun} onClick={() => void start()}>
                {t("compromise.start", { count: waves[0]?.members.length ?? 0 })}
              </Button>
            </div>
          </Step>
        </>
      )}
    </>
  );
}

// The download says what the signed incident report says: how long each site was exposed,
// every decision with who made it, the incidents, and where each service of the run stands.
function reportCSV(run: FleetReissuanceRun, evidence: EvidenceReport): string {
  const cell = (value?: string | number | null) =>
    `"${String(value ?? "")
      .replace(/"/g, '""')
      .replace(/^([=+\-@])/, "'$1")}"`;
  const rows: string[] = [];
  const table = (header: string[], lines: (string | number | null | undefined)[][]) => {
    if (rows.length) rows.push("");
    rows.push(header.join(","), ...lines.map((line) => line.map(cell).join(",")));
  };
  table(
    ["site", "destination", "address", "vantage", "declared_at", "stopped_at", "exposed_seconds"],
    (evidence.exposure ?? []).map((row) => [row.site, row.destination, row.address, row.vantage, row.declared_at, row.stopped_at, row.exposed_seconds]),
  );
  table(
    ["decided_at", "person", "decision", "about"],
    (evidence.decisions ?? []).map((item) => [item.at, who(item.decided_by, item.decided_by_person), item.action, item.subject]),
  );
  table(
    ["incident", "declared_at", "declared_by", "covers"],
    evidence.sections
      .flatMap((section) => section.incidents ?? [])
      .map((item) => [item.title, item.declared_at, item.declared_by, item.covers.map((covered) => covered.name || covered.ref).join("; ")]),
  );
  table(
    ["service", "service_name", "group", "state", "moved_at", "taken_back_at", "replaced_revoked_at"],
    (run.sites ?? []).map((site) => [site.name, site.service, site.group, site.state, site.moved_at, site.taken_back_at, site.revoked_at]),
  );
  return rows.join("\n") + "\n";
}

// The report reaches back before the run for what was declared first, within the 92 days that
// one report covers.
function reportFrom(run: FleetReissuanceRun): string {
  const day = 24 * 60 * 60 * 1000;
  const started = Date.parse(run.created_at ?? "") || Date.now();
  return new Date(Math.max(started - 30 * day, Date.now() - 91 * day)).toISOString();
}

function Run({ ca, runID, onNext }: { ca: CAAuthority; runID: string; onNext: () => void }) {
  const { t, formatDate } = useTranslation();
  const canWrite = useCan("incidents:write");
  // The page follows the run itself. What the CA signed and where it is trusted is read
  // when the page opens, when a group finishes and on request: that read verifies every
  // certificate.
  const query = useApiQuery(["compromise-run", runID], () => api.followFleetReissuanceRun(runID), { retry: false, live: { intervalMs: 3000 } });
  const followed = query.data;
  const groupsDone = [...new Set((followed?.sites ?? []).map((site) => site.group))].filter((group) =>
    (followed?.sites ?? []).every((site) => site.group !== group || !["waiting", "moving", "going_back"].includes(site.state)),
  ).length;
  const estate = useApiQuery(["compromise-estate", runID, followed?.status, groupsDone], () => api.getFleetReissuanceRun(runID), {
    retry: false,
    enabled: Boolean(followed),
  });
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sureRevoke, setSureRevoke] = useState(false);

  if (query.loading) return <LoadingState>{t("compromise.loading")}</LoadingState>;
  if (!query.data) return <ErrorState title={t("compromise.loadFailed")}>{query.error}</ErrorState>;
  const run = query.data;
  const sites = run.sites ?? [];
  const groups = [...new Set(sites.map((site) => site.group))];
  const movedCount = sites.filter((site) => site.state === "moved" || site.state === "replaced_revoked").length;
  const note = reason.trim();
  const left = estate.data?.graph_enumeration_live_identities ?? 0;
  const anchors = estate.data?.anchors ?? [];
  const removable = anchors.filter((file) => file.state === "can_remove" || file.state === "failed");

  async function act(step: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await step();
      setSureRevoke(false);
      query.refetch();
      estate.refetch();
    } catch (failure) {
      setError(apiProblemMessage(failure, t("compromise.failed")));
    } finally {
      setBusy(false);
    }
  }
  const blocked = busy || !canWrite || !note;

  const download = async () => {
    setBusy(true);
    setError("");
    try {
      const evidence = await api.incidentEvidenceReport(reportFrom(run));
      const url = URL.createObjectURL(new Blob([reportCSV(run, evidence)], { type: "text/csv" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `ca-compromise-${run.id}.csv`;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 0);
    } catch (failure) {
      setError(apiProblemMessage(failure, t("compromise.failed")));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Step number={3} title={t("compromise.move")}>
        <p role="status">{t("compromise.progress", { done: movedCount, total: sites.length })}</p>
        {run.status === "paused" && run.awaiting_confirmation && <p>{t("compromise.awaiting", { name: run.awaiting_confirmation })}</p>}
        {run.status === "paused" && !run.awaiting_confirmation && <p>{t("compromise.paused")}</p>}
        {run.halted_reason && <p className="text-destructive">{run.halted_reason}</p>}
        {["moved", "executed", "rolled_back"].includes(run.status) && left > 0 && (
          <div className="grid gap-1">
            <p>{t("compromise.left", { count: left })}</p>
            <div>
              <Button type="button" variant="outline" onClick={onNext}>
                {t("compromise.next")}
              </Button>
            </div>
          </div>
        )}
        <Field label={t("compromise.note")} description={t("compromise.noteHelp")}>
          {(control) => <Input {...control} maxLength={200} value={reason} onChange={(event) => setReason(event.target.value)} />}
        </Field>
        <div className="flex flex-wrap gap-2">
          {run.status === "running" && (
            <Button type="button" variant="secondary" disabled={blocked} onClick={() => void act(() => api.pauseFleetReissuance(run.id, { reason: note }))}>
              {t("compromise.pause")}
            </Button>
          )}
          {run.status === "paused" && (
            <Button type="button" disabled={blocked} onClick={() => void act(() => api.resumeFleetReissuance(run.id, { reason: note }))}>
              {t("compromise.goOn")}
            </Button>
          )}
          {!run.revocation_started && ["paused", "halted", "moved"].includes(run.status) && (
            <Button type="button" variant="outline" disabled={blocked} onClick={() => void act(() => api.rollbackFleetReissuance(run.id, { reason: note }))}>
              {t("compromise.rollbackAll")}
            </Button>
          )}
        </div>
        {error && <ErrorState title={t("compromise.failed")}>{error}</ErrorState>}
        {groups.map((group) => {
          const members = sites.filter((site) => site.group === group);
          return (
            <div key={group} className="grid gap-1">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-medium">{t("compromise.groupName", { name: group })}</h3>
                {members.some((site) => site.can_take_back) && ["paused", "moved"].includes(run.status) && (
                  <Button
                    type="button"
                    variant="outline"
                    disabled={blocked}
                    onClick={() => void act(() => api.takeBackFleetReissuance(run.id, { group, reason: note }))}
                  >
                    {t("compromise.takeBackGroup", { name: group })}
                  </Button>
                )}
              </div>
              <ul className="grid gap-1">
                {members.map((site) => (
                  <li
                    key={site.identity_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-border p-2 wrap-anywhere"
                  >
                    <span>
                      <strong>{site.name}</strong> {t(stateMessages[site.state])}
                      {site.moved_at ? <> {formatDate(site.moved_at)}</> : null}
                    </span>
                    {site.can_take_back && ["paused", "moved"].includes(run.status) && (
                      <Button
                        type="button"
                        variant="outline"
                        disabled={blocked}
                        onClick={() => void act(() => api.takeBackFleetReissuance(run.id, { identity_ids: [site.identity_id], reason: note }))}
                      >
                        {t("compromise.takeBackSite", { name: site.name })}
                      </Button>
                    )}
                    {site.cannot_take_back && <p className="basis-full text-muted-foreground">{site.cannot_take_back}</p>}
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </Step>
      <Step number={4} title={t("compromise.revokeReplaced")}>
        {run.revocation_started ? (
          <p>{t("compromise.revocationStarted", { count: sites.filter((site) => site.state === "replaced_revoked").length, total: sites.length })}</p>
        ) : (
          <>
            <p>{t("compromise.revokeReplacedHelp")}</p>
            {run.can_revoke_replaced && (
              <>
                <label className="flex items-center gap-2">
                  <Checkbox checked={sureRevoke} onChange={(event) => setSureRevoke(event.target.checked)} />
                  {t("compromise.sureRevoke")}
                </label>
                <div>
                  <Button
                    type="button"
                    disabled={blocked || !sureRevoke}
                    onClick={() => void act(() => api.revokeReplacedFleetReissuance(run.id, { reason: note }))}
                  >
                    {t("compromise.revokeButton", { count: sites.length })}
                  </Button>
                </div>
              </>
            )}
          </>
        )}
      </Step>
      <Step number={5} title={t("compromise.revokeCA")}>
        {ca.status === "revoked" ? (
          <p>{t("compromise.caRevoked")}</p>
        ) : (
          <>
            <p>{t("compromise.revokeCAHelp", { name: ca.common_name })}</p>
            <Link className="text-link underline" to="/ca-hierarchy?tab=lifecycle">
              {t("compromise.openRevoke")}
            </Link>
          </>
        )}
      </Step>
      <Step number={6} title={t("compromise.anchor")}>
        <p>{t("compromise.anchorHelp", { name: ca.common_name })}</p>
        {estate.data && anchors.length === 0 && <p>{t("compromise.anchorNone")}</p>}
        <ul className="grid gap-1">
          {anchors.map((file) => (
            <li key={`${file.agent_id} ${file.path}`} className="grid gap-1 rounded-control border border-border p-2 wrap-anywhere">
              <p>
                <strong>{file.host_name}</strong> {file.path} {t(anchorMessages[file.state])}
              </p>
              {file.detail && <p className="text-muted-foreground">{file.detail}</p>}
              {file.command && <code className="font-mono text-xs">{file.command}</code>}
            </li>
          ))}
        </ul>
        <div className="flex flex-wrap gap-2">
          {removable.length > 0 && ["moved", "executed"].includes(run.status) && (
            <Button type="button" disabled={blocked} onClick={() => void act(() => api.removeFleetReissuanceAnchors(run.id, { reason: note }))}>
              {t("compromise.anchorRemove", { count: removable.length })}
            </Button>
          )}
          <Button type="button" variant="outline" disabled={estate.fetching} onClick={() => estate.refetch()}>
            {t("compromise.anchorRead")}
          </Button>
        </div>
      </Step>
      <Step number={7} title={t("compromise.report")}>
        <p>{t("compromise.reportHelp")}</p>
        <div>
          <Button type="button" variant="outline" disabled={busy} onClick={() => void download()}>
            {t("compromise.download")}
          </Button>
        </div>
      </Step>
    </>
  );
}
