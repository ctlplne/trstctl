import { useState } from "react";
import { Can } from "@/components/rbac";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Agent } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { newIdempotencyKey } from "@/lib/apiTransport";

type HeldJob = NonNullable<Agent["held_jobs"]>[number];

const kindKeys: Record<string, string> = {
  "connector.deploy": "agents.held.kind.deploy",
  "connector.rollback": "agents.held.kind.rollback",
  "endpoint.renew": "agents.held.kind.renew",
  "endpoint.contain": "agents.held.kind.contain",
  "endpoint.purge": "agents.held.kind.purge",
  "endpoint.verify": "agents.held.kind.verify",
  "discovery.run": "agents.held.kind.discovery",
};

/** The jobs an agent holds and has not reported. A job whose lease ended, or whose agent left,
 * can be ended by a person with a reason; the job is then not offered again. */
export function AgentHeldJobs({ agent, onChanged }: { agent: Agent; onChanged: () => void }) {
  const { t, formatDateTime } = useTranslation();
  const [ending, setEnding] = useState<HeldJob | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const jobs = agent.held_jobs ?? [];
  if (jobs.length === 0 && !notice) return null;

  async function end() {
    if (!ending) return;
    setBusy(true);
    setError(null);
    try {
      const result = await api.endAgentJob(agent.id, ending.job_id, { reason: reason.trim() }, newIdempotencyKey());
      setNotice(result.detail);
      setEnding(null);
      setReason("");
      onChanged();
    } catch (err) {
      setError(apiProblemMessage(err, t("agents.held.endFailed")));
    } finally {
      setBusy(false);
    }
  }

  const what = (job: HeldJob) => (kindKeys[job.kind] ? t(kindKeys[job.kind] as "agents.held.kind.deploy") : job.kind);

  return (
    <section aria-labelledby={`held-jobs-${agent.id}`} className="mt-3 rounded-control border border-border bg-muted/20 p-3 text-sm">
      <h4 id={`held-jobs-${agent.id}`} className="font-semibold">
        {t("agents.held.heading", { count: jobs.length })}
      </h4>
      {notice && (
        <p role="status" className="mt-1 text-status-success">
          {notice}
        </p>
      )}
      <ul className="mt-2 grid gap-2">
        {jobs.map((job) => (
          <li key={job.job_id} className="grid gap-1">
            <p>
              <span className="font-medium">{what(job)}</span>
              {job.identity ? <span> {t("agents.held.for", { name: job.identity })}</span> : null}
              {job.identity_hidden ? <span> {t("agents.held.forHidden")}</span> : null}
            </p>
            <p className="text-xs text-muted-foreground">
              {t("agents.held.since", { at: formatDateTime(job.held_since) })}{" "}
              {job.lease_ends_at ? t(job.can_end ? "agents.held.leaseEnded" : "agents.held.leaseEnds", { at: formatDateTime(job.lease_ends_at) }) : null}
            </p>
            {job.can_end ? (
              <Can permission="agents:write">
                <div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setEnding(job);
                      setError(null);
                    }}
                  >
                    {t("agents.held.end")}
                  </Button>
                </div>
              </Can>
            ) : (
              <p className="text-xs text-muted-foreground">{t("agents.held.stillRunning")}</p>
            )}
          </li>
        ))}
      </ul>
      {ending && (
        <Dialog
          open
          role="alertdialog"
          onClose={() => setEnding(null)}
          titleId="end-job-title"
          descriptionId="end-job-desc"
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative w-full max-w-lg rounded-panel border border-destructive/40 bg-card p-4 text-sm shadow-elevation2"
        >
          <h2 id="end-job-title" className="text-title font-semibold text-destructive">
            {t("agents.held.endTitle", { what: what(ending), agent: agent.name })}
          </h2>
          <p id="end-job-desc" className="mt-1 text-muted-foreground">
            {t("agents.held.endWarning")}
          </p>
          <label className="mt-3 grid gap-1 font-medium" htmlFor="end-job-reason">
            {t("agents.held.reason")}
            <Textarea id="end-job-reason" value={reason} onChange={(event) => setReason(event.target.value)} className="min-h-20 font-normal" />
          </label>
          {error && (
            <p role="alert" className="mt-2 font-medium text-risk-critical">
              {error}
            </p>
          )}
          <div className="mt-3 flex gap-2">
            <Button type="button" size="sm" variant="destructive" loading={busy} disabled={reason.trim() === ""} onClick={() => void end()}>
              {t("agents.held.endConfirm")}
            </Button>
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => setEnding(null)}>
              {t("closeSites.cancel")}
            </Button>
          </div>
        </Dialog>
      )}
    </section>
  );
}
