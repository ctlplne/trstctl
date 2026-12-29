import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { useCan } from "@/components/rbac";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { hasPermission } from "@/lib/access";
import type { IncidentRecord } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { incidentRecordsApi } from "@/lib/incidentRecordsApi";
import { useLoad } from "@/lib/useLoad";
import { useRetryKey } from "@/lib/useRetryKey";
import { who } from "@/lib/people";

type Task = IncidentRecord["remaining"][number]["task"];

const taskName: Record<Task, MessageKey> = {
  sites_presenting: "incidents.records.task.sites",
  trust_hosts: "incidents.records.task.trustHosts",
  revocation_lists: "incidents.records.task.lists",
  host_credentials: "incidents.records.task.credentials",
  report: "incidents.records.task.report",
};

function useIncidentRecords(state: "open" | "") {
  const { user, preview } = useAuth();
  const enabled = !preview && hasPermission(user, "incidents:read");
  return useLoad(enabled ? () => incidentRecordsApi.list(state) : null, [state, enabled]);
}

/** One line on Home for each incident that is still open. */
export function OpenIncidentLines() {
  const { t, formatDateTime } = useTranslation();
  const items = useIncidentRecords("open").data?.items ?? [];
  if (items.length === 0) return null;
  return (
    <ul aria-label={t("incidents.records.homeLabel")} className="grid gap-2">
      {items.map((incident) => (
        <li key={incident.id} className="rounded-panel border border-danger bg-background p-3 text-sm">
          <Link className="font-semibold underline" to="/incidents">
            {t("incidents.records.homeLine", { title: incident.title, count: incident.remaining.length })}
          </Link>
          <p className="text-muted-foreground">{t("incidents.records.declaredAt", { time: formatDateTime(incident.declared_at) })}</p>
        </li>
      ))}
    </ul>
  );
}

function RemainingList({ incident }: { incident: IncidentRecord }) {
  const { t } = useTranslation();
  if (incident.remaining.length === 0) return <p>{t("incidents.records.nothingLeft")}</p>;
  return (
    <ul className="grid gap-2">
      {incident.remaining.map((task) => (
        <li key={task.task}>
          <span className="font-medium">
            {t(taskName[task.task])} ({task.count})
          </span>
          {task.task === "report" ? (
            <p>
              <Link className="underline" to="/reporting">
                {t("incidents.records.reportLink")}
              </Link>
            </p>
          ) : (
            <ul className="list-disc pl-5 text-muted-foreground">
              {task.items.map((item) => (
                <li key={`${item.name} ${item.detail ?? ""}`} className="wrap-break-word">
                  {item.detail ? t("incidents.records.itemDetail", { name: item.name, detail: item.detail }) : item.name}
                </li>
              ))}
            </ul>
          )}
        </li>
      ))}
    </ul>
  );
}

function IncidentCard({ incident, onClosed }: { incident: IncidentRecord; onClosed: () => void }) {
  const { t, formatDateTime } = useTranslation();
  const canClose = useCan("incidents:write");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const key = useRetryKey();
  const open = incident.state === "open";

  async function close() {
    setBusy(true);
    setError("");
    try {
      const body = { note: note.trim() };
      await incidentRecordsApi.close(incident.id, body, key.keyFor({ id: incident.id, ...body }));
      key.finish();
      onClosed();
    } catch (err) {
      setError(apiProblemMessage(err, t("incidents.records.closeFailed")));
    } finally {
      setBusy(false);
    }
  }

  const headingId = `incident-record-${incident.id}`;
  return (
    <li className="rounded-panel border border-border bg-background p-3 text-sm">
      <h3 id={headingId} className="font-semibold">
        {incident.title}
      </h3>
      <p className="text-muted-foreground">
        {t("incidents.records.declaredBy", { time: formatDateTime(incident.declared_at), name: who(incident.declared_by, incident.declared_by_person) })}
      </p>
      {incident.covers_count > 0 ? (
        <p className="wrap-break-word">
          {t("incidents.records.covers", { count: incident.covers_count, names: incident.covers.map((item) => item.name || item.ref).join(", ") })}
        </p>
      ) : null}
      {open ? (
        <div className="mt-2 grid gap-2">
          <h4 className="font-medium">{t("incidents.records.stillToDo")}</h4>
          <RemainingList incident={incident} />
          {canClose ? (
            <>
              <Field label={t("incidents.records.note")} description={t("incidents.records.noteHelp")}>
                {(control) => <Textarea {...control} value={note} maxLength={2000} onChange={(event) => setNote(event.target.value)} />}
              </Field>
              <Button type="button" size="sm" className="w-fit" loading={busy} disabled={note.trim() === ""} onClick={() => void close()}>
                {t("incidents.records.close")}
              </Button>
            </>
          ) : null}
          {error ? <ErrorState title={t("incidents.records.closeFailed")}>{error}</ErrorState> : null}
        </div>
      ) : (
        <div className="mt-2">
          <p>
            {t("incidents.records.closedBy", {
              time: formatDateTime(incident.closed_at ?? ""),
              name: who(incident.closed_by, incident.closed_by_person) ?? "",
            })}
          </p>
          <p className="wrap-break-word">{incident.close_note}</p>
          <p className="text-muted-foreground">
            {incident.left_open.length === 0
              ? t("incidents.records.closedClean")
              : t("incidents.records.leftOpen", { list: incident.left_open.map((left) => `${t(taskName[left.task])} (${left.count})`).join(", ") })}
          </p>
        </div>
      )}
    </li>
  );
}

function OpenByHand({ onOpened }: { onOpened: () => void }) {
  const { t } = useTranslation();
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const key = useRetryKey();

  async function open() {
    setBusy(true);
    setError("");
    try {
      const body = { title: title.trim() };
      await incidentRecordsApi.open(body, key.keyFor(body));
      key.finish();
      setTitle("");
      onOpened();
    } catch (err) {
      setError(apiProblemMessage(err, t("incidents.records.openFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-wrap items-end gap-2">
      <Field label={t("incidents.records.openTitle")}>
        {(control) => <Input {...control} value={title} maxLength={500} onChange={(event) => setTitle(event.target.value)} />}
      </Field>
      <Button type="button" variant="outline" loading={busy} disabled={title.trim() === ""} onClick={() => void open()}>
        {t("incidents.records.open")}
      </Button>
      {error ? <ErrorState title={t("incidents.records.openFailed")}>{error}</ErrorState> : null}
    </div>
  );
}

/** Incidents of compromise: the open ones with what is still to do, then the closed ones. */
export function IncidentRecordsPanel() {
  const { t } = useTranslation();
  const canRead = useCan("incidents:read");
  const canWrite = useCan("incidents:write");
  const records = useIncidentRecords("");
  if (!canRead) return null;
  const items = records.data?.items ?? [];
  return (
    <section aria-labelledby="incident-records-heading" className="grid gap-3">
      <h2 id="incident-records-heading" className="text-title font-semibold">
        {t("incidents.records.heading")}
      </h2>
      {records.error ? (
        <ErrorState title={t("incidents.records.loadFailed")}>{apiProblemMessage(records.error, t("incidents.records.loadFailed"))}</ErrorState>
      ) : items.length === 0 ? (
        <p className="text-muted-foreground">{t("incidents.records.none")}</p>
      ) : (
        <ul className="grid gap-3">
          {items.map((incident) => (
            <IncidentCard key={incident.id} incident={incident} onClosed={() => void records.reload()} />
          ))}
        </ul>
      )}
      {canWrite ? <OpenByHand onOpened={() => void records.reload()} /> : null}
    </section>
  );
}
