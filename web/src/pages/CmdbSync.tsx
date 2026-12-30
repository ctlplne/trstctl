// SPDX-License-Identifier: BUSL-1.1
/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table overflow regions need keyboard focus for horizontal scrolling. */

import { Can } from "@/components/rbac";
import { useCallback, useEffect, useId, useState, type ReactNode } from "react";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { ReadAccess } from "@/components/ReadAccess";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { cmdbSyncApi, type CmdbSyncInstance, type CmdbSyncItem, type CmdbSyncPreview, type CmdbSyncSettings } from "../lib/cmdbSyncApi";

function message(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  try {
    const problem = JSON.parse(text) as { detail?: string };
    return problem.detail ?? text;
  } catch {
    return text;
  }
}

/** useAct runs one change at a time and keeps its failure or its result. */
function useAct() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const run = useCallback(async (change: () => Promise<string | void>) => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      setDone((await change()) ?? null);
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, done, run };
}

function Outcome({ error, done }: { error: string | null; done?: string | null }) {
  const { t } = useTranslation();
  return (
    <>
      {error ? <ErrorState title={t("cmdbSync.failed")}>{error}</ErrorState> : null}
      {done ? (
        <p role="status" className="text-sm">
          {done}
        </p>
      ) : null}
    </>
  );
}

function Field({ label, children }: { label: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="grid gap-1 text-sm">
      <label htmlFor={id}>{label}</label>
      {children(id)}
    </div>
  );
}

export function CmdbSync() {
  const { t } = useTranslation();
  return (
    <>
      <PageHeader title={t("nav.item.cmdbSync")} description={t("cmdbSync.description")} />
      <ReadAccess permission="connectors:read">
        <Instances />
      </ReadAccess>
    </>
  );
}

function Instances() {
  const { t } = useTranslation();
  const [instances, setInstances] = useState<CmdbSyncInstance[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    cmdbSyncApi
      .list()
      .then(async (page) => {
        // The waiting count is read for one instance at a time.
        const full = await Promise.all(page.items.map((i) => (i.state === "enabled" ? cmdbSyncApi.get(i.id) : Promise.resolve(i))));
        setInstances(full);
        setError(null);
      })
      .catch((err: unknown) => {
        setInstances(null);
        setError(message(err));
      });
  }, []);
  useEffect(reload, [reload]);
  return (
    <div className="grid gap-6">
      <Outcome error={error} />
      {!instances && !error ? <LoadingState>{t("cmdbSync.loading")}</LoadingState> : null}
      {instances?.length === 0 ? <p className="text-sm text-muted-foreground">{t("cmdbSync.none")}</p> : null}
      {instances?.map((i) => (
        <Instance key={i.id} instance={i} onChange={reload} />
      ))}
      {instances ? (
        <div>
          <Button size="sm" variant="outline" onClick={reload}>
            {t("cmdbSync.reload")}
          </Button>
        </div>
      ) : null}
      <Can permission="connectors:write">{instances ? <Add onDone={reload} /> : null}</Can>
    </div>
  );
}

function Instance({ instance, onChange }: { instance: CmdbSyncInstance; onChange: () => void }) {
  const { locale, timeZone, t } = useTranslation();
  const act = useAct();
  const [preview, setPreview] = useState<CmdbSyncPreview | null>(null);
  const [reason, setReason] = useState("");
  const [password, setPassword] = useState("");
  const [records, setRecords] = useState(false);
  const [removing, setRemoving] = useState(false);
  const s = instance.settings;
  const at = (value?: string) => (value ? formatDateTime(value, { locale, timeZone }) : t("cmdbSync.never"));
  const change = (work: () => Promise<string | void>) =>
    act.run(async () => {
      const done = await work();
      onChange();
      return done;
    });
  const enabled = instance.state === "enabled";
  return (
    <section className="grid gap-3 rounded-md border p-4" aria-label={s.name}>
      <h2 className="text-body font-semibold">{s.name}</h2>
      <p className="break-all text-sm text-muted-foreground">
        {t("cmdbSync.where", {
          url: s.url,
          table: s.class,
          user: s.username ?? "",
        })}
      </p>
      <p role="status" className="text-sm">
        {t(`cmdbSync.state.${instance.state}`)}.{" "}
        {t("cmdbSync.counts", {
          waiting: instance.waiting,
          synced: instance.counts.synced ?? 0,
          conflict: instance.counts.conflict ?? 0,
          duplicate: instance.counts.duplicate ?? 0,
          failed: instance.counts.failed ?? 0,
          missing: instance.counts.missing ?? 0,
        })}{" "}
        {t("cmdbSync.last", {
          success: at(instance.last_success_at),
          checked: at(instance.checked_at),
        })}
      </p>
      {!enabled ? (
        <p role="status" className="text-sm text-status-warning">
          {t("cmdbSync.review")}
        </p>
      ) : null}
      {instance.last_error ? (
        <p className="text-sm text-destructive">
          {instance.paused_until ? t("cmdbSync.paused", { until: at(instance.paused_until) }) : null} {instance.last_error}
        </p>
      ) : null}
      <div className="flex flex-wrap items-end gap-2">
        <Can permission="connectors:write">
          {enabled ? (
            <>
              <Button
                size="sm"
                variant="outline"
                loading={act.busy}
                onClick={() =>
                  void change(async () => {
                    await cmdbSyncApi.sync(instance.id);
                    return t("cmdbSync.syncAsked");
                  })
                }
              >
                {t("cmdbSync.sync")}
              </Button>
              <Button size="sm" variant="outline" onClick={() => void change(async () => (await cmdbSyncApi.disable(instance.id)).stays)}>
                {t("cmdbSync.disable")}
              </Button>
            </>
          ) : (
            <>
              <Can permission="certs:read">
                <Button
                  size="sm"
                  variant="outline"
                  loading={act.busy}
                  onClick={() =>
                    void change(async () => {
                      setPreview(null);
                      setReason("");
                      setPreview(await cmdbSyncApi.preview(instance.id));
                    })
                  }
                >
                  {t("cmdbSync.preview")}
                </Button>
              </Can>
              <Button
                size="sm"
                variant="outline"
                onClick={() => (removing ? void change(async () => void (await cmdbSyncApi.remove(instance.id))) : setRemoving(true))}
              >
                {removing ? t("cmdbSync.confirmRemove", { name: s.name }) : t("cmdbSync.remove")}
              </Button>
            </>
          )}
        </Can>
        <Can permission="certs:read">
          <Button size="sm" variant="outline" aria-expanded={records} onClick={() => setRecords(!records)}>
            {t("cmdbSync.records")}
          </Button>
        </Can>
      </div>
      <Outcome error={act.error} done={act.done} />
      <Can permission="connectors:write">
        <Can permission="certs:read">
          {preview && !enabled ? (
            <div className="grid gap-2 text-sm">
              <p>
                {t("cmdbSync.previewTotal", {
                  total: preview.total,
                  shown: preview.records.length,
                })}
              </p>
              <ul className="grid gap-1">
                {preview.records.map((r) => (
                  <li key={r.certificate_id}>
                    <details>
                      <summary>
                        {t(`cmdbSync.action.${r.action}` as "cmdbSync.action.create")}: <span className="break-all">{r.name}</span>
                      </summary>
                      {r.note ? <p className="pl-4">{r.note}</p> : null}
                      <ul className="pl-4 text-muted-foreground">
                        {r.changes?.map((line) => (
                          <li key={line} className="break-all">
                            {line}
                          </li>
                        ))}
                      </ul>
                    </details>
                  </li>
                ))}
              </ul>
              <Field label={t("cmdbSync.reason")}>{(id) => <Input id={id} value={reason} maxLength={500} onChange={(e) => setReason(e.target.value)} />}</Field>
              <div>
                <Button
                  size="sm"
                  loading={act.busy}
                  disabled={!reason.trim()}
                  onClick={() =>
                    void change(async () => {
                      const result = await cmdbSyncApi.enable(instance.id, reason);
                      setPreview(null);
                      return result.state === "enabled" ? t("cmdbSync.enabled") : t("cmdbSync.awaiting");
                    })
                  }
                >
                  {t("cmdbSync.enable")}
                </Button>
              </div>
            </div>
          ) : null}
        </Can>
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            void change(async () => {
              await cmdbSyncApi.credential(instance.id, password);
              setPreview(null);
              setReason("");
              setPassword("");
              return t("cmdbSync.credentialSaved");
            });
          }}
        >
          <Field label={t("cmdbSync.newCredential", { name: s.name })}>
            {(id) => <Input id={id} type="password" autoComplete="off" required value={password} onChange={(e) => setPassword(e.target.value)} />}
          </Field>
          <Button type="submit" size="sm" variant="outline">
            {t("cmdbSync.saveCredential")}
          </Button>
        </form>
      </Can>
      <Can permission="certs:read">{records ? <Records instance={instance} /> : null}</Can>
    </section>
  );
}

const statuses = ["", "conflict", "duplicate", "failed", "missing", "synced"] as const;

function Records({ instance }: { instance: CmdbSyncInstance }) {
  const { t } = useTranslation();
  const [status, setStatus] = useState<(typeof statuses)[number]>("");
  const [items, setItems] = useState<CmdbSyncItem[]>([]);
  const [cursor, setCursor] = useState("");
  const list = useAct();
  const load = useCallback(
    (after: string) =>
      list.run(async () => {
        const page = await cmdbSyncApi.items(instance.id, status, after);
        setItems((held) => (after ? [...held, ...page.items] : page.items));
        setCursor(page.next_cursor ?? "");
      }),
    [instance.id, status, list.run], // eslint-disable-line react-hooks/exhaustive-deps
  );
  useEffect(() => {
    void load("");
  }, [load]);
  const label = t("cmdbSync.recordsOf", { name: instance.settings.name });
  return (
    <div className="grid gap-3">
      <Field label={t("cmdbSync.show")}>
        {(id) => (
          <Select id={id} value={status} onChange={(e) => setStatus(e.target.value as (typeof statuses)[number])}>
            {statuses.map((value) => (
              <option key={value} value={value}>
                {t(`cmdbSync.status.${value || "all"}`)}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <Outcome error={list.error} />
      {items.length === 0 && !list.busy ? <p className="text-sm text-muted-foreground">{t("cmdbSync.noRecords")}</p> : null}
      {items.length > 0 ? (
        <div className="overflow-auto" tabIndex={0} role="region" aria-label={label}>
          <table className="ui-table">
            <caption className="sr-only">{label}</caption>
            <thead>
              <tr>
                <th scope="col">{t("cmdbSync.certificate")}</th>
                <th scope="col">{t("cmdbSync.record")}</th>
                <th scope="col">{t("cmdbSync.statusHead")}</th>
                <th scope="col">{t("cmdbSync.what")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.item_id}>
                  <td className="break-all">{item.name}</td>
                  <td className="break-all">{item.sys_id}</td>
                  <td>{t(`cmdbSync.status.${item.status}`)}</td>
                  <td>
                    <Needs instance={instance.id} item={item} onDone={() => void load("")} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {cursor ? (
        <Button size="sm" variant="outline" loading={list.busy} onClick={() => void load(cursor)}>
          {t("cmdbSync.more")}
        </Button>
      ) : null}
    </div>
  );
}

/** Needs shows why a record waits for a person, and takes the decision. */
function Needs({ instance, item, onDone }: { instance: string; item: CmdbSyncItem; onDone: () => void }) {
  const { t } = useTranslation();
  const act = useAct();
  const [reason, setReason] = useState("");
  const decide = (decision: "keep" | "overwrite" | "recreate", field?: string) =>
    act.run(async () => {
      await cmdbSyncApi.decide(instance, item.item_id, decision, reason, field);
      onDone();
    });
  const kept = Object.keys(item.kept ?? {});
  const open = (item.conflicts?.length ?? 0) > 0 || item.status === "missing";
  return (
    <div className="grid gap-2 text-sm">
      {item.error ? <p>{item.error}</p> : null}
      {item.note ? <p>{item.note}</p> : null}
      {kept.length > 0 ? <p>{t("cmdbSync.kept", { fields: kept.join(", ") })}</p> : null}
      <Can permission="connectors:write">
        {open ? (
          <Field label={t("cmdbSync.why", { name: item.name })}>
            {(id) => <Textarea id={id} rows={2} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />}
          </Field>
        ) : null}
      </Can>
      {item.conflicts?.map((c) => (
        <div key={c.field} className="grid gap-1">
          <p className="break-all">
            {t("cmdbSync.conflict", {
              field: c.field,
              theirs: c.theirs,
              ours: c.ours,
            })}
          </p>
          <Can permission="connectors:write">
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => void decide("keep", c.field)}>
                {t("cmdbSync.keep", { field: c.field })}
              </Button>
              <Button size="sm" variant="outline" onClick={() => void decide("overwrite", c.field)}>
                {t("cmdbSync.overwrite", { field: c.field })}
              </Button>
            </div>
          </Can>
        </div>
      ))}
      <Can permission="connectors:write">
        {item.status === "missing" ? (
          <div>
            <Button size="sm" variant="outline" onClick={() => void decide("recreate")}>
              {t("cmdbSync.recreate")}
            </Button>
          </div>
        ) : null}
      </Can>
      <Outcome error={act.error} />
    </div>
  );
}

// Match cmdbsync.DefaultFields when sending an explicit mapping. Keeping
// exclusions in the create request prevents a partial save from widening it.
const certificateColumns = [
  "name",
  "fingerprint",
  "fingerprint_algorithm",
  "serial_number",
  "subject_common_name",
  "subject_distinguished_name",
  "issuer_distinguished_name",
  "valid_from",
  "valid_to",
  "signature_algorithm",
  "key_size",
  "state",
  "discovery_source",
];

function draftFields(columns: string[]): CmdbSyncSettings["fields"] {
  if (!columns.length) return undefined;
  const customer = new Set(columns);
  return Array.from(new Set([...certificateColumns, ...customer]), (column) =>
    customer.has(column) ? { column, ownership: "customer" as const } : { column, value: column, ownership: "trstctl" as const },
  );
}

function Add({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation();
  const act = useAct();
  const empty = {
    name: "",
    url: "",
    user: "",
    password: "",
    source: "trstctl",
    mode: "update",
    suffixes: "",
    custom: "",
    networks: "",
    authority: "",
  };
  const [form, setForm] = useState(empty);
  const set = (name: keyof typeof empty) => (event: { target: { value: string } }) => setForm({ ...form, [name]: event.target.value });
  const words = (text: string) => text.split(/[\s,]+/).filter(Boolean);
  const submit = () =>
    act.run(async () => {
      const settings: CmdbSyncSettings = {
        name: form.name,
        url: form.url,
        auth: "basic",
        username: form.user,
        class: "cmdb_ci_certificate",
        api: "cmdb_instance",
        source: form.source,
        mode: form.mode as "update" | "link",
        scope: { name_suffixes: words(form.suffixes) },
        fields: draftFields(words(form.custom)),
        private_egress_cidrs: words(form.networks),
        ca_pem: form.authority || undefined,
      };
      const created = await cmdbSyncApi.create({
        ...settings,
        credential: form.password,
      });
      setForm(empty);
      onDone();
      return t("cmdbSync.added", { name: created.settings.name });
    });
  return (
    <form
      className="grid max-w-2xl gap-3"
      aria-label={t("cmdbSync.add")}
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <h2 className="text-body font-semibold">{t("cmdbSync.add")}</h2>
      <Field label={t("cmdbSync.name")}>{(id) => <Input id={id} required maxLength={100} value={form.name} onChange={set("name")} />}</Field>
      <Field label={t("cmdbSync.address")}>{(id) => <Input id={id} type="url" required value={form.url} onChange={set("url")} />}</Field>
      <Field label={t("cmdbSync.user")}>{(id) => <Input id={id} required autoComplete="off" value={form.user} onChange={set("user")} />}</Field>
      <Field label={t("cmdbSync.password")}>
        {(id) => <Input id={id} type="password" required autoComplete="off" value={form.password} onChange={set("password")} />}
      </Field>
      <Field label={t("cmdbSync.source")}>{(id) => <Input id={id} required value={form.source} onChange={set("source")} />}</Field>
      <Field label={t("cmdbSync.mode")}>
        {(id) => (
          <Select id={id} value={form.mode} onChange={set("mode")}>
            <option value="update">{t("cmdbSync.mode.update")}</option>
            <option value="link">{t("cmdbSync.mode.link")}</option>
          </Select>
        )}
      </Field>
      <Field label={t("cmdbSync.suffixes")}>{(id) => <Input id={id} value={form.suffixes} onChange={set("suffixes")} />}</Field>
      <Field label={t("cmdbSync.custom")}>{(id) => <Input id={id} value={form.custom} onChange={set("custom")} />}</Field>
      <Field label={t("cmdbSync.networks")}>{(id) => <Input id={id} value={form.networks} onChange={set("networks")} />}</Field>
      <Field label={t("cmdbSync.authority")}>{(id) => <Textarea id={id} rows={4} value={form.authority} onChange={set("authority")} />}</Field>
      <p className="text-caption text-muted-foreground">{t("cmdbSync.more.settings")}</p>
      <Outcome error={act.error} done={act.done} />
      <div>
        <Button type="submit" size="sm" loading={act.busy}>
          {t("cmdbSync.addDo")}
        </Button>
      </div>
    </form>
  );
}
