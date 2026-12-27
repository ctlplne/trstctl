// SPDX-License-Identifier: LicenseRef-trstctl-EE
/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table overflow regions need keyboard focus for horizontal scrolling. */

import { useCallback, useEffect, useId, useState, type ReactNode } from "react";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { PageHeader } from "@/components/PageHeader";
import { PageTabs } from "@/components/PageTabs";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { estateApi, type EstateConflict, type EstateInstallation, type EstateItem } from "../lib/estateApi";

const views = ["algorithm", "issuer", "owner", "application", "business_unit", "readiness"] as const;
const parts = ["inventory", "certificates", "host_keys", "software", "owners", "locations"] as const;

function message(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  try {
    const problem = JSON.parse(text) as { detail?: string };
    return problem.detail ?? text;
  } catch {
    return text;
  }
}

function save(name: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/** useRead reads once per key and again when reload is called. */
function useRead<T>(read: () => Promise<T>, key: string) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let live = true;
    setError(null);
    read().then(
      (value) => live && setData(value),
      (err: unknown) => live && setError(message(err)),
    );
    return () => {
      live = false;
    };
    // The key names what read reads.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, turn]);
  return { data, error, reload: useCallback(() => setTurn((n) => n + 1), []) };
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

function Failure({ error }: { error: string | null }) {
  const { t } = useTranslation();
  return error ? <ErrorState title={t("estateCbom.failed")}>{error}</ErrorState> : null;
}

function Table({ label, head, children }: { label: string; head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-auto" tabIndex={0} role="region" aria-label={label}>
      <table className="ui-table">
        <caption className="sr-only">{label}</caption>
        <thead>
          <tr>
            {head.map((title) => (
              <th key={title} scope="col">
                {title}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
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

function Picture() {
  const { t } = useTranslation();
  const [view, setView] = useState<(typeof views)[number]>("algorithm");
  const [risk, setRisk] = useState(false);
  const [items, setItems] = useState<EstateItem[]>([]);
  const [cursor, setCursor] = useState("");
  const picture = useRead(() => estateApi.picture(view, risk), `${view}:${risk}`);
  const list = useAct();
  const load = useCallback(
    (after: string) =>
      list.run(async () => {
        const page = await estateApi.items(risk, after);
        setItems((held) => (after ? [...held, ...page.items] : page.items));
        setCursor(page.next_cursor ?? "");
      }),
    [risk, list.run], // eslint-disable-line react-hooks/exhaustive-deps
  );
  useEffect(() => {
    void load("");
  }, [load]);
  const p = picture.data;
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-end gap-3">
        <Field label={t("estateCbom.view")}>
          {(id) => (
            <Select id={id} value={view} onChange={(event) => setView(event.target.value as (typeof views)[number])}>
              {views.map((v) => (
                <option key={v} value={v}>
                  {t(`estateCbom.view.${v}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <Checkbox checked={risk} onChange={(event) => setRisk(event.target.checked)} />
          {t("estateCbom.riskOnly")}
        </label>
        <Button size="sm" variant="outline" onClick={() => void list.run(async () => save("estate.csv", (await estateApi.table()).csv, "text/csv"))}>
          {t("estateCbom.saveTable")}
        </Button>
        <Button
          size="sm"
          variant="outline"
          onClick={() => void list.run(async () => save("estate-evidence.json", JSON.stringify(await estateApi.evidence()), "application/json"))}
        >
          {t("estateCbom.saveEvidence")}
        </Button>
      </div>
      <Failure error={picture.error ?? list.error} />
      {!p && !picture.error ? <LoadingState>{t("estateCbom.loading")}</LoadingState> : null}
      {p ? (
        <>
          <p role="status" className="text-sm">
            {t("estateCbom.total", {
              items: p.total.items,
              certificates: p.total.certificates,
              keys: p.total.keys,
              risk: p.total.at_risk,
              quantum: p.total.quantum_vulnerable,
              unknown: p.total.unknown_algorithm,
              conflicts: p.total.conflicts,
            })}
          </p>
          <Table label={t("estateCbom.groups")} head={[t("estateCbom.group"), t("estateCbom.entries"), t("estateCbom.atRisk"), t("estateCbom.quantum")]}>
            {p.groups.map((group) => (
              <tr key={group.value}>
                <td>{group.value}</td>
                <td>{group.items}</td>
                <td>{group.at_risk}</td>
                <td>{group.quantum_vulnerable}</td>
              </tr>
            ))}
          </Table>
          <section className="grid gap-1 text-sm">
            <h2 className="text-body font-semibold">{t("estateCbom.notCovered")}</h2>
            <ul className="list-disc pl-5 text-muted-foreground">
              {p.not_covered.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </section>
        </>
      ) : null}
      <h2 className="text-body font-semibold">{t("estateCbom.first")}</h2>
      <Table label={t("estateCbom.first")} head={[t("estateCbom.name"), t("estateCbom.algorithm"), t("estateCbom.view.owner"), t("estateCbom.places")]}>
        {items.map((item) => (
          <tr key={item.identity}>
            <td className="break-all">
              {item.name}
              {item.at_risk ? <span className="block text-caption text-destructive">{t("estateCbom.atRisk")}</span> : null}
              {item.conflicts.length > 0 ? <span className="block text-caption">{t("estateCbom.disagrees", { what: item.conflicts.join(", ") })}</span> : null}
            </td>
            <td>{item.algorithm}</td>
            <td>{item.owner}</td>
            <td className="break-all">
              {item.places.map((place) => (
                <span key={place.installation} className="block">
                  {place.installation}: {place.locations.join(", ")}
                </span>
              ))}
            </td>
          </tr>
        ))}
      </Table>
      {cursor ? (
        <Button size="sm" variant="outline" loading={list.busy} onClick={() => void load(cursor)}>
          {t("estateCbom.more")}
        </Button>
      ) : null}
    </div>
  );
}

function Installations() {
  const { locale, timeZone, t } = useTranslation();
  const list = useRead(estateApi.installations, "installations");
  const act = useAct();
  const [removing, setRemoving] = useState("");
  const change = (work: () => Promise<string | void>) =>
    act.run(async () => {
      const done = await work();
      list.reload();
      return done;
    });
  const importFile = (i: EstateInstallation, file: File) =>
    change(async () => {
      const out = await estateApi.importBundle(i.id, JSON.parse(await file.text()));
      return t("estateCbom.imported", {
        added: out.added,
        changed: out.changed,
        removed: out.removed,
      });
    });
  return (
    <div className="grid gap-4">
      <Failure error={list.error ?? act.error} />
      {act.done ? (
        <p role="status" className="text-sm">
          {act.done}
        </p>
      ) : null}
      {list.data && list.data.items.length === 0 ? <p className="text-sm text-muted-foreground">{t("estateCbom.none")}</p> : null}
      {list.data && list.data.items.length > 0 ? (
        <Table
          label={t("estateCbom.tab.installations")}
          head={[
            t("estateCbom.installation"),
            t("estateCbom.unit"),
            t("estateCbom.lastData"),
            t("estateCbom.state"),
            t("estateCbom.gaps"),
            t("estateCbom.actions"),
          ]}
        >
          {list.data.items.map((i) => (
            <tr key={i.id}>
              <td>{i.name}</td>
              <td>{i.business_unit}</td>
              <td>{i.data_taken_at ? formatDateTime(i.data_taken_at, { locale, timeZone }) : t("estateCbom.never")}</td>
              <td>{i.stale ? t("estateCbom.stale") : t("estateCbom.current")}</td>
              <td>
                {[i.why, ...i.missing].filter(Boolean).map((line) => (
                  <span key={line} className="block">
                    {line}
                  </span>
                ))}
              </td>
              <td>
                <div className="grid gap-2">
                  {i.method === "network" ? (
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() =>
                        void change(async () => {
                          await estateApi.collect(i.id);
                          return t("estateCbom.collectAsked");
                        })
                      }
                    >
                      {t("estateCbom.collect")}
                    </Button>
                  ) : null}
                  <label className="text-caption">
                    {t("estateCbom.importFor", { name: i.name })}
                    <Input
                      type="file"
                      accept="application/json,.json"
                      onChange={(event) => {
                        const file = event.target.files?.[0];
                        event.target.value = "";
                        if (file) void importFile(i, file);
                      }}
                    />
                  </label>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => (removing === i.id ? void change(async () => void (await estateApi.remove(i.id))) : setRemoving(i.id))}
                  >
                    {removing === i.id ? t("estateCbom.confirmRemove", { name: i.name }) : t("estateCbom.remove")}
                  </Button>
                </div>
              </td>
            </tr>
          ))}
        </Table>
      ) : null}
      <Register onDone={list.reload} />
    </div>
  );
}

function Register({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation();
  const act = useAct();
  const empty = {
    name: "",
    unit: "",
    card: "",
    url: "",
    key: "",
    networks: "",
    authority: "",
  };
  const [form, setForm] = useState(empty);
  const set = (name: keyof typeof empty) => (event: { target: { value: string } }) => setForm({ ...form, [name]: event.target.value });
  const submit = () =>
    act.run(async () => {
      let card: unknown;
      try {
        card = JSON.parse(form.card);
      } catch {
        throw new Error(t("estateCbom.badCard"));
      }
      const networks = form.networks.split(/\s+/).filter(Boolean);
      await estateApi.register({
        name: form.name,
        business_unit: form.unit,
        card,
        ...(form.url
          ? {
              url: form.url,
              token: form.key,
              ca_pem: form.authority || undefined,
              private_egress_cidrs: networks.length ? networks : undefined,
            }
          : {}),
      });
      setForm(empty);
      onDone();
    });
  return (
    <form
      className="grid max-w-2xl gap-3"
      aria-label={t("estateCbom.register")}
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <h2 className="text-body font-semibold">{t("estateCbom.register")}</h2>
      <Field label={t("estateCbom.registerName")}>{(id) => <Input id={id} required maxLength={100} value={form.name} onChange={set("name")} />}</Field>
      <Field label={t("estateCbom.registerUnit")}>{(id) => <Input id={id} required maxLength={100} value={form.unit} onChange={set("unit")} />}</Field>
      <Field label={t("estateCbom.registerCard")}>{(id) => <Textarea id={id} required rows={5} value={form.card} onChange={set("card")} />}</Field>
      <Field label={t("estateCbom.registerAddress")}>{(id) => <Input id={id} type="url" value={form.url} onChange={set("url")} />}</Field>
      {form.url ? (
        <>
          <Field label={t("estateCbom.registerKey")}>
            {(id) => <Input id={id} type="password" autoComplete="off" required value={form.key} onChange={set("key")} />}
          </Field>
          <Field label={t("estateCbom.registerNetworks")}>{(id) => <Input id={id} value={form.networks} onChange={set("networks")} />}</Field>
          <Field label={t("estateCbom.registerAuthority")}>{(id) => <Textarea id={id} rows={4} value={form.authority} onChange={set("authority")} />}</Field>
        </>
      ) : null}
      <Failure error={act.error} />
      <div>
        <Button type="submit" size="sm" loading={act.busy}>
          {t("estateCbom.registerDo")}
        </Button>
      </div>
    </form>
  );
}

function Conflicts() {
  const list = useRead(estateApi.conflicts, "conflicts");
  const { t } = useTranslation();
  return (
    <div className="grid gap-4">
      <Failure error={list.error} />
      {list.data && list.data.items.length === 0 ? <p className="text-sm text-muted-foreground">{t("estateCbom.noConflicts")}</p> : null}
      {list.data?.items.map((c) => (
        <Disagreement key={`${c.identity}:${c.attribute}`} conflict={c} onDone={list.reload} />
      ))}
    </div>
  );
}

function Disagreement({ conflict, onDone }: { conflict: EstateConflict; onDone: () => void }) {
  const { t } = useTranslation();
  const act = useAct();
  const [value, setValue] = useState(conflict.values[0]?.value ?? "");
  const [reason, setReason] = useState("");
  const title = `${conflict.name || conflict.identity}: ${conflict.attribute}`;
  return (
    <section aria-label={title} className="grid gap-2 rounded-md border border-border p-4 text-sm">
      <h2 className="break-all font-semibold">{title}</h2>
      <ul>
        {conflict.values.map((said) => (
          <li key={`${said.installation_id}:${said.value}`}>
            {said.installation}: {said.value}
          </li>
        ))}
      </ul>
      {conflict.decision ? (
        <p>
          {t("estateCbom.decided", {
            value: conflict.decision.value,
            by: conflict.decision.by,
            reason: conflict.decision.reason,
          })}
        </p>
      ) : (
        <p>{t("estateCbom.open")}</p>
      )}
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          void act.run(async () => {
            await estateApi.decide({
              identity: conflict.identity,
              attribute: conflict.attribute,
              value,
              reason,
            });
            onDone();
          });
        }}
      >
        <Field label={t("estateCbom.choose")}>
          {(id) => (
            <Select id={id} value={value} onChange={(event) => setValue(event.target.value)}>
              {[...new Set(conflict.values.map((said) => said.value))].map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("estateCbom.reason")}>
          {(id) => <Input id={id} required minLength={3} maxLength={500} value={reason} onChange={(event) => setReason(event.target.value)} />}
        </Field>
        <Button type="submit" size="sm" variant="outline" loading={act.busy}>
          {t("estateCbom.decide")}
        </Button>
      </form>
      <Failure error={act.error} />
    </section>
  );
}

function Shares() {
  const { locale, timeZone, t } = useTranslation();
  const list = useRead(estateApi.shares, "shares");
  const act = useAct();
  const [form, setForm] = useState({ center: "", reader: "", until: "" });
  const [data, setData] = useState<string[]>(["inventory", "certificates", "locations"]);
  const change = (work: () => Promise<void>) =>
    act.run(async () => {
      await work();
      list.reload();
    });
  return (
    <div className="grid gap-4">
      <p className="max-w-2xl text-sm text-muted-foreground">{t("estateCbom.shareHelp")}</p>
      <Failure error={list.error ?? act.error} />
      {list.data && list.data.items.length === 0 ? <p className="text-sm text-muted-foreground">{t("estateCbom.noShares")}</p> : null}
      {list.data?.items.map((share) => (
        <section key={share.id} aria-label={share.center} className="grid gap-2 rounded-md border border-border p-4 text-sm">
          <h2 className="font-semibold">{share.center}</h2>
          <p>
            {share.active ? t("estateCbom.active") : t("estateCbom.ended")} · {share.reader} · {formatDateTime(share.expires_at, { locale, timeZone })} ·{" "}
            {share.data.map((part) => t(`estateCbom.data.${part as (typeof parts)[number]}`)).join("; ")}
          </p>
          {share.card ? (
            <Field label={t("estateCbom.cardLabel")}>{(id) => <Textarea id={id} readOnly rows={4} value={JSON.stringify(share.card)} />}</Field>
          ) : null}
          {share.active ? (
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => void change(async () => save("estate-export.json", JSON.stringify(await estateApi.exportShare(share.id)), "application/json"))}
              >
                {t("estateCbom.saveExport")}
              </Button>
              <Button size="sm" variant="outline" onClick={() => void change(async () => void (await estateApi.end(share.id)))}>
                {t("estateCbom.end")}
              </Button>
            </div>
          ) : null}
        </section>
      ))}
      <form
        className="grid max-w-2xl gap-3"
        aria-label={t("estateCbom.allow")}
        onSubmit={(event) => {
          event.preventDefault();
          void change(async () => {
            await estateApi.allow({
              center: form.center,
              reader: form.reader,
              data,
              expires_at: new Date(form.until).toISOString(),
            });
          });
        }}
      >
        <Field label={t("estateCbom.center")}>
          {(id) => <Input id={id} required maxLength={100} value={form.center} onChange={(event) => setForm({ ...form, center: event.target.value })} />}
        </Field>
        <Field label={t("estateCbom.reader")}>
          {(id) => <Input id={id} required maxLength={200} value={form.reader} onChange={(event) => setForm({ ...form, reader: event.target.value })} />}
        </Field>
        <Field label={t("estateCbom.until")}>
          {(id) => <Input id={id} required type="date" value={form.until} onChange={(event) => setForm({ ...form, until: event.target.value })} />}
        </Field>
        <fieldset className="grid gap-1 text-sm">
          <legend>{t("estateCbom.data")}</legend>
          {parts.map((part) => (
            <label key={part} className="flex items-center gap-2">
              <Checkbox
                disabled={part === "inventory"}
                checked={part === "inventory" || data.includes(part)}
                onChange={(event) => setData(event.target.checked ? [...data, part] : data.filter((d) => d !== part))}
              />
              {t(`estateCbom.data.${part}`)}
            </label>
          ))}
        </fieldset>
        <div>
          <Button type="submit" size="sm" loading={act.busy}>
            {t("estateCbom.allow")}
          </Button>
        </div>
      </form>
    </div>
  );
}

const tabs = ["picture", "installations", "conflicts", "share"] as const;

export function Estate() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<string>("picture");
  return (
    <section aria-labelledby="estate-heading">
      <PageHeader titleId="estate-heading" title={t("estateCbom.title")} description={t("estateCbom.description")} />
      <PageTabs
        idPrefix="estate"
        ariaLabel={t("estateCbom.tabs")}
        active={tab}
        onChange={setTab}
        tabs={tabs.map((id) => ({ id, label: t(`estateCbom.tab.${id}`) }))}
      />
      <div role="tabpanel" id={`estate-panel-${tab}`} aria-labelledby={`estate-tab-${tab}`} className="mt-4">
        {tab === "picture" ? <Picture /> : null}
        {tab === "installations" ? <Installations /> : null}
        {tab === "conflicts" ? <Conflicts /> : null}
        {tab === "share" ? <Shares /> : null}
      </div>
    </section>
  );
}
