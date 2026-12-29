// SPDX-License-Identifier: LicenseRef-trstctl-EE
/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table overflow regions need keyboard focus for horizontal scrolling. */

import { useCallback, useEffect, useId, useState, type ReactNode } from "react";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { PageHeader } from "@/components/PageHeader";
import { PageTabs } from "@/components/PageTabs";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { accessCampaignApi, type AccessCampaign, type AccessDecision, type AccessItem, type AccessRound } from "../lib/accessCampaignApi";

const tabs = ["queue", "reviews", "exceptions", "away"] as const;

function message(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  try {
    const problem = JSON.parse(text) as { detail?: string };
    return problem.detail ?? text;
  } catch {
    return text;
  }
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
  return error ? <ErrorState title={t("accessCampaigns.failed")}>{error}</ErrorState> : null;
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

function useDay() {
  const { locale, timeZone } = useTranslation();
  return (value: string) => formatDateTime(value, { locale, timeZone });
}

/** The facts that a decision needs stand beside the row. */
function Facts({ item }: { item: AccessItem }) {
  const { t } = useTranslation();
  return (
    <div className="grid gap-0.5">
      <span>{item.entitlement}</span>
      <span className="text-muted-foreground">{[...item.facts, item.owner_record].filter(Boolean).join(" · ")}</span>
      <span className="text-muted-foreground">{t(`accessCampaigns.change.${item.change as "new"}`)}</span>
      {item.previous_decision ? <span className="text-muted-foreground">{t("accessCampaigns.previous", { previous: item.previous_decision })}</span> : null}
    </div>
  );
}

interface Draft {
  decision: "" | "keep" | "withdraw" | "exception";
  reason: string;
  accountable: string;
  control: string;
  ends: string;
}

const empty: Draft = { decision: "", reason: "", accountable: "", control: "", ends: "" };

function Queue() {
  const { t } = useTranslation();
  const day = useDay();
  const queue = useRead(accessCampaignApi.queue, "queue");
  const act = useAct();
  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const rows = queue.data?.items ?? [];
  const draft = (id: string) => drafts[id] ?? empty;
  const set = (id: string, change: Partial<Draft>) => setDrafts((held) => ({ ...held, [id]: { ...(held[id] ?? empty), ...change } }));
  const chosen = rows.filter((row) => draft(row.item_id).decision);
  const record = () =>
    act.run(async () => {
      const byRound = new Map<string, AccessDecision[]>();
      for (const row of chosen) {
        const d = draft(row.item_id);
        const decision: AccessDecision = { item_id: row.item_id, decision: d.decision as AccessDecision["decision"], reason: d.reason || undefined };
        if (d.decision === "exception") {
          decision.accountable = d.accountable;
          decision.control = d.control;
          decision.ends_at = d.ends ? new Date(`${d.ends}T23:59:59Z`).toISOString() : undefined;
        }
        byRound.set(row.round_id, [...(byRound.get(row.round_id) ?? []), decision]);
      }
      let decided = 0;
      const refused: string[] = [];
      try {
        for (const [round, decisions] of byRound) {
          const out = await accessCampaignApi.decide(round, decisions);
          decided += out.decided.length;
          refused.push(...out.refused.map((r) => r.why));
        }
      } finally {
        setDrafts({});
        queue.reload();
      }
      if (refused.length > 0) return t("accessCampaigns.refusedRows", { count: refused.length, why: refused[0] });
      return t("accessCampaigns.recorded", { count: decided });
    });
  return (
    <div className="grid gap-4">
      <Failure error={queue.error ?? act.error} />
      {act.done ? (
        <p role="status" className="text-sm">
          {act.done}
        </p>
      ) : null}
      {!queue.data && !queue.error ? <LoadingState>{t("accessCampaigns.loading")}</LoadingState> : null}
      {queue.data && rows.length === 0 ? <p className="text-sm text-muted-foreground">{t("accessCampaigns.queue.empty")}</p> : null}
      {rows.length > 0 ? (
        <>
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() =>
                setDrafts((held) =>
                  Object.fromEntries(rows.map((row) => [row.item_id, held[row.item_id]?.decision ? held[row.item_id] : { ...empty, decision: "keep" }])),
                )
              }
            >
              {t("accessCampaigns.keepAll")}
            </Button>
            <Button size="sm" loading={act.busy} disabled={chosen.length === 0} onClick={() => void record()}>
              {t("accessCampaigns.record")}
            </Button>
          </div>
          {chosen.length === 0 ? <p className="text-sm text-muted-foreground">{t("accessCampaigns.recordNeeds")}</p> : null}
          <Table
            label={t("accessCampaigns.queue.label")}
            head={[t("accessCampaigns.access"), t("accessCampaigns.facts"), t("accessCampaigns.risk"), t("accessCampaigns.decision")]}
          >
            {rows.map((row) => {
              const d = draft(row.item_id);
              return (
                <tr key={row.item_id}>
                  <td>
                    <strong>{row.display_name}</strong>
                    <div className="text-muted-foreground">
                      {row.campaign_name} · {t("accessCampaigns.until", { date: day(row.ends_at) })}
                    </div>
                  </td>
                  <td>
                    <Facts item={row} />
                  </td>
                  <td>{t(`accessCampaigns.risk.${row.risk}`)}</td>
                  <td className="min-w-56">
                    <div className="grid gap-1">
                      <Select
                        aria-label={t("accessCampaigns.decisionFor", { name: row.display_name })}
                        value={d.decision}
                        onChange={(event) => set(row.item_id, { decision: event.target.value as Draft["decision"] })}
                      >
                        <option value="">{t("accessCampaigns.decision.none")}</option>
                        <option value="keep">{t("accessCampaigns.decision.keep")}</option>
                        <option value="withdraw">{t("accessCampaigns.decision.withdraw")}</option>
                        <option value="exception">{t("accessCampaigns.decision.exception")}</option>
                      </Select>
                      {d.decision && d.decision !== "keep" ? (
                        <Input
                          aria-label={t("accessCampaigns.reasonFor", { name: row.display_name })}
                          placeholder={t("accessCampaigns.reason")}
                          maxLength={500}
                          value={d.reason}
                          onChange={(event) => set(row.item_id, { reason: event.target.value })}
                        />
                      ) : null}
                      {d.decision === "exception" ? (
                        <>
                          <Field label={t("accessCampaigns.accountable")}>
                            {(id) => <Input id={id} value={d.accountable} onChange={(event) => set(row.item_id, { accountable: event.target.value })} />}
                          </Field>
                          <Field label={t("accessCampaigns.control")}>
                            {(id) => <Input id={id} value={d.control} onChange={(event) => set(row.item_id, { control: event.target.value })} />}
                          </Field>
                          <Field label={t("accessCampaigns.ends")}>
                            {(id) => <Input id={id} type="date" value={d.ends} onChange={(event) => set(row.item_id, { ends: event.target.value })} />}
                          </Field>
                        </>
                      ) : null}
                    </div>
                  </td>
                </tr>
              );
            })}
          </Table>
        </>
      ) : null}
    </div>
  );
}

function Outcome({ item }: { item: AccessItem }) {
  const { t } = useTranslation();
  const day = useDay();
  if (!item.decision) return <span>{item.reviewer ? "—" : t("accessCampaigns.noReviewer")}</span>;
  return (
    <div className="grid gap-0.5">
      <span>
        {t(`accessCampaigns.decision.${item.decision as "keep"}`)}{" "}
        {item.decided_by ? t("accessCampaigns.decidedBy", { who: item.decided_by }) : t("accessCampaigns.byDefault")}
        {item.on_behalf_of ? " " : ""}
        {item.on_behalf_of ? t("accessCampaigns.onBehalf", { who: item.on_behalf_of }) : ""}
      </span>
      {item.reason ? <span className="text-muted-foreground">{item.reason}</span> : null}
      {item.withdrawal === "proven" ? (
        <span>{t("accessCampaigns.gone", { date: item.checked_at ? day(item.checked_at) : "", detail: item.withdrawal_detail ?? "" })}</span>
      ) : null}
      {item.withdrawal === "open" ? <strong>{t("accessCampaigns.stillThere", { detail: item.withdrawal_detail ?? "" })}</strong> : null}
      {item.withdrawal === "due" ? <span>{t("accessCampaigns.due")}</span> : null}
    </div>
  );
}

function save(name: string, content: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(content)], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function Round({ id, onChange }: { id: string; onChange: () => void }) {
  const { t } = useTranslation();
  const read = useRead<AccessRound>(() => accessCampaignApi.round(id), id);
  const act = useAct();
  const [picked, setPicked] = useState<string[]>([]);
  const [move, setMove] = useState({ reviewer: "", reason: "" });
  const round = read.data;
  const change = (work: () => Promise<unknown>) =>
    act.run(async () => {
      await work();
      setPicked([]);
      read.reload();
      onChange();
    });
  if (!round) return read.error ? <Failure error={read.error} /> : <LoadingState>{t("accessCampaigns.loading")}</LoadingState>;
  return (
    <section className="grid gap-3" aria-label={t("accessCampaigns.round", { name: round.campaign_name, number: round.number })}>
      <h2 className="text-body font-semibold">{t("accessCampaigns.round", { name: round.campaign_name, number: round.number })}</h2>
      <p className="text-sm">{t(`accessCampaigns.state.${round.state}`)}</p>
      {round.problems.length > 0 ? (
        <div className="text-sm">
          <h3 className="font-semibold">{t("accessCampaigns.problems")}</h3>
          <ul className="list-disc pl-5">
            {round.problems.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </div>
      ) : null}
      <Failure error={act.error} />
      <div className="flex flex-wrap gap-2">
        {round.state === "open" ? (
          <Button size="sm" variant="outline" loading={act.busy} onClick={() => void change(() => accessCampaignApi.close(round.id))}>
            {t("accessCampaigns.close")}
          </Button>
        ) : null}
        {round.state === "closed" ? (
          <Button
            size="sm"
            variant="outline"
            onClick={() => void act.run(async () => save(`access-review-round-${round.number}.json`, await accessCampaignApi.result(round.id)))}
          >
            {t("accessCampaigns.saveResult")}
          </Button>
        ) : null}
      </div>
      <Table
        label={t("accessCampaigns.rows")}
        head={[t("accessCampaigns.access"), t("accessCampaigns.facts"), t("accessCampaigns.reviewer"), t("accessCampaigns.outcome")]}
      >
        {round.items.map((item) => (
          <tr key={item.item_id}>
            <td>
              {round.state === "open" && !item.decision ? (
                <label className="flex items-center gap-2">
                  <Checkbox
                    aria-label={t("accessCampaigns.choose", { name: item.display_name })}
                    checked={picked.includes(item.item_id)}
                    onChange={(event) => setPicked((held) => (event.target.checked ? [...held, item.item_id] : held.filter((i) => i !== item.item_id)))}
                  />
                  <strong>{item.display_name}</strong>
                </label>
              ) : (
                <strong>{item.display_name}</strong>
              )}
            </td>
            <td>
              <Facts item={item} />
            </td>
            <td>
              <div>{item.reviewer || t("accessCampaigns.noReviewer")}</div>
              <div className="text-muted-foreground">{item.reviewer_rule}</div>
            </td>
            <td>
              <Outcome item={item} />
              {item.withdrawal === "open" || item.withdrawal === "due" ? (
                <Button size="sm" variant="outline" onClick={() => void change(() => accessCampaignApi.withdraw(round.id, item.item_id))}>
                  {t("accessCampaigns.takeAway")}
                </Button>
              ) : null}
            </td>
          </tr>
        ))}
      </Table>
      {picked.length > 0 ? (
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            void change(() => accessCampaignApi.reassign(round.id, picked, move.reviewer.trim(), move.reason.trim()));
          }}
        >
          <Field label={t("accessCampaigns.moveTo")}>
            {(fid) => <Input id={fid} required value={move.reviewer} onChange={(event) => setMove({ ...move, reviewer: event.target.value })} />}
          </Field>
          <Field label={t("accessCampaigns.moveReason")}>
            {(fid) => <Input id={fid} required value={move.reason} onChange={(event) => setMove({ ...move, reason: event.target.value })} />}
          </Field>
          <Button type="submit" size="sm" variant="outline" loading={act.busy}>
            {t("accessCampaigns.move")}
          </Button>
        </form>
      ) : null}
    </section>
  );
}

const newReview = { name: "", scope: "department", value: "", every: "3", window: "14", escalate: "", reviewers: "manager", named: "", undecided: "leave" };

function Create({ onCreated }: { onCreated: () => void }) {
  const { t } = useTranslation();
  const act = useAct();
  const [form, setForm] = useState(newReview);
  const set = (change: Partial<typeof newReview>) => setForm((held) => ({ ...held, ...change }));
  const needsValue = form.scope === "department" || form.scope === "application";
  const names = form.named
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const rules =
    form.reviewers === "named"
      ? [{ kind: "named", subjects: names }]
      : form.reviewers === "owner"
        ? [{ kind: "owner" }]
        : [{ kind: "manager" }, { kind: "owner" }];
  return (
    <form
      className="grid max-w-xl gap-3 rounded-md border border-border p-4"
      onSubmit={(event) => {
        event.preventDefault();
        void act.run(async () => {
          await accessCampaignApi.create({
            name: form.name,
            scope: { type: form.scope, value: needsValue ? form.value : undefined },
            reviewers: rules,
            every_months: Number(form.every),
            window_days: Number(form.window),
            undecided: form.undecided,
            escalate_to: form.escalate.trim(),
          });
          setForm(newReview);
          onCreated();
          return t("accessCampaigns.created");
        });
      }}
    >
      <h2 className="text-body font-semibold">{t("accessCampaigns.create")}</h2>
      <Field label={t("accessCampaigns.name")}>
        {(id) => <Input id={id} required maxLength={100} value={form.name} onChange={(event) => set({ name: event.target.value })} />}
      </Field>
      <Field label={t("accessCampaigns.scope")}>
        {(id) => (
          <Select id={id} value={form.scope} onChange={(event) => set({ scope: event.target.value })}>
            <option value="organization">{t("accessCampaigns.scope.organization")}</option>
            <option value="department">{t("accessCampaigns.scope.department")}</option>
            <option value="application">{t("accessCampaigns.scope.application")}</option>
            <option value="administrators">{t("accessCampaigns.scope.administrators")}</option>
          </Select>
        )}
      </Field>
      {needsValue ? (
        <Field label={t("accessCampaigns.scopeValue")}>
          {(id) => <Input id={id} required value={form.value} onChange={(event) => set({ value: event.target.value })} />}
        </Field>
      ) : null}
      <Field label={t("accessCampaigns.reviewers")}>
        {(id) => (
          <Select id={id} value={form.reviewers} onChange={(event) => set({ reviewers: event.target.value })}>
            <option value="manager">{t("accessCampaigns.reviewers.manager")}</option>
            <option value="owner">{t("accessCampaigns.reviewers.owner")}</option>
            <option value="named">{t("accessCampaigns.reviewers.named")}</option>
          </Select>
        )}
      </Field>
      {form.reviewers === "named" ? (
        <Field label={t("accessCampaigns.named")}>
          {(id) => <Input id={id} required value={form.named} onChange={(event) => set({ named: event.target.value })} />}
        </Field>
      ) : null}
      <Field label={t("accessCampaigns.every")}>
        {(id) => <Input id={id} type="number" min={0} max={24} value={form.every} onChange={(event) => set({ every: event.target.value })} />}
      </Field>
      <Field label={t("accessCampaigns.window")}>
        {(id) => <Input id={id} type="number" min={1} max={180} value={form.window} onChange={(event) => set({ window: event.target.value })} />}
      </Field>
      <Field label={t("accessCampaigns.escalate")}>
        {(id) => <Input id={id} required value={form.escalate} onChange={(event) => set({ escalate: event.target.value })} />}
      </Field>
      <Field label={t("accessCampaigns.undecided")}>
        {(id) => (
          <Select id={id} value={form.undecided} onChange={(event) => set({ undecided: event.target.value })}>
            <option value="leave">{t("accessCampaigns.undecided.leave")}</option>
            <option value="withdraw">{t("accessCampaigns.undecided.withdraw")}</option>
          </Select>
        )}
      </Field>
      <Failure error={act.error} />
      {act.done ? (
        <p role="status" className="text-sm">
          {act.done}
        </p>
      ) : null}
      <div>
        <Button type="submit" size="sm" loading={act.busy}>
          {t("accessCampaigns.create")}
        </Button>
      </div>
    </form>
  );
}

function Reviews() {
  const { t } = useTranslation();
  const day = useDay();
  const list = useRead(accessCampaignApi.campaigns, "campaigns");
  const act = useAct();
  const [open, setOpen] = useState("");
  const change = (work: () => Promise<string | void>) =>
    act.run(async () => {
      await work();
      list.reload();
    });
  const campaign = (c: AccessCampaign) => (
    <section key={c.id} aria-label={c.definition.name} className="grid gap-2 rounded-md border border-border p-4 text-sm">
      <h2 className="font-semibold">{c.definition.name}</h2>
      <p className="text-muted-foreground">
        {t(`accessCampaigns.scope.${c.definition.scope.type as "organization"}`)} {c.definition.scope.value}
        {c.stopped_at || c.next_start ? " · " : ""}
        {c.stopped_at ? t("accessCampaigns.stopped") : c.next_start ? t("accessCampaigns.next", { date: day(c.next_start) }) : ""}
      </p>
      {c.rounds?.map((r) => (
        <div key={r.id} className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => setOpen(r.id)}>
            {t("accessCampaigns.open", { number: r.number })}
          </Button>
          {r.counts ? (
            <span>
              {t("accessCampaigns.counts", {
                rows: r.counts.rows,
                waiting: r.counts.waiting,
                kept: r.counts.kept,
                withdrawn: r.counts.withdrawn,
                excepted: r.counts.excepted,
                gone: r.counts.proven_gone,
                open: r.counts.still_open,
              })}
            </span>
          ) : null}
        </div>
      ))}
      {!c.stopped_at ? (
        <div className="flex gap-2">
          <Button
            size="sm"
            variant="outline"
            loading={act.busy}
            onClick={() =>
              void change(async () => {
                const round = await accessCampaignApi.start(c.id);
                setOpen(round.id);
              })
            }
          >
            {t("accessCampaigns.startNow")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void change(() => accessCampaignApi.stop(c.id).then(() => undefined))}>
            {t("accessCampaigns.stop")}
          </Button>
        </div>
      ) : null}
    </section>
  );
  return (
    <div className="grid gap-4">
      <Failure error={list.error ?? act.error} />
      {list.data && list.data.items.length === 0 ? <p className="text-sm text-muted-foreground">{t("accessCampaigns.reviews.empty")}</p> : null}
      {list.data?.items.map(campaign)}
      {open ? <Round key={open} id={open} onChange={list.reload} /> : null}
      <Create onCreated={list.reload} />
    </div>
  );
}

function Exceptions() {
  const { t } = useTranslation();
  const day = useDay();
  const list = useRead(accessCampaignApi.exceptions, "exceptions");
  const act = useAct();
  const [form, setForm] = useState<Record<string, { reason: string; ends: string }>>({});
  const items = list.data?.items ?? [];
  const answer = (id: string, what: "renew" | "end") =>
    act.run(async () => {
      const f = form[id] ?? { reason: "", ends: "" };
      await accessCampaignApi.answer(id, {
        answer: what,
        reason: f.reason,
        ends_at: what === "renew" && f.ends ? new Date(`${f.ends}T23:59:59Z`).toISOString() : undefined,
      });
      list.reload();
    });
  return (
    <div className="grid gap-4">
      <Failure error={list.error ?? act.error} />
      {list.data && items.length === 0 ? <p className="text-sm text-muted-foreground">{t("accessCampaigns.exceptions.empty")}</p> : null}
      {items.map((x) => (
        <section key={x.id} aria-label={x.display_name} className="grid gap-1 rounded-md border border-border p-4 text-sm">
          <h2 className="font-semibold">{x.display_name}</h2>
          <p>
            {x.reason} · {x.control} · {x.accountable} · {t("accessCampaigns.grantedBy")} {x.granted_by} · {t("accessCampaigns.endsAt")} {day(x.ends_at)}
          </p>
          {x.ended_at ? (
            <p className="text-muted-foreground">{t("accessCampaigns.ended", { reason: x.end_reason ?? "" })}</p>
          ) : (
            <div className="flex flex-wrap items-end gap-3">
              {x.asked_at ? <strong>{t("accessCampaigns.asked")}</strong> : null}
              <Field label={t("accessCampaigns.answerReason")}>
                {(id) => (
                  <Input
                    id={id}
                    value={form[x.id]?.reason ?? ""}
                    onChange={(event) => setForm({ ...form, [x.id]: { ends: form[x.id]?.ends ?? "", reason: event.target.value } })}
                  />
                )}
              </Field>
              <Field label={t("accessCampaigns.newEnd")}>
                {(id) => (
                  <Input
                    id={id}
                    type="date"
                    value={form[x.id]?.ends ?? ""}
                    onChange={(event) => setForm({ ...form, [x.id]: { reason: form[x.id]?.reason ?? "", ends: event.target.value } })}
                  />
                )}
              </Field>
              <Button size="sm" variant="outline" onClick={() => void answer(x.id, "renew")}>
                {t("accessCampaigns.renew")}
              </Button>
              <Button size="sm" variant="outline" onClick={() => void answer(x.id, "end")}>
                {t("accessCampaigns.end")}
              </Button>
            </div>
          )}
        </section>
      ))}
    </div>
  );
}

function Away() {
  const { t } = useTranslation();
  const day = useDay();
  const list = useRead(accessCampaignApi.delegations, "delegations");
  const act = useAct();
  const [form, setForm] = useState({ reviewer: "", delegate: "", until: "", reason: "" });
  const items = list.data?.items ?? [];
  const change = (work: () => Promise<unknown>) =>
    act.run(async () => {
      await work();
      list.reload();
    });
  return (
    <div className="grid gap-4">
      <Failure error={list.error ?? act.error} />
      {list.data && items.length === 0 ? <p className="text-sm text-muted-foreground">{t("accessCampaigns.away.empty")}</p> : null}
      {items.length > 0 ? (
        <Table
          label={t("accessCampaigns.away.label")}
          head={[
            t("accessCampaigns.reviewer"),
            t("accessCampaigns.delegate"),
            t("accessCampaigns.away.until"),
            t("accessCampaigns.reason"),
            t("accessCampaigns.outcome"),
          ]}
        >
          {items.map((d) => (
            <tr key={d.id}>
              <td>{d.reviewer}</td>
              <td>{d.delegate}</td>
              <td>{day(d.until)}</td>
              <td>{d.reason}</td>
              <td>
                {d.active ? (
                  <Button size="sm" variant="outline" onClick={() => void change(() => accessCampaignApi.endDelegation(d.id))}>
                    {t("accessCampaigns.away.endIt")}
                  </Button>
                ) : null}
              </td>
            </tr>
          ))}
        </Table>
      ) : null}
      <form
        className="grid max-w-xl gap-3 rounded-md border border-border p-4"
        onSubmit={(event) => {
          event.preventDefault();
          void change(() =>
            accessCampaignApi.delegate({
              reviewer: form.reviewer.trim() || undefined,
              delegate: form.delegate.trim(),
              until: new Date(`${form.until}T23:59:59Z`).toISOString(),
              reason: form.reason,
            }),
          );
        }}
      >
        <Field label={t("accessCampaigns.away.for")}>
          {(id) => <Input id={id} value={form.reviewer} onChange={(event) => setForm({ ...form, reviewer: event.target.value })} />}
        </Field>
        <Field label={t("accessCampaigns.delegate")}>
          {(id) => <Input id={id} required value={form.delegate} onChange={(event) => setForm({ ...form, delegate: event.target.value })} />}
        </Field>
        <Field label={t("accessCampaigns.away.until")}>
          {(id) => <Input id={id} type="date" required value={form.until} onChange={(event) => setForm({ ...form, until: event.target.value })} />}
        </Field>
        <Field label={t("accessCampaigns.away.why")}>
          {(id) => <Input id={id} required value={form.reason} onChange={(event) => setForm({ ...form, reason: event.target.value })} />}
        </Field>
        <div>
          <Button type="submit" size="sm" loading={act.busy}>
            {t("accessCampaigns.away.add")}
          </Button>
        </div>
      </form>
    </div>
  );
}

export function AccessCampaigns() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<(typeof tabs)[number]>("queue");
  return (
    <div className="grid gap-4">
      <PageHeader title={t("accessCampaigns.title")} description={t("accessCampaigns.description")} />
      <PageTabs
        tabs={tabs.map((id) => ({ id, label: t(`accessCampaigns.tab.${id}`) }))}
        active={tab}
        onChange={(id) => setTab(id as (typeof tabs)[number])}
        ariaLabel={t("accessCampaigns.tabs")}
        idPrefix="access-campaigns"
      />
      <div role="tabpanel" id={`access-campaigns-panel-${tab}`} aria-labelledby={`access-campaigns-tab-${tab}`}>
        {tab === "queue" ? <Queue /> : null}
        {tab === "reviews" ? <Reviews /> : null}
        {tab === "exceptions" ? <Exceptions /> : null}
        {tab === "away" ? <Away /> : null}
      </div>
    </div>
  );
}
