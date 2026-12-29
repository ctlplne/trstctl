// SPDX-License-Identifier: LicenseRef-trstctl-EE
/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table overflow regions need keyboard focus for horizontal scrolling. */

import { useCallback, useEffect, useId, useState, type FormEvent, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { PageHeader } from "@/components/PageHeader";
import { PageTabs } from "@/components/PageTabs";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { apiProblemMessage } from "@/lib/apiProblem";
import { casesApi, type CaseDetail } from "../lib/casesApi";

const tabs = ["sessions", "timeline", "notes", "team", "review"] as const;
type Tab = (typeof tabs)[number];

const names = (value: string) =>
  value
    .split(",")
    .map((name) => name.trim())
    .filter(Boolean);

function save(name: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/** useRead reads once per key and again when reload is called. */
function useRead<T>(read: () => Promise<T>, key: string) {
  const { t } = useTranslation();
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [turn, setTurn] = useState(0);
  useEffect(() => {
    let live = true;
    setError(null);
    read().then(
      (value) => live && setData(value),
      (err: unknown) => {
        if (!live) return;
        setData(null);
        setError(apiProblemMessage(err, t("pamCases.failed")));
      },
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
function useAct(after: () => void) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const run = async (change: () => Promise<unknown>, said = t("pamCases.saved")) => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      await change();
      setDone(said);
      after();
    } catch (err) {
      setError(apiProblemMessage(err, t("pamCases.failed")));
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, done, run };
}

type Act = ReturnType<typeof useAct>;

function Outcome({ act }: { act: Act }) {
  const { t } = useTranslation();
  return (
    <>
      {act.error ? <ErrorState title={t("pamCases.failed")}>{act.error}</ErrorState> : null}
      {act.done ? (
        <p role="status" className="text-sm">
          {act.done}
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

const submit = (run: () => void) => (event: FormEvent) => {
  event.preventDefault();
  run();
};

function OpenForm({ opened }: { opened: (id: string) => void }) {
  const { t } = useTranslation();
  const [form, setForm] = useState({
    title: "",
    reason: "",
    investigators: "",
    subjects: "",
  });
  const act = useAct(() => undefined);
  const set = (key: keyof typeof form) => (event: { target: { value: string } }) => setForm({ ...form, [key]: event.target.value });
  return (
    <form
      className="grid max-w-2xl gap-3"
      onSubmit={submit(
        () =>
          void act.run(async () => {
            const out = await casesApi.open({
              title: form.title,
              reason: form.reason,
              investigators: names(form.investigators),
              subjects: names(form.subjects),
            });
            opened(out.id);
          }),
      )}
    >
      <h2 className="text-body font-semibold">{t("pamCases.open")}</h2>
      <Field label={t("pamCases.title.label")}>{(id) => <Input id={id} required value={form.title} onChange={set("title")} />}</Field>
      <Field label={t("pamCases.reason")}>{(id) => <Textarea id={id} required value={form.reason} onChange={set("reason")} />}</Field>
      <Field label={t("pamCases.investigators")}>{(id) => <Input id={id} value={form.investigators} onChange={set("investigators")} />}</Field>
      <Field label={t("pamCases.subjects")}>{(id) => <Input id={id} value={form.subjects} onChange={set("subjects")} />}</Field>
      <Outcome act={act} />
      <Button type="submit" size="sm" loading={act.busy} className="justify-self-start">
        {t("pamCases.openButton")}
      </Button>
    </form>
  );
}

function Sessions({ c, act }: { c: CaseDetail; act: Act }) {
  const { t } = useTranslation();
  const [session, setSession] = useState("");
  const [installation, setInstallation] = useState("");
  const [why, setWhy] = useState("");
  const frozen = c.state !== "open";
  return (
    <div className="grid gap-4">
      {c.sessions.length === 0 ? <p className="text-sm text-muted-foreground">{t("pamCases.noSessions")}</p> : null}
      {c.sessions.length > 0 ? (
        <Table
          label={t("pamCases.tab.sessions")}
          head={[t("pamCases.session"), t("pamCases.target"), t("pamCases.holder"), t("pamCases.recording"), ...(c.may_change ? [t("pamCases.action")] : [])]}
        >
          {c.sessions.map((s) => (
            <tr key={s.id}>
              <td className="break-all">{s.id}</td>
              <td>
                {s.withheld ?? s.target_type} {s.target_id}
              </td>
              <td>{s.holder}</td>
              <td>{[s.recording, s.held ? t("pamCases.held") : ""].filter(Boolean).join(", ")}</td>
              {c.may_change ? (
                <td>
                  <Button size="sm" variant="outline" disabled={frozen || act.busy} onClick={() => void act.run(() => casesApi.unlink(c.id, s.id))}>
                    {t("pamCases.remove")}
                  </Button>
                </td>
              ) : null}
            </tr>
          ))}
        </Table>
      ) : null}
      {c.holds.length > 0 ? (
        <section className="grid gap-1 text-sm">
          <h2 className="text-body font-semibold">{t("pamCases.holds")}</h2>
          <ul className="list-disc pl-5">
            {c.holds.map((hold) => (
              <li key={hold.session_id} className="break-all">
                {hold.session_id}: {hold.meaning}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {frozen ? <p className="text-sm text-muted-foreground">{t("pamCases.frozen")}</p> : null}
      {c.holds.length === 0 ? <p className="text-sm text-muted-foreground">{t("pamCases.noHolds")}</p> : null}
      <div className="flex flex-wrap items-end gap-2">
        {c.may_change ? (
          <Button size="sm" variant="outline" disabled={act.busy} onClick={() => void act.run(() => casesApi.hold(c.id))}>
            {t("pamCases.hold")}
          </Button>
        ) : null}
        {c.may_release_holds && c.holds.length > 0 ? (
          <>
            <Field label={t("pamCases.releaseReason")}>{(id) => <Input id={id} value={why} onChange={(e) => setWhy(e.target.value)} />}</Field>
            <Button size="sm" variant="outline" disabled={act.busy} onClick={() => void act.run(() => casesApi.release(c.id, why))}>
              {t("pamCases.release")}
            </Button>
          </>
        ) : null}
      </div>
      {c.may_change ? (
        <form className="flex flex-wrap items-end gap-2" onSubmit={submit(() => void act.run(() => casesApi.link(c.id, session.trim())))}>
          <Field label={t("pamCases.sessionID")}>{(id) => <Input id={id} required value={session} onChange={(e) => setSession(e.target.value)} />}</Field>
          <Button type="submit" size="sm" disabled={frozen} loading={act.busy}>
            {t("pamCases.link")}
          </Button>
        </form>
      ) : null}
      <section className="grid max-w-2xl gap-2 text-sm">
        <h2 className="text-body font-semibold">{t("pamCases.elsewhere")}</h2>
        <p className="text-muted-foreground">{t("pamCases.elsewhereHelp")}</p>
        {c.evidence.length > 0 ? (
          <ul className="list-disc pl-5">
            {c.evidence.map((e) => (
              <li key={e.id} className="break-all">
                {e.installation}: {e.session_id}
              </li>
            ))}
          </ul>
        ) : null}
        {c.may_change ? (
          <>
            <Field label={t("pamCases.installationID")}>
              {(id) => <Input id={id} value={installation} onChange={(e) => setInstallation(e.target.value)} />}
            </Field>
            <Field label={t("pamCases.recordingFile")}>
              {(id) => (
                <input
                  id={id}
                  type="file"
                  accept="application/json"
                  disabled={frozen || !installation.trim()}
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    if (!file) return;
                    void act.run(async () => {
                      const saved = JSON.parse(await file.text()) as Record<string, unknown>;
                      return casesApi.evidence(c.id, {
                        ...saved,
                        installation_id: installation.trim(),
                      });
                    });
                    event.target.value = "";
                  }}
                />
              )}
            </Field>
          </>
        ) : null}
      </section>
    </div>
  );
}

function Timeline({ c }: { c: CaseDetail }) {
  const { locale, timeZone, t } = useTranslation();
  const [output, setOutput] = useState(false);
  const read = useRead(() => casesApi.timeline(c.id, output), `${c.id}:${c.revision}:${output}`);
  const [line, setLine] = useState({ at: "", text: "" });
  const act = useAct(read.reload);
  return (
    <div className="grid gap-4">
      <label className="flex items-center gap-2 text-sm">
        <Checkbox checked={output} onChange={(event) => setOutput(event.target.checked)} />
        {t("pamCases.output")}
      </label>
      {read.error ? <ErrorState title={t("pamCases.failed")}>{read.error}</ErrorState> : null}
      {!read.data && !read.error ? <LoadingState>{t("pamCases.loading")}</LoadingState> : null}
      {read.data ? (
        <>
          {read.data.left_out.length > 0 ? (
            <section className="grid gap-1 text-sm">
              <h2 className="text-body font-semibold">{t("pamCases.leftOut")}</h2>
              <ul className="list-disc pl-5 text-muted-foreground">
                {read.data.left_out.map((sentence) => (
                  <li key={sentence} className="break-all">
                    {sentence}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
          <Table label={t("pamCases.tab.timeline")} head={[t("pamCases.when"), t("pamCases.source"), t("pamCases.what"), t("pamCases.who")]}>
            {read.data.items.map((item, index) => (
              <tr key={index}>
                <td className="whitespace-nowrap">{formatDateTime(item.at, { locale, timeZone })}</td>
                <td>{item.source}</td>
                <td className="break-words">{item.text}</td>
                <td>{item.by}</td>
              </tr>
            ))}
          </Table>
        </>
      ) : null}
      {c.state === "open" ? (
        <form
          className="grid max-w-2xl gap-2"
          onSubmit={submit(
            () =>
              void act.run(() =>
                casesApi.line(c.id, {
                  happened_at: new Date(line.at).toISOString(),
                  text: line.text,
                }),
              ),
          )}
        >
          <h2 className="text-body font-semibold">{t("pamCases.addLine")}</h2>
          <Field label={t("pamCases.happenedAt")}>
            {(id) => <Input id={id} type="datetime-local" required value={line.at} onChange={(e) => setLine({ ...line, at: e.target.value })} />}
          </Field>
          <Field label={t("pamCases.what")}>
            {(id) => <Textarea id={id} required value={line.text} onChange={(e) => setLine({ ...line, text: e.target.value })} />}
          </Field>
          <Outcome act={act} />
          <Button type="submit" size="sm" loading={act.busy} className="justify-self-start">
            {t("pamCases.addLine")}
          </Button>
        </form>
      ) : null}
    </div>
  );
}

function Notes({ c }: { c: CaseDetail }) {
  const { locale, timeZone, t } = useTranslation();
  const read = useRead(() => casesApi.notes(c.id), c.id);
  const [note, setNote] = useState({ body: "", readers: "" });
  const act = useAct(read.reload);
  return (
    <div className="grid max-w-3xl gap-4">
      {read.error ? <ErrorState title={t("pamCases.failed")}>{read.error}</ErrorState> : null}
      {read.data?.items.map((n) => (
        <article key={n.id} className="grid gap-1 text-sm">
          <p className="text-caption text-muted-foreground">
            {t("pamCases.noteBy", {
              author: n.author,
              at: formatDateTime(n.added_at, { locale, timeZone }),
            })}{" "}
            {n.whole_team ? t("pamCases.forTeam") : t("pamCases.forReaders", { readers: n.readers.join(", ") })}
          </p>
          <p className="whitespace-pre-wrap">{n.body}</p>
        </article>
      ))}
      {read.data && read.data.withheld > 0 ? (
        <p className="text-sm text-muted-foreground">{t("pamCases.withheldNotes", { count: read.data.withheld })}</p>
      ) : null}
      {c.state !== "closed" ? (
        <form
          className="grid gap-2"
          onSubmit={submit(
            () =>
              void act.run(async () => {
                await casesApi.note(c.id, {
                  body: note.body,
                  readers: names(note.readers),
                });
                setNote({ body: "", readers: "" });
              }),
          )}
        >
          <Field label={t("pamCases.note")}>
            {(id) => <Textarea id={id} required value={note.body} onChange={(e) => setNote({ ...note, body: e.target.value })} />}
          </Field>
          <Field label={t("pamCases.readers")}>
            {(id) => <Input id={id} value={note.readers} onChange={(e) => setNote({ ...note, readers: e.target.value })} />}
          </Field>
          <Outcome act={act} />
          <Button type="submit" size="sm" loading={act.busy} className="justify-self-start">
            {t("pamCases.addNote")}
          </Button>
        </form>
      ) : null}
    </div>
  );
}

function Team({ c, act }: { c: CaseDetail; act: Act }) {
  const { locale, timeZone, t } = useTranslation();
  const [person, setPerson] = useState({ subject: "", role: "investigator" });
  return (
    <div className="grid gap-4">
      <Table label={t("pamCases.tab.team")} head={[t("pamCases.who"), t("pamCases.role"), ...(c.may_manage_team ? [t("pamCases.action")] : [])]}>
        {c.people.map((p) => (
          <tr key={`${p.role}:${p.subject}`}>
            <td>
              {p.subject}
              {p.cannot_read?.length ? (
                <p className="text-caption text-muted-foreground">
                  {t("pamCases.cannotRead", {
                    parts: p.cannot_read.join("; "),
                  })}
                </p>
              ) : null}
            </td>
            <td>{t(`pamCases.role.${p.role as "lead" | "investigator" | "reviewer" | "subject"}`)}</td>
            {c.may_manage_team ? (
              <td>
                {p.role === "lead" ? null : (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={act.busy}
                    onClick={() =>
                      void act.run(() =>
                        casesApi.person(c.id, {
                          subject: p.subject,
                          role: p.role,
                          remove: true,
                        }),
                      )
                    }
                  >
                    {t("pamCases.remove")}
                  </Button>
                )}
              </td>
            ) : null}
          </tr>
        ))}
      </Table>
      {c.may_manage_team ? (
        <form className="flex flex-wrap items-end gap-2" onSubmit={submit(() => void act.run(() => casesApi.person(c.id, person)))}>
          <Field label={t("pamCases.name")}>
            {(id) => <Input id={id} required value={person.subject} onChange={(e) => setPerson({ ...person, subject: e.target.value })} />}
          </Field>
          <Field label={t("pamCases.role")}>
            {(id) => (
              <Select id={id} value={person.role} onChange={(e) => setPerson({ ...person, role: e.target.value })}>
                {(["investigator", "reviewer", "subject", "lead"] as const).map((role) => (
                  <option key={role} value={role}>
                    {t(`pamCases.role.${role}`)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Button type="submit" size="sm" loading={act.busy}>
            {t("pamCases.addPerson")}
          </Button>
        </form>
      ) : null}
      {c.looks.length > 0 ? (
        <>
          <h2 className="text-body font-semibold">{t("pamCases.looks")}</h2>
          <Table label={t("pamCases.looks")} head={[t("pamCases.when"), t("pamCases.who"), t("pamCases.what"), t("pamCases.refused")]}>
            {c.looks.map((look, index) => (
              <tr key={index}>
                <td className="whitespace-nowrap">{formatDateTime(look.at, { locale, timeZone })}</td>
                <td>{look.by}</td>
                <td>{look.what}</td>
                <td>{look.refused.length}</td>
              </tr>
            ))}
          </Table>
        </>
      ) : null}
    </div>
  );
}

function Review({ c, act }: { c: CaseDetail; act: Act }) {
  const { t } = useTranslation();
  const [form, setForm] = useState({
    finding: c.finding ?? "",
    done: c.done ?? "",
    open_items: c.open_items ?? "",
  });
  const [decision, setDecision] = useState({
    comment: "",
    holds: "keep",
    alone: false,
  });
  const [reason, setReason] = useState("");
  const [recipient, setRecipient] = useState("");
  const decide = (accept: boolean) =>
    void act.run(() =>
      casesApi.review(c.id, {
        accept,
        comment: decision.comment,
        holds: c.holds.length > 0 ? (decision.holds as "keep" | "release") : undefined,
        single_operator: decision.alone,
        revision: c.revision,
      }),
    );
  return (
    <div className="grid max-w-3xl gap-6">
      {c.review_comment ? (
        <p className="text-sm">
          {t("pamCases.reviewSaid", {
            by: c.reviewed_by ?? "",
            comment: c.review_comment,
          })}
        </p>
      ) : null}
      {c.single_operator_review ? <p className="text-sm">{t("pamCases.reviewedAlone")}</p> : null}
      {c.state === "open" ? (
        <form className="grid gap-2" onSubmit={submit(() => void act.run(() => casesApi.submit(c.id, { ...form, revision: c.revision })))}>
          {(["finding", "done", "open_items"] as const).map((key) => (
            <Field key={key} label={t(`pamCases.${key}`)}>
              {(id) => <Textarea id={id} required value={form[key]} onChange={(e) => setForm({ ...form, [key]: e.target.value })} />}
            </Field>
          ))}
          <Button type="submit" size="sm" loading={act.busy} className="justify-self-start">
            {t("pamCases.submit")}
          </Button>
        </form>
      ) : (
        <dl className="grid gap-2 text-sm">
          {(["finding", "done", "open_items"] as const).map((key) => (
            <div key={key}>
              <dt className="font-semibold">{t(`pamCases.${key}`)}</dt>
              <dd className="whitespace-pre-wrap">{c[key]}</dd>
            </div>
          ))}
        </dl>
      )}
      {c.state === "in_review" ? (
        <div className="grid gap-2">
          <Field label={t("pamCases.comment")}>
            {(id) => <Textarea id={id} value={decision.comment} onChange={(e) => setDecision({ ...decision, comment: e.target.value })} />}
          </Field>
          {c.holds.length > 0 ? (
            <Field label={t("pamCases.holdsChoice")}>
              {(id) => (
                <Select id={id} value={decision.holds} onChange={(e) => setDecision({ ...decision, holds: e.target.value })}>
                  <option value="keep">{t("pamCases.keep")}</option>
                  <option value="release">{t("pamCases.releaseChoice")}</option>
                </Select>
              )}
            </Field>
          ) : null}
          {c.may_review_alone ? (
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={decision.alone} onChange={(e) => setDecision({ ...decision, alone: e.target.checked })} />
              {t("pamCases.alone")}
            </label>
          ) : null}
          <div className="flex gap-2">
            <Button size="sm" loading={act.busy} onClick={() => decide(true)}>
              {t("pamCases.accept")}
            </Button>
            <Button size="sm" variant="outline" loading={act.busy} onClick={() => decide(false)}>
              {t("pamCases.return")}
            </Button>
          </div>
        </div>
      ) : null}
      {c.state === "closed" ? (
        <form className="flex flex-wrap items-end gap-2" onSubmit={submit(() => void act.run(() => casesApi.reopen(c.id, reason)))}>
          <Field label={t("pamCases.reopenReason")}>{(id) => <Input id={id} required value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
          <Button type="submit" size="sm" variant="outline" loading={act.busy}>
            {t("pamCases.reopen")}
          </Button>
        </form>
      ) : null}
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={submit(
          () => void act.run(async () => save("case-export.json", JSON.stringify(await casesApi.export(c.id, recipient))), t("pamCases.exported")),
        )}
      >
        <Field label={t("pamCases.recipient")}>{(id) => <Input id={id} required value={recipient} onChange={(e) => setRecipient(e.target.value)} />}</Field>
        <Button type="submit" size="sm" variant="outline" loading={act.busy}>
          {t("pamCases.export")}
        </Button>
      </form>
    </div>
  );
}

function Detail({ id, back }: { id: string; back: () => void }) {
  const { t } = useTranslation();
  const read = useRead(() => casesApi.get(id), id);
  const act = useAct(read.reload);
  const [tab, setTab] = useState<Tab>("sessions");
  const c = read.data;
  return (
    <div className="grid gap-4">
      <Button size="sm" variant="outline" onClick={back} className="justify-self-start">
        {t("pamCases.all")}
      </Button>
      {read.error ? <ErrorState title={t("pamCases.failed")}>{read.error}</ErrorState> : null}
      {!c && !read.error ? <LoadingState>{t("pamCases.loading")}</LoadingState> : null}
      {c ? (
        <>
          <div className="grid gap-1">
            <h2 className="text-body font-semibold">{c.title}</h2>
            <p className="text-sm text-muted-foreground">
              {t(`pamCases.state.${c.state}`)}. {t("pamCases.ledBy", { lead: c.lead })}
            </p>
            {c.reason ? <p className="text-sm">{c.reason}</p> : null}
          </div>
          <Outcome act={act} />
          {c.member ? (
            <>
              <PageTabs
                idPrefix="case"
                ariaLabel={t("pamCases.tabs")}
                active={tab}
                onChange={(next) => setTab(next as Tab)}
                tabs={tabs.map((key) => ({
                  id: key,
                  label: t(`pamCases.tab.${key}`),
                }))}
              />
              <div role="tabpanel" id={`case-panel-${tab}`} aria-labelledby={`case-tab-${tab}`}>
                {tab === "sessions" ? <Sessions c={c} act={act} /> : null}
                {tab === "timeline" ? <Timeline c={c} /> : null}
                {tab === "notes" ? <Notes c={c} /> : null}
                {tab === "team" ? <Team c={c} act={act} /> : null}
                {tab === "review" ? <Review key={c.revision} c={c} act={act} /> : null}
              </div>
            </>
          ) : (
            <>
              <p className="text-sm">{t("pamCases.notMember")}</p>
              <Team c={c} act={act} />
            </>
          )}
        </>
      ) : null}
    </div>
  );
}

export function Cases() {
  const { locale, timeZone, t } = useTranslation();
  const [query, setQuery] = useSearchParams();
  const id = query.get("case") ?? "";
  const list = useRead(casesApi.list, `list:${id}`);
  const open = (next: string) => setQuery(next ? { case: next } : {});
  return (
    <section aria-labelledby="cases-heading" className="grid gap-4">
      <PageHeader titleId="cases-heading" title={t("nav.item.accessCases")} description={t("pamCases.description")} />
      {id ? (
        <Detail key={id} id={id} back={() => open("")} />
      ) : (
        <>
          {list.error ? <ErrorState title={t("pamCases.failed")}>{list.error}</ErrorState> : null}
          {!list.data && !list.error ? <LoadingState>{t("pamCases.loading")}</LoadingState> : null}
          {list.data && list.data.items.length === 0 ? <p className="text-sm text-muted-foreground">{t("pamCases.none")}</p> : null}
          {list.data && list.data.items.length > 0 ? (
            <Table
              label={t("nav.item.accessCases")}
              head={[t("pamCases.title.label"), t("pamCases.stateHead"), t("pamCases.lead"), t("pamCases.opened"), t("pamCases.tab.sessions")]}
            >
              {list.data.items.map((item) => (
                <tr key={item.id}>
                  <td>
                    <Button variant="ghost" size="sm" onClick={() => open(item.id)}>
                      {item.title}
                    </Button>
                  </td>
                  <td>{t(`pamCases.state.${item.state}`)}</td>
                  <td>{item.lead}</td>
                  <td>{formatDateTime(item.opened_at, { locale, timeZone })}</td>
                  <td>{item.sessions}</td>
                </tr>
              ))}
            </Table>
          ) : null}
          {list.data ? <OpenForm opened={open} /> : null}
        </>
      )}
    </section>
  );
}
