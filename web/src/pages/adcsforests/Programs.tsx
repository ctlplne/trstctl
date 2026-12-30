// SPDX-License-Identifier: BUSL-1.1

import { useAuth } from "@/auth/AuthProvider";
import { Can, useCan } from "@/components/rbac";
import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { LoadingState } from "@/components/StatePrimitives";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { decodeIssuer, encodeIssuer, endpointIssuers, sourceLabel } from "@/lib/endpointIssuers";
import { useExternalCAChoices } from "@/lib/useExternalCAChoices";
import { useApiQuery } from "@/lib/query";
import type { ADCSForest, ADCSGroup, ADCSGroupView, ADCSProgram, ADCSProgramPreview, ADCSProgramSummary, ADCSRetirement, ADCSSite } from "@/lib/api-types.gen";
import { adcsForestsApi } from "../../lib/adcsForestsApi";
import { Field, Outcome, ReachLine, Scroll, message, useAct, useAt } from "./common";

export function Programs({ forests }: { forests: ADCSForest[] }) {
  const { t } = useTranslation();
  const canRead = useCan("certs:read");
  const canPlan = useCan("discovery:write");
  const canChooseIssuer = useCan("issuers:read");
  const [programs, setPrograms] = useState<ADCSProgramSummary[] | null>(null);
  const [open, setOpen] = useState("");
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    adcsForestsApi.programs().then(
      (page) => setPrograms(page.items),
      (err: unknown) => setError(message(err)),
    );
  }, []);
  useEffect(reload, [reload]);
  return (
    <section className="grid gap-4" aria-labelledby="adcs-programs">
      <h2 id="adcs-programs" className="text-body font-semibold">
        {t("adcsForests.programs")}
      </h2>
      <Outcome error={error} />
      {!programs && !error ? <LoadingState>{t("adcsForests.loading")}</LoadingState> : null}
      {programs?.length === 0 ? <p className="text-sm text-muted-foreground">{t("adcsForests.noPrograms")}</p> : null}
      {!canRead ? <p className="text-sm text-muted-foreground">{t("adcsForests.needsCertRead")}</p> : null}
      {programs?.map((p) =>
        canRead ? (
          <div key={p.id} className="grid gap-3">
            <div>
              <Button size="sm" variant="outline" aria-expanded={open === p.id} onClick={() => setOpen(open === p.id ? "" : p.id)}>
                {t("adcsForests.open", { name: p.name })}
              </Button>
            </div>
            {open === p.id ? (
              <Program
                id={p.id}
                onRemoved={() => {
                  setOpen("");
                  reload();
                }}
              />
            ) : null}
          </div>
        ) : (
          <div key={p.id} className="grid gap-1 text-sm">
            <h3 className="font-medium">{p.name}</h3>
            <p className="text-muted-foreground">{t("adcsForests.madeBy", { who: p.created_by })}</p>
          </div>
        ),
      )}
      {canRead && !canPlan ? <p className="text-sm text-muted-foreground">{t("adcsForests.needsDiscoveryWrite")}</p> : null}
      {canRead && canPlan && !canChooseIssuer ? <p className="text-sm text-muted-foreground">{t("adcsForests.needsIssuerRead")}</p> : null}
      {canRead && canPlan && canChooseIssuer && programs ? <NewProgram forests={forests} onDone={reload} /> : null}
    </section>
  );
}

function Program({ id, onRemoved }: { id: string; onRemoved: () => void }) {
  const { t } = useTranslation();
  const at = useAt();
  const act = useAct();
  const [program, setProgram] = useState<ADCSProgram | null>(null);
  const [preview, setPreview] = useState<ADCSProgramPreview | null>(null);
  const [retirement, setRetirement] = useState<ADCSRetirement | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [removing, setRemoving] = useState(false);
  const canAudit = useCan("audit:read");
  const canIssue = useCan("certs:issue");
  const mounted = useRef(false);
  const reload = useCallback(() => {
    adcsForestsApi.program(id).then(
      (value) => {
        setProgram(value);
        setError(null);
      },
      (err: unknown) => setError(message(err)),
    );
  }, [id]);
  // A role or tenant change unmounts this reader. An earlier command may
  // finish afterwards. Do not fetch details or download evidence then.
  useEffect(() => {
    mounted.current = true;
    reload();
    return () => {
      mounted.current = false;
    };
  }, [reload]);
  if (error) return <Outcome error={error} />;
  if (!program) return <LoadingState>{t("adcsForests.loading")}</LoadingState>;
  const change = (work: () => Promise<string | void>) =>
    act.run(async () => {
      try {
        return await work();
      } finally {
        if (mounted.current) reload();
      }
    });
  const download = () =>
    act.run(async () => {
      const evidence = await adcsForestsApi.evidence(id);
      if (!mounted.current) return;
      const url = URL.createObjectURL(new Blob([JSON.stringify(evidence)], { type: "application/json" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = "forest-migration-evidence.json";
      link.click();
      URL.revokeObjectURL(url);
      return t("adcsForests.evidenceSaved");
    });
  return (
    <div className="grid gap-4 rounded-md border p-4">
      <h3 className="font-medium">{program.name}</h3>
      <p className="text-sm text-muted-foreground">{t("adcsForests.madeBy", { who: program.created_by })}</p>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={reload}>
          {t("adcsForests.reload")}
        </Button>
        <Button size="sm" variant="outline" loading={act.busy} onClick={() => void change(async () => setPreview(await adcsForestsApi.preview(id)))}>
          {t("adcsForests.preview")}
        </Button>
        <Button size="sm" variant="outline" onClick={() => void change(async () => setRetirement(await adcsForestsApi.retirement(id)))}>
          {t("adcsForests.retirement")}
        </Button>
        {canAudit ? (
          <Button size="sm" variant="outline" onClick={() => void download()}>
            {t("adcsForests.evidence")}
          </Button>
        ) : null}
        <Can permission="discovery:write">
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              removing
                ? void act.run(async () => {
                    await adcsForestsApi.removeProgram(id);
                    if (mounted.current) onRemoved();
                  })
                : setRemoving(true)
            }
          >
            {removing ? t("adcsForests.confirmRemove", { name: program.name }) : t("adcsForests.remove", { name: program.name })}
          </Button>
        </Can>
      </div>
      {!canAudit ? <p className="text-sm text-muted-foreground">{t("adcsForests.needsAudit")}</p> : null}
      {!canIssue ? <p className="text-sm text-muted-foreground">{t("adcsForests.needsIssue")}</p> : null}
      <Outcome error={act.error} done={act.done} />
      {program.windows.map((w) => (
        <div key={w.wave} className="grid gap-3">
          <h4 className="font-medium">
            {t("adcsForests.wave", {
              wave: w.wave,
              from: at(w.from),
              until: at(w.until),
            })}
          </h4>
          {canIssue ? (
            <div>
              <Button
                size="sm"
                loading={act.busy}
                onClick={() =>
                  void change(async () => {
                    const result = await adcsForestsApi.start(id, w.wave);
                    setPreview(null);
                    return result.groups
                      .map((g) =>
                        g.started
                          ? t("adcsForests.started", {
                              group: g.group,
                              sites: g.sites,
                            })
                          : t("adcsForests.notStarted", {
                              group: g.group,
                              why: g.detail ?? "",
                            }),
                      )
                      .join(" ");
                  })
                }
              >
                {t("adcsForests.startWave", { wave: w.wave })}
              </Button>
            </div>
          ) : null}
          {program.groups
            .filter((g) => g.wave === w.wave)
            .map((g) => (
              <Group key={g.id} program={id} group={g} preview={preview?.groups.find((x) => x.id === g.id)} change={change} busy={act.busy} />
            ))}
        </div>
      ))}
      {retirement ? <Retirement program={id} groups={program.groups} data={retirement} onChange={setRetirement} /> : null}
    </div>
  );
}

function Sites({ label, sites }: { label: string; sites: ADCSSite[] }) {
  const { t } = useTranslation();
  if (!sites.length) return null;
  return (
    <div className="text-sm">
      <p>{label}</p>
      <ul className="list-disc pl-5">
        {sites.map((s) => (
          <li key={`${s.move_id ?? ""}${s.key}${s.place}`} className="break-all">
            {t("adcsForests.site", {
              name: s.name,
              place: s.place,
              state: s.state.replace(/_/g, " "),
            })}{" "}
            {s.detail}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Group({
  program,
  group,
  preview,
  change,
  busy,
}: {
  program: string;
  group: ADCSGroupView;
  preview?: ADCSProgramPreview["groups"][number];
  change: (work: () => Promise<string | void>) => Promise<void>;
  busy: boolean;
}) {
  const { t } = useTranslation();
  const [reason, setReason] = useState("");
  const { user } = useAuth();
  // The API derives approvals:review from certs:issue. A reviewer in a
  // different domain cannot decide a certificate migration.
  const named = !!user?.subject && user.subject === group.approver;
  const mayDecide = named && (group.state === "waiting_approval" || group.state === "approved" || group.state === "refused");
  const decide = (approve: boolean) =>
    change(async () => {
      await adcsForestsApi.decide(program, group.id, approve, reason, group.digest);
      setReason("");
      return approve ? t("adcsForests.approved") : t("adcsForests.refused");
    });
  return (
    <section className="grid gap-2 rounded-md border p-3" aria-label={group.name}>
      <h5 className="font-medium">{group.name}</h5>
      <p className="break-all text-sm">
        {t("adcsForests.groupLine", {
          forest: group.forest,
          ca: group.ca_config,
          approver: group.approver,
        })}{" "}
        <strong>{t(`adcsForests.state.${group.state}` as "adcsForests.state.approved")}</strong> {group.why}
      </p>
      <ReachLine reach={group.reach} />
      <Sites label={t("adcsForests.toMove")} sites={group.to_move} />
      <Sites label={t("adcsForests.moved")} sites={group.moved} />
      <Sites label={t("adcsForests.cannotMove")} sites={group.cannot_move} />
      {group.unplaced ? <p className="text-sm">{t("adcsForests.unplacedCount", { count: group.unplaced })}</p> : null}
      {group.held ? <p className="text-sm">{t("adcsForests.held", { count: group.held })}</p> : null}
      {preview ? (
        <div className="text-sm">
          <p>{preview.can_start ? t("adcsForests.canStart") : t("adcsForests.cannotStart", { why: preview.why ?? "" })}</p>
          {preview.plan_note ? <p>{preview.plan_note}</p> : null}
          {preview.shared_names?.map((note) => (
            <p key={note}>{note}</p>
          ))}
          <ul className="list-disc pl-5">
            {preview.planned.map((s) => (
              <li key={s.key} className="break-all">
                {s.name}: {s.movable ? t("adcsForests.willMove") : s.reason}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <Can permission="certs:issue">
        {!named ? <p className="text-sm text-muted-foreground">{t("adcsForests.namedApprover", { who: group.approver })}</p> : null}
        {mayDecide || group.moved.length > 0 ? (
          <Field label={t("adcsForests.reason", { group: group.name })}>
            {(id) => <Input id={id} maxLength={200} value={reason} onChange={(e) => setReason(e.target.value)} />}
          </Field>
        ) : null}
        <div className="flex flex-wrap gap-2">
          {mayDecide ? (
            <>
              <Button size="sm" variant="outline" loading={busy} onClick={() => void decide(true)}>
                {t("adcsForests.approve", { group: group.name })}
              </Button>
              <Button size="sm" variant="outline" onClick={() => void decide(false)}>
                {t("adcsForests.refuse", { group: group.name })}
              </Button>
            </>
          ) : null}
          {group.state === "needs_attention" || group.state === "moving" ? (
            <Button size="sm" variant="outline" onClick={() => void change(async () => void (await adcsForestsApi.continue(program, group.id)))}>
              {t("adcsForests.continue", { group: group.name })}
            </Button>
          ) : null}
          {group.moved.length ? (
            <Button size="sm" variant="outline" onClick={() => void change(async () => void (await adcsForestsApi.rollback(program, group.id, reason)))}>
              {t("adcsForests.rollback", { group: group.name })}
            </Button>
          ) : null}
        </div>
      </Can>
    </section>
  );
}

function Retirement({
  program,
  groups,
  data,
  onChange,
}: {
  program: string;
  groups: ADCSGroupView[];
  data: ADCSRetirement;
  onChange: (next: ADCSRetirement) => void;
}) {
  const { user } = useAuth();
  const { t } = useTranslation();
  const at = useAt();
  const act = useAct();
  const [reasons, setReasons] = useState<Record<string, string>>({});
  return (
    <section className="grid gap-4" aria-label={t("adcsForests.retirement")}>
      <h4 className="font-medium">{t("adcsForests.retirement")}</h4>
      <Outcome error={act.error} />
      {data.authorities.map((a) => {
        const label = t("adcsForests.leftAt", { ca: a.ca_config });
        const approver = groups.find((g) => g.forest_id === a.forest_id && g.ca_config === a.ca_config)?.approver;
        const mayAccept = !!approver && user?.subject === approver;
        return (
          <div key={`${a.forest_id}${a.ca_config}`} className="grid gap-2 text-sm">
            <h5 className="break-all font-medium">
              {a.forest}: {a.ca_config}
            </h5>
            {a.retired_at ? (
              <p>
                {t("adcsForests.retiredAt", {
                  time: at(a.retired_at),
                  who: a.retired_by ?? "",
                })}
              </p>
            ) : null}
            {a.issued_since_retirement ? (
              <p className="text-destructive">
                {t("adcsForests.issuedSince", {
                  count: a.issued_since_retirement,
                })}
              </p>
            ) : null}
            <ul className="grid gap-1">
              {a.criteria.map((c) => (
                <li key={c.name}>
                  <strong>{c.met ? t("adcsForests.met") : t("adcsForests.notMet")}</strong> {c.detail} {c.step}
                </li>
              ))}
            </ul>
            {a.remaining.length ? (
              <Scroll label={label}>
                <thead>
                  <tr>
                    <th scope="col">{t("adcsForests.name")}</th>
                    <th scope="col">{t("adcsForests.installed")}</th>
                    <th scope="col">{t("adcsForests.leaveHead")}</th>
                  </tr>
                </thead>
                <tbody>
                  {a.remaining.map((r) => {
                    const key = `${a.forest_id}${a.ca_config}${r.serial}`;
                    return (
                      <tr key={r.serial}>
                        <td className="break-all">{r.common_name}</td>
                        <td className="break-all">{r.places.join("; ") || t("adcsForests.unplaced")}</td>
                        <td>
                          {r.accepted_reason ? (
                            t("adcsForests.accepted", {
                              who: r.accepted_by ?? "",
                              reason: r.accepted_reason,
                            })
                          ) : mayAccept ? (
                            <Can permission="certs:issue">
                              <div className="flex flex-wrap items-end gap-2">
                                <Field
                                  label={t("adcsForests.leaveReason", {
                                    name: r.common_name ?? r.serial,
                                  })}
                                >
                                  {(id) => (
                                    <Input
                                      id={id}
                                      maxLength={500}
                                      value={reasons[key] ?? ""}
                                      onChange={(e) =>
                                        setReasons({
                                          ...reasons,
                                          [key]: e.target.value,
                                        })
                                      }
                                    />
                                  )}
                                </Field>
                                <Button
                                  size="sm"
                                  variant="outline"
                                  onClick={() =>
                                    void act.run(async () =>
                                      onChange(await adcsForestsApi.accept(program, a.forest_id, a.ca_config, r.serial, reasons[key] ?? "")),
                                    )
                                  }
                                >
                                  {t("adcsForests.accept")}
                                </Button>
                              </div>
                            </Can>
                          ) : (
                            (approver ?? null)
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </Scroll>
            ) : null}
            <Can permission="certs:issue">
              {a.ready ? (
                <div>
                  <Button size="sm" onClick={() => void act.run(async () => onChange(await adcsForestsApi.retire(program, a.forest_id, a.ca_config)))}>
                    {t("adcsForests.retire", { ca: a.ca_config })}
                  </Button>
                </div>
              ) : null}
            </Can>
          </div>
        );
      })}
    </section>
  );
}

interface Draft {
  forest: string;
  ca: string;
  issuer: string;
  approver: string;
  wave: string;
}

const emptyGroup: Draft = {
  forest: "",
  ca: "",
  issuer: "",
  approver: "",
  wave: "1",
};

function NewProgram({ forests, onDone }: { forests: ADCSForest[]; onDone: () => void }) {
  const { t } = useTranslation();
  const act = useAct();
  const privateCAs = useApiQuery(["adcs-private-cas"], ({ signal }) => api.caAuthorities({ signal }), { retry: false });
  const external = useExternalCAChoices(["adcs-forests"]);
  const issuers = endpointIssuers(external.items, privateCAs.data?.items ?? []).filter((i) => i.available);
  const [name, setName] = useState("");
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");
  const [connector, setConnector] = useState("");
  const [groups, setGroups] = useState<Draft[]>([emptyGroup]);
  const set = (index: number, patch: Partial<Draft>) => setGroups(groups.map((g, i) => (i === index ? { ...g, ...patch } : g)));
  const submit = () =>
    act.run(async () => {
      const waves = [...new Set(groups.map((g) => Number(g.wave)))];
      const plan: ADCSGroup[] = groups.map((g) => {
        const issuer = decodeIssuer(g.issuer);
        if (!issuer) throw new Error(t("adcsForests.chooseIssuer"));
        return {
          forest_id: g.forest,
          ca_config: g.ca,
          issuer_source: issuer.source,
          issuer_id: issuer.id,
          approver: g.approver,
          wave: Number(g.wave),
          connector: connector || undefined,
          confirm_found_sites: connector ? true : undefined,
        };
      });
      const saved = await adcsForestsApi.save({
        name,
        groups: plan,
        windows: waves.map((wave) => ({
          wave,
          from: new Date(from).toISOString(),
          until: new Date(until).toISOString(),
        })),
      });
      setName("");
      setGroups([emptyGroup]);
      onDone();
      return t("adcsForests.saved", { name: saved.name });
    });
  return (
    <form
      className="grid max-w-3xl gap-3"
      aria-label={t("adcsForests.newProgram")}
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <h3 className="font-medium">{t("adcsForests.newProgram")}</h3>
      <Field label={t("adcsForests.programName")}>
        {(id) => <Input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}
      </Field>
      <Field label={t("adcsForests.from")}>
        {(id) => <Input id={id} type="datetime-local" required value={from} onChange={(e) => setFrom(e.target.value)} />}
      </Field>
      <Field label={t("adcsForests.until")}>
        {(id) => <Input id={id} type="datetime-local" required value={until} onChange={(e) => setUntil(e.target.value)} />}
      </Field>
      <Field label={t("adcsForests.connector")}>
        {(id) => (
          <Select id={id} value={connector} onChange={(e) => setConnector(e.target.value)}>
            <option value="">{t("adcsForests.connectorNone")}</option>
            {["nginx", "apache", "haproxy", "iis"].map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </Select>
        )}
      </Field>
      {groups.map((g, i) => (
        <fieldset key={i} className="grid gap-2 rounded-md border p-3">
          <legend className="text-sm font-medium">{t("adcsForests.group", { number: i + 1 })}</legend>
          <Field label={t("adcsForests.forest")}>
            {(id) => (
              <Select id={id} required value={g.forest} onChange={(e) => set(i, { forest: e.target.value, ca: "" })}>
                <option value="">{t("adcsForests.chooseForest")}</option>
                {forests.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("adcsForests.authority")}>
            {(id) => (
              <Select id={id} required value={g.ca} onChange={(e) => set(i, { ca: e.target.value })}>
                <option value="">{t("adcsForests.chooseAuthority")}</option>
                {forests
                  .find((f) => f.id === g.forest)
                  ?.ca_configs.map((ca) => (
                    <option key={ca} value={ca}>
                      {ca}
                    </option>
                  ))}
              </Select>
            )}
          </Field>
          <Field label={t("adcsForests.issuer")}>
            {(id) => (
              <Select id={id} required value={g.issuer} onChange={(e) => set(i, { issuer: e.target.value })}>
                <option value="">{t("adcsForests.chooseIssuer")}</option>
                {issuers.map((issuer) => (
                  <option key={encodeIssuer(issuer)} value={encodeIssuer(issuer)}>
                    {issuer.name} ({sourceLabel(issuer.source, t)})
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("adcsForests.approver")}>
            {(id) => <Input id={id} required value={g.approver} onChange={(e) => set(i, { approver: e.target.value })} />}
          </Field>
          <Field label={t("adcsForests.waveNumber")}>
            {(id) => <Input id={id} type="number" min={1} required value={g.wave} onChange={(e) => set(i, { wave: e.target.value })} />}
          </Field>
        </fieldset>
      ))}
      <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" variant="outline" onClick={() => setGroups([...groups, emptyGroup])}>
          {t("adcsForests.addGroup")}
        </Button>
        <Button type="submit" size="sm" loading={act.busy}>
          {t("adcsForests.save")}
        </Button>
      </div>
      <Outcome error={act.error} done={act.done} />
    </form>
  );
}
