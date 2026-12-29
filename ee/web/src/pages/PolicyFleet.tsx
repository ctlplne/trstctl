// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { useCallback, useEffect, useId, useState, type ReactNode } from "react";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import {
  policyFleetApi as api,
  type PolicyCenter,
  type PolicyExemption,
  type PolicyKeep,
  type PolicyPreview,
  type PolicyRef,
  type PolicyRelease,
  type PolicyRollout,
  type PolicySite,
} from "../lib/policyFleetApi";

const allKinds = [
  "profiles",
  "policy",
  "issuers",
  "deployment_targets",
  "notification_channels",
  "report_schedules",
  "members",
  "owners",
  "agent_roles",
  "secret_projects",
] as const;

function message(err: unknown): string {
  const text = err instanceof Error ? err.message : String(err);
  try {
    const problem = JSON.parse(text) as { detail?: string };
    return problem.detail ?? text;
  } catch {
    return text;
  }
}

/** useAct runs one change at a time, keeps its failure and then reads again. */
function useAct(reload: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(
    async (change: () => Promise<unknown>) => {
      setBusy(true);
      setError(null);
      try {
        await change();
        reload();
      } catch (err) {
        setError(message(err));
      } finally {
        setBusy(false);
      }
    },
    [reload],
  );
  return { busy, error, run };
}

function Failure({ error }: { error: string | null }) {
  const { t } = useTranslation();
  return error ? <ErrorState title={t("policyFleet.failed")}>{error}</ErrorState> : null;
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

function Text({ label, value, onChange, type }: { label: string; value: string; onChange: (value: string) => void; type?: string }) {
  return <Field label={label}>{(id) => <Input id={id} type={type} autoComplete="off" value={value} onChange={(e) => onChange(e.target.value)} />}</Field>;
}

/** save gives the person a document to carry to the other installation. */
function save(name: string, document_: unknown) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(document_, null, 2)], {
      type: "application/json",
    }),
  );
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/** FileButton reads one carried document and hands it on. */
function FileInput({ label, onDocument }: { label: string; onDocument: (document_: unknown) => void }) {
  return (
    <Field label={label}>
      {(id) => (
        <Input
          id={id}
          type="file"
          accept="application/json"
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) void file.text().then((text) => onDocument(JSON.parse(text)));
            event.target.value = "";
          }}
        />
      )}
    </Field>
  );
}

function useObjectName() {
  const { t } = useTranslation();
  return (r: PolicyRef) => `${t(`policyFleet.object.${r.kind}` as "policyFleet.object.profile")} ${r.key}`.trim();
}

function useKindNames() {
  const { t } = useTranslation();
  return (kinds: string[]) => kinds.map((k) => t(`policyFleet.kind.${k}` as "policyFleet.kind.profiles")).join(", ");
}

export function PolicyFleet() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<"send" | "receive">("send");
  return (
    <div className="grid gap-6">
      <PageHeader title={t("policyFleet.title")} description={t("policyFleet.description")} />
      <div className="flex flex-wrap gap-2">
        {(["send", "receive"] as const).map((value) => (
          <Button key={value} size="sm" variant={tab === value ? "default" : "outline"} aria-pressed={tab === value} onClick={() => setTab(value)}>
            {t(`policyFleet.tab.${value}`)}
          </Button>
        ))}
      </div>
      {tab === "send" ? <Send /> : <Receive />}
    </div>
  );
}

/** useRead loads once and again on request. */
function useRead<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    load().then(
      (value) => {
        setData(value);
        setError(null);
      },
      (err: unknown) => setError(message(err)),
    );
  }, [load]);
  useEffect(reload, [reload]);
  return { data, error, reload };
}

async function readSend() {
  const [releases, sites, rollouts] = await Promise.all([api.releases(), api.sites(), api.rollouts()]);
  return {
    releases: releases.items,
    sites: sites.items,
    rollouts: rollouts.items,
  };
}

function Send() {
  const { t } = useTranslation();
  const { data, error, reload } = useRead(readSend);
  if (!data) return error ? <Failure error={error} /> : <LoadingState>{t("policyFleet.loading")}</LoadingState>;
  return (
    <div className="grid gap-6">
      <Failure error={error} />
      <Releases releases={data.releases} reload={reload} />
      <Sites sites={data.sites} reload={reload} />
      <Rollouts rollouts={data.rollouts} releases={data.releases} sites={data.sites} reload={reload} />
      <div>
        <Button size="sm" variant="outline" onClick={reload}>
          {t("policyFleet.reload")}
        </Button>
      </div>
    </div>
  );
}

function Releases({ releases, reload }: { releases: PolicyRelease[]; reload: () => void }) {
  const { t } = useTranslation();
  const act = useAct(reload);
  const kinds = useKindNames();
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [name, setName] = useState("");
  const [set, setSet] = useState("");
  return (
    <section className="grid gap-3" aria-label={t("policyFleet.releases")}>
      <h2 className="text-body font-semibold">{t("policyFleet.releases")}</h2>
      <Failure error={act.error} />
      {releases.length === 0 ? <p className="text-sm text-muted-foreground">{t("policyFleet.releases.none")}</p> : null}
      {releases.map((r) => (
        <div key={r.id} className="grid gap-2 rounded-md border p-4 text-sm">
          <h3 className="font-semibold">{t("policyFleet.release.line", { number: r.number, name: r.name })}</h3>
          <p>
            {r.state === "draft"
              ? t("policyFleet.release.draft")
              : t("policyFleet.release.published", {
                  maker: r.created_by,
                  approver: r.approved_by ?? "",
                })}
          </p>
          <p className="text-muted-foreground">{t("policyFleet.release.kinds", { kinds: kinds(r.kinds) })}</p>
          {r.state === "draft" ? (
            <div className="flex flex-wrap items-end gap-2">
              <Text
                label={t("policyFleet.release.reason", { number: r.number })}
                value={reasons[r.id] ?? ""}
                onChange={(value) => setReasons({ ...reasons, [r.id]: value })}
              />
              <Button size="sm" loading={act.busy} onClick={() => void act.run(() => api.publish(r.id, reasons[r.id] ?? ""))}>
                {t("policyFleet.release.publish")}
              </Button>
            </div>
          ) : null}
        </div>
      ))}
      <div className="grid max-w-2xl gap-2">
        <h3 className="text-sm font-semibold">{t("policyFleet.draft")}</h3>
        <Text label={t("policyFleet.draft.name")} value={name} onChange={setName} />
        <Field label={t("policyFleet.draft.set")}>{(id) => <Textarea id={id} rows={8} value={set} onChange={(e) => setSet(e.target.value)} />}</Field>
        <div>
          <Button
            size="sm"
            variant="outline"
            loading={act.busy}
            onClick={() =>
              void act.run(async () => {
                let parsed: unknown;
                try {
                  parsed = JSON.parse(set);
                } catch {
                  throw new Error(t("policyFleet.draft.bad"));
                }
                await api.draft(name, parsed);
                setName("");
                setSet("");
              })
            }
          >
            {t("policyFleet.draft.do")}
          </Button>
        </div>
      </div>
    </section>
  );
}

function Sites({ sites, reload }: { sites: PolicySite[]; reload: () => void }) {
  const { locale, timeZone, t } = useTranslation();
  const act = useAct(reload);
  const object = useObjectName();
  const [card, setCard] = useState<{
    name: string;
    value: { enrollment_id: string; fingerprint: string };
  } | null>(null);
  const [installations, setInstallations] = useState<{ id: string; name: string }[]>([]);
  const [installation, setInstallation] = useState("");
  const [centerName, setCenterName] = useState("");
  const [reader, setReader] = useState("");
  const at = (value?: string) => (value ? formatDateTime(value, { locale, timeZone }) : t("policyFleet.site.never"));
  useEffect(() => {
    api.installations().then(
      (page) => setInstallations(page.items),
      () => setInstallations([]),
    );
  }, [sites]);
  const showCard = async (site: PolicySite) =>
    setCard({
      name: site.name,
      value: (await api.siteCard(site.id)) as {
        enrollment_id: string;
        fingerprint: string;
      },
    });
  return (
    <section className="grid gap-3" aria-label={t("policyFleet.sites")}>
      <h2 className="text-body font-semibold">{t("policyFleet.sites")}</h2>
      <Failure error={act.error} />
      {sites.length === 0 ? <p className="text-sm text-muted-foreground">{t("policyFleet.sites.none")}</p> : null}
      {sites.map((s) => (
        <div key={s.id} className="grid gap-2 rounded-md border p-4 text-sm">
          <h3 className="font-semibold">{s.name}</h3>
          <p role="status">
            {t(`policyFleet.state.${s.state}` as "policyFleet.state.applied")}. {s.why}
          </p>
          <p>
            {s.follows ? t("policyFleet.site.follows", { number: s.follows }) : t("policyFleet.site.followsNone")}.{" "}
            {t("policyFleet.site.heard", { when: at(s.heard_at) })}
          </p>
          {s.drift.length > 0 ? (
            <p>
              {t("policyFleet.site.drift", {
                names: s.drift.map(object).join(", "),
              })}
            </p>
          ) : null}
          {s.failed_objects.map((f) => (
            <p key={f.kind + f.key} className="text-destructive">
              {t("policyFleet.site.failed", {
                name: object(f),
                error: f.error ?? "",
              })}
            </p>
          ))}
          {s.exemptions
            .filter((e) => !e.closed)
            .map((e) => (
              <p key={e.id}>
                {t("policyFleet.site.exemption", {
                  name: object(e.object),
                  until: at(e.ends_at),
                  owner: e.accountable_owner,
                  reason: e.reason,
                })}
              </p>
            ))}
          <div className="flex flex-wrap items-end gap-2">
            <Button size="sm" variant="outline" onClick={() => void act.run(() => showCard(s))}>
              {t("policyFleet.site.card")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => void act.run(() => api.removeSite(s.id))}>
              {t("policyFleet.site.remove", { name: s.name })}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() =>
                void act.run(async () => {
                  const value = (await api.siteCard(s.id)) as {
                    enrollment_id: string;
                  };
                  save(`offer-${s.name}.json`, await api.offer(value.enrollment_id));
                })
              }
            >
              {t("policyFleet.site.offer")}
            </Button>
            <FileInput
              label={t("policyFleet.site.report", { name: s.name })}
              onDocument={(document_) =>
                void act.run(async () => {
                  const value = (await api.siteCard(s.id)) as {
                    enrollment_id: string;
                  };
                  await api.receiveReport(value.enrollment_id, document_);
                })
              }
            />
          </div>
        </div>
      ))}
      {card ? (
        <div className="grid gap-2 text-sm">
          <p>
            {t("policyFleet.site.cardHelp", {
              name: card.name,
              fingerprint: card.value.fingerprint,
            })}
          </p>
          <Textarea aria-label={t("policyFleet.site.card")} readOnly rows={8} value={JSON.stringify(card.value)} />
        </div>
      ) : null}
      <div className="grid max-w-2xl gap-2">
        <h3 className="text-sm font-semibold">{t("policyFleet.site.add")}</h3>
        <Field label={t("policyFleet.site.installation")}>
          {(id) => (
            <Select id={id} value={installation} onChange={(e) => setInstallation(e.target.value)}>
              <option value="">{t("policyFleet.site.installation")}</option>
              {installations
                .filter((i) => !sites.some((s) => s.id === i.id))
                .map((i) => (
                  <option key={i.id} value={i.id}>
                    {i.name}
                  </option>
                ))}
            </Select>
          )}
        </Field>
        <Text label={t("policyFleet.site.centerName")} value={centerName} onChange={setCenterName} />
        <Text label={t("policyFleet.site.reader")} value={reader} onChange={setReader} />
        <div>
          <Button
            size="sm"
            variant="outline"
            loading={act.busy}
            onClick={() =>
              void act.run(async () => {
                const value = (await api.addSite(installation, centerName, reader)) as { enrollment_id: string; fingerprint: string };
                setCard({
                  name: installations.find((i) => i.id === installation)?.name ?? "",
                  value,
                });
                setInstallation("");
              })
            }
          >
            {t("policyFleet.site.addDo")}
          </Button>
        </div>
      </div>
    </section>
  );
}

function Rollouts({ rollouts, releases, sites, reload }: { rollouts: PolicyRollout[]; releases: PolicyRelease[]; sites: PolicySite[]; reload: () => void }) {
  const { t } = useTranslation();
  const act = useAct(reload);
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [release, setRelease] = useState("");
  const [stages, setStages] = useState<Record<string, string>>({});
  const nameOf = (id: string) => sites.find((s) => s.id === id)?.name ?? id;
  const releaseName = (id: string) => releases.find((r) => r.id === id)?.name ?? id;
  return (
    <section className="grid gap-3" aria-label={t("policyFleet.rollouts")}>
      <h2 className="text-body font-semibold">{t("policyFleet.rollouts")}</h2>
      <Failure error={act.error} />
      {rollouts.map((r) => {
        const reason = reasons[r.id] ?? "";
        const offered = r.stages.slice(0, r.open_stages).flat();
        const active = r.state !== "taken_back";
        return (
          <div key={r.id} className="grid gap-2 rounded-md border p-4 text-sm">
            <h3 className="font-semibold">
              {t("policyFleet.rollout.line", {
                name: releaseName(r.release_id),
                open: r.open_stages,
                stages: r.stages.length,
              })}
            </h3>
            <p role="status">
              {t(`policyFleet.state.rollout.${r.state}`)}. {r.why}
            </p>
            {r.stages.map((stage, index) => (
              <p key={index}>
                {t("policyFleet.rollout.sites", {
                  number: index + 1,
                  names: stage.map(nameOf).join(", "),
                })}
              </p>
            ))}
            {active ? (
              <>
                <Text
                  label={t("policyFleet.rollout.reason", {
                    name: releaseName(r.release_id),
                  })}
                  value={reason}
                  onChange={(value) => setReasons({ ...reasons, [r.id]: value })}
                />
                <div className="flex flex-wrap gap-2">
                  {r.state === "running" && r.open_stages < r.stages.length ? (
                    <Button size="sm" onClick={() => void act.run(() => api.advance(r.id, reason))}>
                      {t("policyFleet.rollout.advance")}
                    </Button>
                  ) : null}
                  {r.state === "running" ? (
                    <Button size="sm" variant="outline" onClick={() => void act.run(() => api.pause(r.id))}>
                      {t("policyFleet.rollout.pause")}
                    </Button>
                  ) : null}
                  {r.state === "paused" || r.state === "halted" ? (
                    <Button size="sm" variant="outline" onClick={() => void act.run(() => api.resume(r.id, reason))}>
                      {t("policyFleet.rollout.resume")}
                    </Button>
                  ) : null}
                  <Button size="sm" variant="outline" onClick={() => void act.run(() => api.takeBack(r.id, [], reason))}>
                    {t("policyFleet.rollout.takeBack")}
                  </Button>
                  {offered.map((site) => (
                    <Button key={"back" + site} size="sm" variant="outline" onClick={() => void act.run(() => api.takeBack(r.id, [site], reason))}>
                      {t("policyFleet.rollout.takeBackOne", {
                        name: nameOf(site),
                      })}
                    </Button>
                  ))}
                  {offered.map((site) => (
                    <Button key={"out" + site} size="sm" variant="outline" onClick={() => void act.run(() => api.leaveOut(r.id, site, reason))}>
                      {t("policyFleet.rollout.leaveOut", {
                        name: nameOf(site),
                      })}
                    </Button>
                  ))}
                </div>
              </>
            ) : null}
          </div>
        );
      })}
      <div className="grid max-w-2xl gap-2">
        <h3 className="text-sm font-semibold">{t("policyFleet.rollout.new")}</h3>
        <Field label={t("policyFleet.rollout.release")}>
          {(id) => (
            <Select id={id} value={release} onChange={(e) => setRelease(e.target.value)}>
              <option value="">{t("policyFleet.rollout.release")}</option>
              {releases
                .filter((r) => r.state === "published")
                .map((r) => (
                  <option key={r.id} value={r.id}>
                    {t("policyFleet.release.line", {
                      number: r.number,
                      name: r.name,
                    })}
                  </option>
                ))}
            </Select>
          )}
        </Field>
        {sites.map((s) => (
          <Field key={s.id} label={t("policyFleet.rollout.stage", { name: s.name })}>
            {(id) => (
              <Select id={id} value={stages[s.id] ?? ""} onChange={(e) => setStages({ ...stages, [s.id]: e.target.value })}>
                <option value="">{t("policyFleet.rollout.notPart")}</option>
                {sites.map((_, index) => (
                  <option key={index} value={String(index + 1)}>
                    {t("policyFleet.rollout.stageN", { number: index + 1 })}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        ))}
        <div>
          <Button
            size="sm"
            variant="outline"
            loading={act.busy}
            onClick={() => {
              const grouped = sites.map((_, index) => sites.filter((s) => stages[s.id] === String(index + 1)).map((s) => s.id)).filter((x) => x.length > 0);
              void act.run(() => api.start(release, grouped));
            }}
          >
            {t("policyFleet.rollout.start")}
          </Button>
        </div>
      </div>
    </section>
  );
}

async function readReceive() {
  const [centers, exemptions] = await Promise.all([api.centers(), api.exemptions()]);
  return { centers: centers.items, exemptions: exemptions.items };
}

function Receive() {
  const { t } = useTranslation();
  const { data, error, reload } = useRead(readReceive);
  if (!data) return error ? <Failure error={error} /> : <LoadingState>{t("policyFleet.loading")}</LoadingState>;
  return (
    <div className="grid gap-6">
      <Failure error={error} />
      {data.centers.length === 0 ? <p className="text-sm text-muted-foreground">{t("policyFleet.centers.none")}</p> : null}
      {data.centers.map((c) => (
        <Center key={c.id} center={c} reload={reload} />
      ))}
      <Exemptions exemptions={data.exemptions} reload={reload} />
      <Accept reload={reload} />
      <div>
        <Button size="sm" variant="outline" onClick={reload}>
          {t("policyFleet.reload")}
        </Button>
      </div>
    </div>
  );
}

function KindBoxes({ legend, value, onChange }: { legend: string; value: string[]; onChange: (value: string[]) => void }) {
  const { t } = useTranslation();
  return (
    <fieldset className="grid gap-1 text-sm">
      <legend>{legend}</legend>
      {allKinds.map((k) => (
        <label key={k} className="flex items-center gap-2">
          <input type="checkbox" checked={value.includes(k)} onChange={(e) => onChange(e.target.checked ? [...value, k] : value.filter((x) => x !== k))} />
          {t(`policyFleet.kind.${k}`)}
        </label>
      ))}
    </fieldset>
  );
}

function Center({ center, reload }: { center: PolicyCenter; reload: () => void }) {
  const { t } = useTranslation();
  const act = useAct(reload);
  const object = useObjectName();
  const kindNames = useKindNames();
  const [preview, setPreview] = useState<PolicyPreview | null>(null);
  const [keep, setKeep] = useState<Record<string, PolicyKeep>>({});
  // Exempted objects that the person puts back to what the release says.
  const [putBack, setPutBack] = useState<Record<string, PolicyRef>>({});
  const [reason, setReason] = useState("");
  const [kinds, setKinds] = useState(center.kinds);
  const [ending, setEnding] = useState(false);
  const refOf = (r: PolicyRef) => ({
    kind: r.kind,
    key: r.kind === "policy" ? "" : r.key,
  });
  const look = (kept: Record<string, PolicyKeep>, back: Record<string, PolicyRef>) =>
    api
      .preview(
        center.id,
        Object.values(kept).map(({ kind, key }) => ({ kind, key })),
        Object.values(back),
      )
      .then(setPreview);
  const toggle = (r: PolicyRef, on: boolean) => {
    const ref = refOf(r);
    const rowId = ref.kind + "/" + ref.key;
    const next = { ...keep };
    const back = { ...putBack };
    const exempted = preview?.exempted.some((e) => e.kind === ref.kind && e.key === ref.key) || Boolean(back[rowId]);
    delete next[rowId];
    delete back[rowId];
    if (on && !exempted) next[rowId] = { ...ref, accountable_owner: "", reason: "", compensating_control: "", ends_at: "" };
    if (!on && exempted) back[rowId] = ref;
    setKeep(next);
    setPutBack(back);
    void act.run(() => look(next, back));
  };
  const change = (id: string, patch: Partial<PolicyKeep>) => setKeep({ ...keep, [id]: { ...keep[id], ...patch } });
  const takeBack = center.offer_action === "take_back";
  return (
    <section className="grid gap-3 rounded-md border p-4 text-sm" aria-label={center.name}>
      <h2 className="text-body font-semibold">{center.name}</h2>
      <p className="text-muted-foreground">
        {t("policyFleet.center.fingerprint", {
          fingerprint: center.key_fingerprint,
        })}
      </p>
      <p className="text-muted-foreground">{t("policyFleet.center.kinds", { kinds: kindNames(center.kinds) })}</p>
      {center.ended_at ? <p>{t("policyFleet.center.ended")}</p> : null}
      <p role="status">
        {t(`policyFleet.state.${center.state}` as "policyFleet.state.applied")}. {center.why}
      </p>
      <p>
        {center.offer_release
          ? t("policyFleet.center.offer", {
              number: center.offer_release,
              name: center.offer_name ?? "",
              maker: center.created_by ?? "",
              approver: center.approved_by ?? "",
            })
          : t("policyFleet.center.noOffer")}
      </p>
      {takeBack ? (
        <p>
          {t("policyFleet.center.takeBack", {
            number: center.offer_release ?? 0,
          })}
        </p>
      ) : null}
      {center.offer_action === "hold" ? <p>{t("policyFleet.center.hold")}</p> : null}
      {center.follows ? (
        <p>
          {t("policyFleet.center.follows", {
            number: center.follows,
            name: center.follows_name ?? "",
          })}
        </p>
      ) : null}
      {center.items
        .filter((i) => i.error)
        .map((i) => (
          <p key={i.kind + i.key} className="text-destructive">
            {t("policyFleet.site.failed", {
              name: object(i),
              error: i.error ?? "",
            })}
          </p>
        ))}
      {center.drift.length > 0 ? (
        <p>
          {t("policyFleet.center.drift", {
            names: center.drift.map(object).join(", "),
          })}
        </p>
      ) : null}
      {center.last_error ? <p className="text-destructive">{center.last_error}</p> : null}
      <Failure error={act.error} />
      {!center.ended_at ? (
        <>
          <div className="flex flex-wrap items-end gap-2">
            <Button size="sm" variant="outline" loading={act.busy} onClick={() => void act.run(() => api.check(center.id))}>
              {t("policyFleet.center.check")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => void act.run(() => look(keep, putBack))}>
              {t("policyFleet.center.preview")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => void act.run(async () => save("policy-report.json", await api.report(center.id)))}>
              {t("policyFleet.center.reportFile")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => (ending ? void act.run(() => api.end(center.id)) : setEnding(true))}>
              {ending ? t("policyFleet.center.confirmEnd", { name: center.name }) : t("policyFleet.center.end")}
            </Button>
            <FileInput
              label={t("policyFleet.center.offerFile", { name: center.name })}
              onDocument={(document_) => void act.run(() => api.importOffer(center.id, document_))}
            />
          </div>
          {preview ? (
            <div className="grid gap-2">
              <h3 className="font-semibold">{t(preview.action === "take_back" ? "policyFleet.preview.takeBack" : "policyFleet.preview.title")}</h3>
              {preview.plan.items.every((i) => i.action === "unchanged") ? <p>{t("policyFleet.preview.nothing")}</p> : null}
              <ul className="grid gap-2">
                {preview.plan.items.map((i) => {
                  const conflict = preview.conflicts.find((c) => c.kind === i.kind && c.key === i.key);
                  return (
                    <li key={i.kind + i.key} className="grid gap-1">
                      <span>
                        {t("policyFleet.preview.item", {
                          action: t(`policyFleet.action.${i.action}` as "policyFleet.action.create"),
                          name: object(i),
                        })}
                      </span>
                      {i.fields?.map((f) => (
                        <span key={f.field} className="break-all pl-4 text-muted-foreground">
                          {t("policyFleet.preview.field", {
                            field: f.field,
                            current: f.current,
                            planned: f.planned,
                          })}
                        </span>
                      ))}
                      {i.approvals.map((a) => (
                        <span key={a} className="pl-4">
                          {t("policyFleet.preview.approval", { what: a })}
                        </span>
                      ))}
                      {conflict ? <span className="pl-4 text-destructive">{conflict.why}</span> : null}
                    </li>
                  );
                })}
              </ul>
              {preview.action === "follow"
                ? [...preview.plan.items.filter((i) => i.action !== "unchanged"), ...preview.exempted].map((i) => {
                    const ref = refOf(i);
                    const rowId = ref.kind + "/" + ref.key;
                    const row = keep[rowId];
                    const name = object(i);
                    return (
                      <div key={rowId} className="grid gap-1">
                        <label className="flex items-center gap-2">
                          <input
                            type="checkbox"
                            checked={Boolean(row) || preview.exempted.some((e) => e.kind === ref.kind && e.key === ref.key)}
                            onChange={(e) => toggle(i, e.target.checked)}
                          />
                          {t("policyFleet.preview.keep", { name })}
                        </label>
                        {row ? (
                          <div className="grid max-w-2xl gap-2 pl-6">
                            <Text
                              label={t("policyFleet.keep.owner", { name })}
                              value={row.accountable_owner}
                              onChange={(v) => change(rowId, { accountable_owner: v })}
                            />
                            <Text label={t("policyFleet.keep.reason", { name })} value={row.reason} onChange={(v) => change(rowId, { reason: v })} />
                            <Text
                              label={t("policyFleet.keep.control", { name })}
                              value={row.compensating_control}
                              onChange={(v) => change(rowId, { compensating_control: v })}
                            />
                            <Text
                              label={t("policyFleet.keep.ends", { name })}
                              type="date"
                              value={row.ends_at.slice(0, 10)}
                              onChange={(v) =>
                                change(rowId, {
                                  ends_at: v ? `${v}T23:59:59Z` : "",
                                })
                              }
                            />
                          </div>
                        ) : null}
                      </div>
                    );
                  })
                : null}
              {preview.not_restored.map((n) => (
                <p key={n.kind + n.key}>{t("policyFleet.preview.notRestored", { name: object(n) })}</p>
              ))}
              {preview.try ? (
                <p>
                  {t("policyFleet.preview.try", {
                    evaluated: preview.try.evaluated,
                    refused: preview.try.now_refused,
                    allowed: preview.try.now_allowed,
                  })}
                </p>
              ) : null}
              {preview.try_note ? <p>{preview.try_note}</p> : null}
              <div className="flex flex-wrap items-end gap-2">
                <Button
                  size="sm"
                  loading={act.busy}
                  onClick={() =>
                    void act.run(async () => {
                      await api.apply(center.id, preview.plan.plan_digest, Object.values(keep), Object.values(putBack));
                      setPreview(null);
                      setKeep({});
                      setPutBack({});
                    })
                  }
                >
                  {t(preview.action === "take_back" ? "policyFleet.preview.applyBack" : "policyFleet.preview.apply")}
                </Button>
              </div>
            </div>
          ) : null}
          {center.offer_action === "follow" && center.state !== "applied" ? (
            <div className="flex flex-wrap items-end gap-2">
              <Text
                label={t("policyFleet.center.refuseReason", {
                  name: center.name,
                })}
                value={reason}
                onChange={setReason}
              />
              <Button size="sm" variant="outline" onClick={() => void act.run(() => api.refuse(center.id, reason))}>
                {t("policyFleet.center.refuse")}
              </Button>
            </div>
          ) : null}
          <KindBoxes legend={t("policyFleet.accept.kinds")} value={kinds} onChange={setKinds} />
          <div>
            <Button size="sm" variant="outline" onClick={() => void act.run(() => api.kinds(center.id, kinds))}>
              {t("policyFleet.center.saveKinds")}
            </Button>
          </div>
        </>
      ) : null}
    </section>
  );
}

function Exemptions({ exemptions, reload }: { exemptions: PolicyExemption[]; reload: () => void }) {
  const { locale, timeZone, t } = useTranslation();
  const act = useAct(reload);
  const object = useObjectName();
  const [evidence, setEvidence] = useState<Record<string, string>>({});
  return (
    <section className="grid gap-3" aria-label={t("policyFleet.exemptions")}>
      <h2 className="text-body font-semibold">{t("policyFleet.exemptions")}</h2>
      <Failure error={act.error} />
      {exemptions.length === 0 ? <p className="text-sm text-muted-foreground">{t("policyFleet.exemptions.none")}</p> : null}
      {exemptions.map((e) => (
        <div key={e.id} className="grid gap-2 rounded-md border p-4 text-sm">
          <p>
            {t("policyFleet.exemption.line", {
              name: object(e.object),
              owner: e.accountable_owner,
              until: formatDateTime(e.ends_at, { locale, timeZone }),
              reason: e.reason,
              control: e.compensating_control,
            })}
          </p>
          {e.closed_at ? (
            <p>
              {t("policyFleet.exemption.closed", {
                evidence: e.closure_evidence ?? "",
              })}
            </p>
          ) : (
            <div className="flex flex-wrap items-end gap-2">
              <Text
                label={t("policyFleet.exemption.evidence", {
                  name: object(e.object),
                })}
                value={evidence[e.id] ?? ""}
                onChange={(value) => setEvidence({ ...evidence, [e.id]: value })}
              />
              <Button size="sm" variant="outline" onClick={() => void act.run(() => api.close(e.id, evidence[e.id] ?? ""))}>
                {t("policyFleet.exemption.close")}
              </Button>
            </div>
          )}
        </div>
      ))}
    </section>
  );
}

function Accept({ reload }: { reload: () => void }) {
  const { t } = useTranslation();
  const act = useAct(reload);
  const [form, setForm] = useState({
    card: "",
    fingerprint: "",
    url: "",
    token: "",
    networks: "",
    authority: "",
  });
  const [kinds, setKinds] = useState<string[]>([]);
  const set = (name: keyof typeof form) => (value: string) => setForm({ ...form, [name]: value });
  return (
    <form
      className="grid max-w-2xl gap-3"
      aria-label={t("policyFleet.accept")}
      onSubmit={(event) => {
        event.preventDefault();
        void act.run(async () => {
          let card: unknown;
          try {
            card = JSON.parse(form.card);
          } catch {
            throw new Error(t("policyFleet.accept.bad"));
          }
          await api.accept({
            card,
            fingerprint: form.fingerprint,
            kinds,
            url: form.url || undefined,
            token: form.token || undefined,
            ca_pem: form.authority || undefined,
            private_egress_cidrs: form.networks.split(/[\s,]+/).filter(Boolean),
          });
          setForm({
            card: "",
            fingerprint: "",
            url: "",
            token: "",
            networks: "",
            authority: "",
          });
          setKinds([]);
        });
      }}
    >
      <h2 className="text-body font-semibold">{t("policyFleet.accept")}</h2>
      <Field label={t("policyFleet.accept.card")}>
        {(id) => <Textarea id={id} rows={5} value={form.card} onChange={(e) => set("card")(e.target.value)} />}
      </Field>
      <Text label={t("policyFleet.accept.fingerprint")} value={form.fingerprint} onChange={set("fingerprint")} />
      <KindBoxes legend={t("policyFleet.accept.kinds")} value={kinds} onChange={setKinds} />
      <Text label={t("policyFleet.accept.url")} value={form.url} onChange={set("url")} />
      <Text label={t("policyFleet.accept.token")} type="password" value={form.token} onChange={set("token")} />
      <Text label={t("policyFleet.accept.networks")} value={form.networks} onChange={set("networks")} />
      <Field label={t("policyFleet.accept.authority")}>
        {(id) => <Textarea id={id} rows={3} value={form.authority} onChange={(e) => set("authority")(e.target.value)} />}
      </Field>
      <Failure error={act.error} />
      <div>
        <Button type="submit" size="sm" loading={act.busy}>
          {t("policyFleet.accept.do")}
        </Button>
      </div>
    </form>
  );
}
