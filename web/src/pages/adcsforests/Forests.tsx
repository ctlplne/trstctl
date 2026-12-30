// SPDX-License-Identifier: BUSL-1.1

import { Can } from "@/components/rbac";
import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { LoadingState } from "@/components/StatePrimitives";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { ADCSDependencies, ADCSForest, ADCSForestCertificate, DiscoverySource } from "@/lib/api-types.gen";
import { adcsForestsApi } from "../../lib/adcsForestsApi";
import { Field, Outcome, ReachLine, Scroll, message, useAct, useAt } from "./common";

export function Forests({ forests, onChange }: { forests: ADCSForest[] | null; onChange: () => void }) {
  const { t } = useTranslation();
  return (
    <section className="grid gap-4" aria-labelledby="adcs-forests">
      <h2 id="adcs-forests" className="text-body font-semibold">
        {t("adcsForests.forests")}
      </h2>
      {!forests ? <LoadingState>{t("adcsForests.loading")}</LoadingState> : null}
      {forests?.length === 0 ? <p className="text-sm text-muted-foreground">{t("adcsForests.noForests")}</p> : null}
      {forests?.map((forest) => (
        <Forest key={forest.id} forest={forest} onChange={onChange} />
      ))}
      <Can permission="discovery:write">{forests ? <AddForest onDone={onChange} /> : null}</Can>
    </section>
  );
}

function Forest({ forest, onChange }: { forest: ADCSForest; onChange: () => void }) {
  const { t } = useTranslation();
  const act = useAct();
  const [open, setOpen] = useState<"dependencies" | "certificates" | null>(null);
  const [removing, setRemoving] = useState(false);
  const change = (work: () => Promise<string | void>) =>
    act.run(async () => {
      const done = await work();
      onChange();
      return done;
    });
  return (
    <section className="grid gap-2 rounded-md border p-4" aria-label={forest.name}>
      <h3 className="font-medium">
        {forest.name} <span className="text-muted-foreground">({forest.dns_name})</span>
      </h3>
      <ReachLine reach={forest.reach} />
      {!forest.schedule_enabled ? (
        <div role="status" className="grid gap-1 break-all text-sm text-status-warning">
          <p>{t("adcsForests.reviewSource", { source: forest.source_id, relay: forest.relay_id || t("adcsForests.unassignedRelay") })}</p>
          <Can permission="discovery:write">
            <p>{t("adcsForests.resume", { name: forest.name })}</p>
          </Can>
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">{t("adcsForests.scheduled")}</p>
      )}
      <p className="break-all text-sm text-muted-foreground">
        {t("adcsForests.authorities", { list: forest.ca_configs.join(", ") })}{" "}
        {!forest.reach.known || forest.certificates === undefined ? t("adcsForests.countUnknown") : t("adcsForests.count", { count: forest.certificates })}{" "}
        {forest.reading ? t("adcsForests.reading") : null}
      </p>
      <div className="flex flex-wrap gap-2">
        <Can permission="discovery:write">
          <Button
            size="sm"
            variant="outline"
            loading={act.busy}
            onClick={() =>
              void change(async () => {
                await adcsForestsApi.read(forest.id);
                return t("adcsForests.readAsked");
              })
            }
          >
            {t("adcsForests.readNow", { name: forest.name })}
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={act.busy}
            onClick={() =>
              void change(async () => {
                await adcsForestsApi.schedule(forest.id, !forest.schedule_enabled);
              })
            }
          >
            {forest.schedule_enabled ? t("adcsForests.stopSchedule", { name: forest.name }) : t("adcsForests.startSchedule", { name: forest.name })}
          </Button>
        </Can>
        <Button size="sm" variant="outline" aria-expanded={open === "dependencies"} onClick={() => setOpen(open === "dependencies" ? null : "dependencies")}>
          {t("adcsForests.dependencies", { name: forest.name })}
        </Button>
        <Can permission="certs:read">
          <Button size="sm" variant="outline" aria-expanded={open === "certificates"} onClick={() => setOpen(open === "certificates" ? null : "certificates")}>
            {t("adcsForests.certificates", { name: forest.name })}
          </Button>
        </Can>
        <Can permission="discovery:write">
          <Button
            size="sm"
            variant="outline"
            onClick={() => (removing ? void change(async () => void (await adcsForestsApi.remove(forest.id))) : setRemoving(true))}
          >
            {removing ? t("adcsForests.confirmRemove", { name: forest.name }) : t("adcsForests.remove", { name: forest.name })}
          </Button>
        </Can>
      </div>
      <Outcome error={act.error} done={act.done} />
      {open === "dependencies" ? <Dependencies id={forest.id} /> : null}
      <Can permission="certs:read">{open === "certificates" ? <Certificates forest={forest} /> : null}</Can>
    </section>
  );
}

function Dependencies({ id }: { id: string }) {
  const { t } = useTranslation();
  const [data, setData] = useState<ADCSDependencies | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    adcsForestsApi.dependencies(id).then(setData, (err: unknown) => setError(message(err)));
  }, [id]);
  if (error) return <Outcome error={error} />;
  if (!data) return <LoadingState>{t("adcsForests.loading")}</LoadingState>;
  return (
    <div className="grid gap-3 text-sm">
      <p>
        {data.trusts.length === 0
          ? t("adcsForests.noTrusts")
          : t("adcsForests.trusts", {
              list: data.trusts.map((x) => `${x.partner} (${x.kind}, ${x.direction})`).join(", "),
            })}{" "}
        {data.trust_error ? t("adcsForests.trustsFailed", { reason: data.trust_error }) : null}
      </p>
      {data.authorities.map((a) => (
        <div key={a.ca_config} className="grid gap-1">
          <h4 className="break-all font-medium">{t("adcsForests.ifEnded", { ca: a.ca_config })}</h4>
          <ul className="list-disc pl-5">
            {a.if_ended_today.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
          {a.sites.length ? <p className="break-all">{t("adcsForests.hosts", { list: a.sites.join("; ") })}</p> : null}
          {a.applications.length ? (
            <p>
              {t("adcsForests.applications", {
                list: a.applications.map((x) => `${x.name} (${x.count})`).join(", "),
              })}
            </p>
          ) : null}
          {a.enrolled_by.length ? (
            <p className="break-all">
              {t("adcsForests.accounts", {
                list: a.enrolled_by.map((x) => `${x.name} (${x.count})`).join(", "),
              })}
            </p>
          ) : null}
          {a.templates.map((x) => (
            <p key={x.name} className="break-all">
              {t("adcsForests.template", {
                name: x.display_name || x.name,
                count: x.certificates,
                who: x.may_enroll.join(", ") || t("adcsForests.notObserved"),
              })}
            </p>
          ))}
        </div>
      ))}
    </div>
  );
}

function Certificates({ forest }: { forest: ADCSForest }) {
  const { t } = useTranslation();
  const at = useAt();
  const list = useAct();
  const [items, setItems] = useState<ADCSForestCertificate[]>([]);
  const [cursor, setCursor] = useState("");
  const load = useCallback(
    (after: string) =>
      list.run(async () => {
        const page = await adcsForestsApi.certificates(forest.id, after);
        setItems((held) => (after ? [...held, ...page.items] : page.items));
        setCursor(page.next_cursor ?? "");
      }),
    [forest.id, list.run], // eslint-disable-line react-hooks/exhaustive-deps
  );
  useEffect(() => {
    void load("");
  }, [load]);
  const label = t("adcsForests.certificatesOf", { name: forest.name });
  return (
    <div className="grid gap-2">
      <Outcome error={list.error} />
      {items.length === 0 && !list.busy && !list.error ? <p className="text-sm text-muted-foreground">{t("adcsForests.noCertificates")}</p> : null}
      {items.length > 0 ? (
        <Scroll label={label}>
          <thead>
            <tr>
              <th scope="col">{t("adcsForests.name")}</th>
              <th scope="col">{t("adcsForests.templateHead")}</th>
              <th scope="col">{t("adcsForests.enrolledBy")}</th>
              <th scope="col">{t("adcsForests.expires")}</th>
              <th scope="col">{t("adcsForests.installed")}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((c) => (
              <tr key={`${c.ca_config}/${c.request_id}`}>
                <td className="break-all">{c.common_name}</td>
                <td className="break-all">{c.template}</td>
                <td className="break-all">{c.enrolled_by}</td>
                <td>{at(c.not_after)}</td>
                <td className="break-all">{c.places.join("; ") || t("adcsForests.unplaced")}</td>
              </tr>
            ))}
          </tbody>
        </Scroll>
      ) : null}
      {cursor ? (
        <Button size="sm" variant="outline" loading={list.busy} onClick={() => void load(cursor)}>
          {t("adcsForests.more")}
        </Button>
      ) : null}
    </div>
  );
}

function AddForest({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation();
  const act = useAct();
  const [sources, setSources] = useState<DiscoverySource[]>([]);
  const [form, setForm] = useState({
    name: "",
    dns: "",
    source: "",
    authorities: "",
  });
  useEffect(() => {
    api.discoverySources({ limit: 200 }).then(
      (page) => setSources(page.items.filter((s) => s.kind === "adcs")),
      () => setSources([]),
    );
  }, []);
  const set = (name: keyof typeof form) => (event: { target: { value: string } }) => setForm({ ...form, [name]: event.target.value });
  return (
    <form
      className="grid max-w-2xl gap-3"
      aria-label={t("adcsForests.add")}
      onSubmit={(event) => {
        event.preventDefault();
        void act.run(async () => {
          const added = await adcsForestsApi.add({
            name: form.name,
            dns_name: form.dns,
            source_id: form.source,
            ca_configs: form.authorities
              .split("\n")
              .map((line) => line.trim())
              .filter(Boolean),
          });
          setForm({ name: "", dns: "", source: "", authorities: "" });
          onDone();
          return t("adcsForests.added", { name: added.name });
        });
      }}
    >
      <h3 className="font-medium">{t("adcsForests.add")}</h3>
      <Field label={t("adcsForests.forestName")}>{(id) => <Input id={id} required maxLength={100} value={form.name} onChange={set("name")} />}</Field>
      <Field label={t("adcsForests.dnsName")}>{(id) => <Input id={id} required value={form.dns} onChange={set("dns")} />}</Field>
      <Field label={t("adcsForests.source")}>
        {(id) => (
          <Select id={id} required value={form.source} onChange={set("source")}>
            <option value="">{t("adcsForests.chooseSource")}</option>
            {sources.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <Field label={t("adcsForests.caConfigs")}>{(id) => <Textarea id={id} rows={2} required value={form.authorities} onChange={set("authorities")} />}</Field>
      <div>
        <Button type="submit" size="sm" loading={act.busy}>
          {t("adcsForests.addButton")}
        </Button>
      </div>
      <Outcome error={act.error} done={act.done} />
    </form>
  );
}
