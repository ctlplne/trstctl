import { readPages } from "@/lib/readPages";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { PageHeader } from "@/components/PageHeader";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Radio } from "@/components/ui/radio";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { hasPermission } from "@/lib/access";
import { api } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { DeploymentTarget, OrderedRollout } from "@/lib/api-types.gen";
import { approvalRequestHref, waitingRequestID } from "@/lib/approvalWaiting";
import { orderedRolloutsApi } from "@/lib/orderedRolloutsApi";
import {
  agentOf,
  agentProblems,
  allowCommand,
  certificateNames,
  checkCommand,
  firewallProblems,
  inspectionFindings,
  isFirewall,
  planOf,
  ruleFindings,
  sameFingerprint,
  validPin,
  type Problem,
} from "@/lib/orderedRolloutView";
import { useApiQuery } from "@/lib/query";
import { useFocusOnChange } from "@/lib/useFocusOnChange";
import { useRetryKey } from "@/lib/useRetryKey";
import { FirewallStep, RuleContents } from "./FirewallStep";
import { Command, Problems } from "./Parts";
import {
  certificateOf,
  draftOfRollout,
  emptyDraft,
  keepDraft,
  keyHomeOf,
  makesItsOwnKey,
  observeDefaults,
  requestOf,
  savedDraft,
  type Draft,
} from "./rolloutDraft";

const steps = ["firewall", "site", "servers", "copies", "client", "review"] as const;
const stepTitles: Record<(typeof steps)[number], MessageKey> = {
  firewall: "rollout.new.firewall",
  site: "rollout.new.site",
  servers: "rollout.new.servers",
  copies: "rollout.new.copies",
  client: "rollout.new.client",
  review: "rollout.new.review",
};

export function KeepSiteRenewed() {
  const [params] = useSearchParams();
  const { t } = useTranslation();
  const changing = params.get("rollout") ?? "";
  const existing = useApiQuery(["ordered-rollout", changing], () => orderedRolloutsApi.get(changing), { enabled: changing !== "" });
  if (changing && !existing.data) {
    return existing.error ? (
      <ErrorState title={t("rollout.page.unavailable")}>{existing.error}</ErrorState>
    ) : (
      <LoadingState>{t("rollout.loading")}</LoadingState>
    );
  }
  return <Guided key={changing} existing={existing.data ?? undefined} />;
}

function Guided({ existing }: { existing?: OrderedRollout }) {
  const { t, formatDate } = useTranslation();
  const { user } = useAuth();
  const navigate = useNavigate();
  const rolloutID = existing?.id ?? "";
  const [draft, setDraft] = useState<Draft>(() => savedDraft(rolloutID) ?? (existing ? draftOfRollout(planOf(existing), existing.name) : emptyDraft));
  const [at, setAt] = useState(0);
  const heading = useFocusOnChange<HTMLHeadingElement>(at === 0 ? "" : steps[at]);
  const update = (patch: Partial<Draft>) => setDraft((d) => ({ ...d, ...patch }));
  useEffect(() => keepDraft(rolloutID, draft), [rolloutID, draft]);

  const targets = useApiQuery(["rollout-targets"], () => api.connectorTargets());
  const agents = useApiQuery(["rollout-agents"], () => api.agents());
  const identities = useApiQuery(["rollout-identities"], () => api.identities());
  const owners = useApiQuery(["rollout-owners"], () => api.owners(), { retry: false });
  const certificates = useApiQuery(["rollout-certificates"], () => readPages((page) => api.certificatePage({ ...page, status: "active" }), 100));
  const findingRows = useApiQuery(["rollout-findings"], async () => {
    const [held, missing] = await Promise.all(
      ["tls_inspection_certificate", "tls_inspection_certificate_missing"].map((kind) => readPages((page) => api.discoveryFindings({ ...page, kind }))),
    );
    return [...held.items, ...missing.items];
  });
  const findings = useMemo(() => inspectionFindings(findingRows.data ?? []), [findingRows.data]);

  const loadError = targets.error ?? agents.error ?? identities.error ?? certificates.error;
  if (loadError) return <ErrorState title={t("rollout.page.unavailable")}>{loadError}</ErrorState>;
  if (!targets.data || !agents.data || !identities.data || !certificates.data) return <LoadingState>{t("rollout.loading")}</LoadingState>;

  const all = targets.data.items;
  const firewalls = all.filter(isFirewall);
  const agentList = agents.data;
  const certs = certificates.data.items;
  const sites = identities.data.filter((i) => i.kind === "x509_certificate" && !["revoked", "retired"].includes(i.status));
  const identity = sites.find((i) => i.id === draft.identityId);
  const certificate = certificateOf(identity, certs);
  const names = certificateNames(certificate?.sans);
  const home = all.find((x) => x.id === keyHomeOf(identity));
  const homeAgent = home ? agentList.find((a) => a.id === agentOf(home)) : undefined;
  const chosenFirewalls = firewalls.filter((f) => draft.firewalls.includes(f.id));
  const chosenServers = draft.servers.map((id) => all.find((x) => x.id === id)).filter((x) => x !== undefined && x.id !== home?.id) as typeof all;
  const observe = observeDefaults(draft, home, names);
  const agentNamed = (id: string) => agentList.find((a) => a.id === id);

  const siteProblems: Problem[] = [];
  if (identity && !home) siteProblems.push({ level: "block", key: "rollout.problem.notBound" });
  if (home && !makesItsOwnKey(home)) siteProblems.push({ level: "block", key: "rollout.problem.keyNotHere", values: { destination: home.name } });
  if (certificate && (certificate.key_storage === "pkcs11" || certificate.key_storage === "device_bound"))
    siteProblems.push({ level: "block", key: "rollout.problem.keyInModule" });
  if (certificate && (certificate.public_chain_state === "leaf_only" || certificate.public_chain_state === "inconsistent"))
    siteProblems.push({ level: "warn", key: "rollout.problem.chain" });
  const serverProblems: Problem[] = [
    ...(home ? agentProblems(home, homeAgent, ["endpoint.renew", "rollout.step"]) : []),
    ...chosenServers.flatMap((s) => agentProblems(s, agentNamed(agentOf(s)), ["rollout.offer", "rollout.step"])),
  ];
  const firewallAll: Problem[] = chosenFirewalls.flatMap((f) => [
    ...agentProblems(f, agentNamed(agentOf(f)), ["rollout.offer", "rollout.step"]),
    ...firewallProblems(f, findings, certificate?.fingerprint, draft.windowAllowed.includes(f.id)),
  ]);
  const problems = [...firewallAll, ...siteProblems, ...serverProblems];
  const blocked = problems.some((p) => p.level === "block") || !identity || !home;

  const reload = () => {
    targets.refetch();
    findingRows.refetch();
    certificates.refetch();
  };

  // Certificates that a chosen rule holds and trstctl does not renew.
  const strangers = chosenFirewalls
    .flatMap((f) => ruleFindings(f, findings))
    .filter((row) => row.object && !certs.some((c) => c.identity_ids?.length && sameFingerprint(c.fingerprint, row.fingerprint)));

  const siteNote = (id: string) => {
    const held = certificateOf(
      sites.find((s) => s.id === id),
      certs,
    );
    if (!held) return t("rollout.site.noCertificate");
    const rows = chosenFirewalls.flatMap((f) => ruleFindings(f, findings)).filter((r) => r.object && sameFingerprint(r.fingerprint, held.fingerprint));
    const where = rows.length > 0 ? t("rollout.site.inRule", { rule: rows[0].rule, firewall: rows[0].firewall }) : "";
    const ends = held.not_after ? t("rollout.site.ends", { date: formatDate(held.not_after) }) : "";
    return [where, ends].filter(Boolean).join(" ");
  };
  const inRule = (id: string) => {
    const held = certificateOf(
      sites.find((s) => s.id === id),
      certs,
    );
    return Boolean(held && chosenFirewalls.some((f) => ruleFindings(f, findings).some((r) => sameFingerprint(r.fingerprint, held.fingerprint))));
  };
  const ordered = [...sites].sort((a, b) => Number(inRule(b.id)) - Number(inRule(a.id)) || a.name.localeCompare(b.name));

  const suggestedName = t("rollout.review.suggestedName", { site: identity?.name ?? "", firewall: chosenFirewalls.map((f) => f.name).join(", ") });
  const step = steps[at];
  return (
    <div className="grid min-w-0 gap-4">
      <PageHeader title={t(existing ? "rollout.new.changeTitle" : "rollout.new.title")} description={t("rollout.new.description")} />
      <nav aria-label={t("rollout.new.progress")}>
        <ol className="flex flex-wrap gap-2 text-sm">
          {steps.map((name, index) => (
            <li key={name}>
              <button
                type="button"
                aria-current={index === at ? "step" : undefined}
                className={`rounded-control border px-3 py-1.5 ${index === at ? "border-brand-accent font-semibold" : "border-border text-muted-foreground"}`}
                onClick={() => setAt(index)}
              >
                {index + 1}. {t(stepTitles[name])}
              </button>
            </li>
          ))}
        </ol>
      </nav>
      <section aria-labelledby="rollout-step-heading" className="grid min-w-0 gap-4 rounded-panel border border-border bg-card p-4">
        <h2 ref={heading} tabIndex={-1} id="rollout-step-heading" className="text-title font-semibold">
          {t("rollout.new.stepHeading", { number: at + 1, count: steps.length, title: t(stepTitles[step]) })}
        </h2>

        {step === "firewall" ? (
          <FirewallStep
            firewalls={firewalls}
            agents={agentList}
            findings={findings}
            chosen={draft.firewalls}
            windowAllowed={draft.windowAllowed}
            fingerprint={certificate?.fingerprint}
            onChoose={(ids) => update({ firewalls: ids })}
            onWindow={(ids) => update({ windowAllowed: ids })}
            onChanged={reload}
            canWrite={hasPermission(user, "connectors:write")}
          />
        ) : null}

        {step === "site" ? (
          <div className="grid gap-3">
            <p className="max-w-3xl text-sm text-muted-foreground">{t("rollout.site.help")}</p>
            {ordered.length === 0 ? (
              <p className="text-sm">
                {t("rollout.site.none")}{" "}
                <Link className="text-brand-accent underline" to="/connectors">
                  {t("rollout.site.openDestinations")}
                </Link>
              </p>
            ) : (
              <fieldset className="grid gap-2">
                <legend className="font-medium">{t("rollout.site.legend")}</legend>
                {ordered.map((site) => (
                  <label key={site.id} className="flex items-start gap-2 text-sm">
                    <Radio name="rollout-site" checked={draft.identityId === site.id} onChange={() => update({ identityId: site.id, pins: {} })} />
                    <span className="font-semibold wrap-anywhere">{site.name}</span>
                    <span className="text-muted-foreground wrap-anywhere">{siteNote(site.id)}</span>
                  </label>
                ))}
              </fieldset>
            )}
            {home ? (
              <p className="text-sm">{t("rollout.site.keyMade", { destination: home.name, agent: homeAgent?.name ?? t("rollout.firewall.noRelay") })}</p>
            ) : null}
            <Problems problems={siteProblems} />
            {strangers.length > 0 ? (
              <div className="grid gap-2">
                <h3 className="font-semibold">{t("rollout.site.strangers")}</h3>
                <p className="text-sm text-muted-foreground">{t("rollout.site.strangersHelp")}</p>
                <RuleContents rows={strangers} />
              </div>
            ) : null}
          </div>
        ) : null}

        {step === "servers" ? (
          <div className="grid gap-3">
            <p className="max-w-3xl text-sm text-muted-foreground">{t("rollout.servers.help")}</p>
            {!home ? <p className="text-sm">{t("rollout.servers.siteFirst")}</p> : null}
            {home ? (
              <fieldset className="grid gap-2">
                <legend className="font-medium">{t("rollout.servers.legend")}</legend>
                <label className="flex items-start gap-2 text-sm">
                  <Checkbox checked disabled />
                  <span>{t("rollout.servers.home", { destination: home.name, agent: homeAgent?.name ?? "" })}</span>
                </label>
                {all
                  .filter((x) => x.enabled && x.id !== home.id && !isFirewall(x))
                  .map((server) => (
                    <label key={server.id} className="flex items-start gap-2 text-sm">
                      <Checkbox
                        checked={draft.servers.includes(server.id)}
                        onChange={(event) =>
                          update({ servers: event.target.checked ? [...draft.servers, server.id] : draft.servers.filter((v) => v !== server.id) })
                        }
                      />
                      <span className="wrap-anywhere">
                        {t("rollout.servers.other", { destination: server.name, type: server.connector, agent: agentNamed(agentOf(server))?.name ?? "" })}
                      </span>
                    </label>
                  ))}
              </fieldset>
            ) : null}
            {chosenServers.length > 0 ? (
              <label className="flex items-start gap-2 text-sm">
                <Checkbox checked={draft.together} onChange={(event) => update({ together: event.target.checked })} />
                <span>{t("rollout.servers.together")}</span>
              </label>
            ) : null}
            <Problems problems={serverProblems} />
          </div>
        ) : null}

        {step === "copies" ? (
          <div className="grid gap-4">
            <p className="max-w-3xl text-sm text-muted-foreground">{t("rollout.copies.help")}</p>
            {!home ? <p className="text-sm">{t("rollout.servers.siteFirst")}</p> : null}
            {identity && home && homeAgent ? (
              <CopyCommands
                request={requestOf({ ...draft, name: draft.name || suggestedName }, home, agentList, names)}
                destinations={[...chosenFirewalls, ...chosenServers]}
                agentNamed={agentNamed}
                host={homeAgent.name}
                names={names}
                pins={draft.pins}
                onPins={(pins) => update({ pins })}
              />
            ) : null}
            <p className="max-w-3xl text-sm">{t("rollout.copies.cannotSee")}</p>
            <p className="max-w-3xl text-sm text-muted-foreground">{t("rollout.copies.elsewhere")}</p>
          </div>
        ) : null}

        {step === "client" ? (
          <div className="grid gap-3 md:grid-cols-2">
            <p className="max-w-3xl text-sm text-muted-foreground md:col-span-2">{t("rollout.client.help")}</p>
            <Field label={t("rollout.client.agent")}>
              {(c) => (
                <Select {...c} value={observe.agent} onChange={(event) => update({ observeAgent: event.target.value })}>
                  <option value="">{t("rollout.choose")}</option>
                  {agentList
                    .filter((a) => a.presence.state !== "offboarded")
                    .map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                </Select>
              )}
            </Field>
            <Field label={t("rollout.client.address")} description={t("rollout.client.addressHelp")}>
              {(c) => <Input {...c} value={observe.address} onChange={(event) => update({ observeAddress: event.target.value })} />}
            </Field>
            <Field label={t("rollout.client.serverName")}>
              {(c) => <Input {...c} value={observe.serverName} onChange={(event) => update({ serverName: event.target.value })} />}
            </Field>
            {!observe.address ? <p className="text-sm md:col-span-2">{t("rollout.client.none")}</p> : null}
            <Field label={t("rollout.client.overlap")} description={t("rollout.client.overlapHelp")}>
              {(c) => (
                <Input {...c} type="number" min={0} max={720} value={draft.overlapHours} onChange={(event) => update({ overlapHours: event.target.value })} />
              )}
            </Field>
            <Field label={t("rollout.client.compromise")}>
              {(c) => (
                <Input {...c} type="number" min={0} value={draft.compromiseMinutes} onChange={(event) => update({ compromiseMinutes: event.target.value })} />
              )}
            </Field>
            <label className="flex items-start gap-2 text-sm md:col-span-2">
              <Checkbox checked={draft.revokeOld} onChange={(event) => update({ revokeOld: event.target.checked })} />
              <span>{t("rollout.client.revoke")}</span>
            </label>
          </div>
        ) : null}

        {step === "review" && (owners.data?.length ?? 0) > 0 ? (
          <fieldset className="grid gap-3 md:grid-cols-2">
            <legend className="font-medium">{t("rollout.owners.legend")}</legend>
            <p className="text-sm text-muted-foreground md:col-span-2">{t("rollout.owners.help")}</p>
            {[...chosenFirewalls, ...(home ? [home] : []), ...chosenServers].map((destination) => (
              <Field key={destination.id} label={t("rollout.owners.of", { destination: destination.name })}>
                {(c) => (
                  <Select
                    {...c}
                    value={draft.owners[destination.id] ?? ""}
                    onChange={(event) => update({ owners: { ...draft.owners, [destination.id]: event.target.value } })}
                  >
                    <option value="">{t("rollout.owners.none")}</option>
                    {owners.data?.map((owner) => (
                      <option key={owner.id} value={owner.id}>
                        {owner.name}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
            ))}
          </fieldset>
        ) : null}

        {step === "review" ? (
          <Review
            existing={existing}
            draft={draft}
            update={update}
            suggestedName={suggestedName}
            request={requestOf({ ...draft, name: draft.name || suggestedName }, home, agentList, names)}
            problems={problems}
            blocked={blocked}
            noFirewall={chosenFirewalls.length === 0}
            canSave={hasPermission(user, "connectors:write") && hasPermission(user, "certs:issue")}
            onSaved={(saved) => {
              keepDraft(rolloutID, null);
              navigate(`/ordered-rollouts/${saved.id}`);
            }}
          />
        ) : null}

        <div className="flex flex-wrap justify-between gap-2 border-t border-border pt-3">
          <Button type="button" variant="outline" disabled={at === 0} onClick={() => setAt(at - 1)}>
            {t("rollout.new.back")}
          </Button>
          {at < steps.length - 1 ? (
            <Button type="button" onClick={() => setAt(at + 1)}>
              {t("rollout.new.next", { title: t(stepTitles[steps[at + 1]]) })}
            </Button>
          ) : null}
        </div>
      </section>
    </div>
  );
}

/** The commands that allow each copy of the key. The device in them is the
 * control plane's reading of the destination, made as the receiving agent makes
 * it; the administrator of the host reads it before they allow it. */
function CopyCommands({
  request,
  destinations,
  agentNamed,
  host,
  names,
  pins,
  onPins,
}: {
  request: ReturnType<typeof requestOf>;
  destinations: DeploymentTarget[];
  agentNamed: (id: string) => { name: string } | undefined;
  host: string;
  names: string[];
  pins: Draft["pins"];
  onPins: (pins: Draft["pins"]) => void;
}) {
  const { t } = useTranslation();
  const asked = { ...request, reason: undefined };
  const preview = useApiQuery(["rollout-preview", JSON.stringify(asked)], () => orderedRolloutsApi.preview(asked), { retry: false });
  return (
    <>
      {preview.error ? (
        <p role="alert" className="text-sm text-destructive">
          {apiProblemMessage(preview.errorValue, t("rollout.review.failed"))}
        </p>
      ) : null}
      {destinations.map((destination) => {
        const receiver = agentNamed(agentOf(destination))?.name ?? "";
        const pin = pins[receiver] ?? "";
        const permission = preview.data?.host_permissions?.find((p) => p.destination_id === destination.id);
        const values = { destination: destination.name, agent: receiver, host };
        return (
          <fieldset key={destination.id} className="grid min-w-0 gap-3 rounded-panel border border-border p-3">
            <legend className="px-1 font-semibold wrap-anywhere">{t("rollout.copies.copy", values)}</legend>
            <Command label={{ key: "rollout.copies.readPin", values }} line="sudo trstctl-agent key-copy pin" />
            <Field
              label={t("rollout.copies.pin", values)}
              description={t("rollout.copies.pinHelp")}
              error={pin && !validPin(pin) ? t("rollout.copies.pinShape") : undefined}
            >
              {(c) => <Input {...c} value={pin} spellCheck={false} onChange={(event) => onPins({ ...pins, [receiver]: event.target.value.trim() })} />}
            </Field>
            {permission?.device ? (
              <>
                <Command label={{ key: "rollout.copies.allow", values }} line={allowCommand(receiver, names, pin, permission.device)} />
                <Command label={{ key: "rollout.copies.check", values }} line={checkCommand(receiver, names, pin, permission.device)} />
              </>
            ) : permission?.why ? (
              <p className="text-sm text-destructive">{permission.why}</p>
            ) : preview.error ? null : (
              <p className="text-sm text-muted-foreground">{t("rollout.loading")}</p>
            )}
          </fieldset>
        );
      })}
    </>
  );
}

function Review({
  existing,
  draft,
  update,
  suggestedName,
  request,
  problems,
  blocked,
  noFirewall,
  canSave,
  onSaved,
}: {
  existing?: OrderedRollout;
  draft: Draft;
  update: (patch: Partial<Draft>) => void;
  suggestedName: string;
  request: ReturnType<typeof requestOf>;
  problems: Problem[];
  blocked: boolean;
  noFirewall: boolean;
  canSave: boolean;
  onSaved: (saved: OrderedRollout) => void;
}) {
  const { t } = useTranslation();
  const { keyFor, finish } = useRetryKey();
  const [busy, setBusy] = useState(false);
  const [waiting, setWaiting] = useState("");
  const [error, setError] = useState("");
  // The words that an approver reads change with everything but the reason.
  const asked = { ...request, reason: undefined };
  const preview = useApiQuery(["rollout-preview", JSON.stringify(asked)], () => orderedRolloutsApi.preview(asked), {
    enabled: !blocked,
    retry: false,
  });

  async function save() {
    setBusy(true);
    setError("");
    setWaiting("");
    const body = existing ? { ...request, revision: existing.revision } : request;
    try {
      const saved = existing ? await orderedRolloutsApi.update(existing.id, body, keyFor(body)) : await orderedRolloutsApi.create(body, keyFor(body));
      finish();
      onSaved(saved);
    } catch (cause) {
      const id = waitingRequestID(cause);
      if (id) setWaiting(id);
      else setError(apiProblemMessage(cause, t("rollout.review.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-4">
      {noFirewall ? <p className="text-sm">{t("rollout.review.noFirewall")}</p> : null}
      <Problems problems={problems} />
      {blocked ? <p className="text-sm font-medium">{t("rollout.review.blocked")}</p> : null}
      {preview.data ? (
        <section aria-labelledby="rollout-statement" className="grid gap-2 rounded-control border border-border p-3">
          <h3 id="rollout-statement" className="font-semibold">
            {t("rollout.review.statement")}
          </h3>
          <ul className="list-disc ps-5 text-sm">
            {preview.data.statement.map((line) => (
              <li key={line} className="wrap-anywhere">
                {line}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {preview.error ? (
        <p role="alert" className="text-sm text-destructive">
          {apiProblemMessage(preview.errorValue, t("rollout.review.failed"))}
        </p>
      ) : null}
      <p className="max-w-3xl text-sm text-muted-foreground">{t("rollout.review.checkedLater")}</p>
      <Field label={t("rollout.review.name")} required>
        {(c) => <Input {...c} value={draft.name || suggestedName} onChange={(event) => update({ name: event.target.value })} />}
      </Field>
      <Field label={t("rollout.review.reason")} description={t("rollout.review.reasonHelp")}>
        {(c) => <Input {...c} value={draft.reason} onChange={(event) => update({ reason: event.target.value })} />}
      </Field>
      {waiting ? (
        <div role="status" className="grid gap-1 rounded-control border border-warning-border bg-warning-subtle p-3 text-sm text-warning-foreground">
          <p>{t("rollout.review.waiting")}</p>
          <Link className="w-fit font-medium underline" to={approvalRequestHref(waiting)}>
            {t("rollout.review.openRequest")}
          </Link>
        </div>
      ) : null}
      {error ? (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      ) : null}
      {!canSave ? <p className="text-sm">{t("rollout.review.needRight")}</p> : null}
      <div>
        <Button type="button" loading={busy} disabled={blocked || !canSave} onClick={() => void save()}>
          {t(waiting ? "rollout.review.sendAgain" : existing ? "rollout.review.change" : "rollout.review.request")}
        </Button>
      </div>
    </div>
  );
}
