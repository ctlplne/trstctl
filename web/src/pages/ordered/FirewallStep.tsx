import { readPages } from "@/lib/readPages";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { ScrollableTableRegion } from "@/components/ScrollableTableRegion";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { Agent, DeploymentTarget } from "@/lib/api-types.gen";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { agentOf, agentProblems, findingWords, firewallProblems, ruleFindings, type Finding } from "@/lib/orderedRolloutView";
import { Panel, Problems } from "./Parts";

export function RuleContents({ rows }: { rows: Finding[] }) {
  const { t, formatDate } = useTranslation();
  return (
    <ScrollableTableRegion label={t("rollout.rule.contents")}>
      <table className="ui-table">
        <caption className="sr-only">{t("rollout.rule.contents")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("rollout.rule.certificate")}</th>
            <th scope="col">{t("rollout.rule.names")}</th>
            <th scope="col">{t("rollout.rule.ends")}</th>
            <th scope="col">{t("rollout.rule.server")}</th>
            <th scope="col">{t("rollout.rule.notes")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={`${row.serial}-${row.object ?? "server"}-${row.fingerprint}`} className="align-top">
              <td>{row.object ?? t("rollout.rule.notHeld")}</td>
              <td className="wrap-anywhere">{row.names.join(", ")}</td>
              <td>{row.not_after ? formatDate(row.not_after) : ""}</td>
              <td className="wrap-anywhere">{row.servers.join(", ") || t("rollout.rule.noServer")}</td>
              <td>{row.findings.map((f) => (f in findingWords ? t(findingWords[f]) : f)).join(" ")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollableTableRegion>
  );
}

export function FirewallStep({
  firewalls,
  agents,
  findings,
  chosen,
  windowAllowed,
  fingerprint,
  onChoose,
  onWindow,
  onChanged,
  canWrite,
}: {
  firewalls: DeploymentTarget[];
  agents: Agent[];
  findings: Finding[];
  chosen: string[];
  windowAllowed: string[];
  fingerprint: string | undefined;
  onChoose: (ids: string[]) => void;
  onWindow: (ids: string[]) => void;
  onChanged: () => void;
  canWrite: boolean;
}) {
  const { t } = useTranslation();
  const [adding, setAdding] = useState(false);
  const toggle = (list: string[], id: string, on: boolean) => (on ? [...list, id] : list.filter((v) => v !== id));
  return (
    <div className="grid gap-4">
      <p className="max-w-3xl text-sm text-muted-foreground">{t("rollout.firewall.help")}</p>
      {firewalls.length === 0 ? <p className="text-sm">{t("rollout.firewall.none")}</p> : null}
      {firewalls.map((target) => {
        const rows = ruleFindings(target, findings);
        const agent = agents.find((a) => a.id === agentOf(target));
        const picked = chosen.includes(target.id);
        const oneOnly = firewallProblems(target, findings, fingerprint, false).some((p) => p.key === "rollout.problem.oneCertificate");
        return (
          <fieldset key={target.id} className="grid min-w-0 gap-3 rounded-panel border border-border p-3">
            <legend className="px-1 font-semibold wrap-anywhere">{target.name}</legend>
            <label className="flex items-start gap-2 text-sm">
              <Checkbox checked={picked} onChange={(event) => onChoose(toggle(chosen, target.id, event.target.checked))} />
              <span className="wrap-anywhere">
                {t("rollout.firewall.use", {
                  rule: String(target.config.inspection_rule ?? ""),
                  vsys: String(target.config.vsys || "vsys1"),
                  address: String(target.config.endpoint ?? ""),
                  agent: agent?.name ?? t("rollout.firewall.noRelay"),
                })}
              </span>
            </label>
            {rows.length > 0 ? <RuleContents rows={rows} /> : null}
            {canWrite && target.config.manager !== "panorama" ? <ReadRules target={target} onRead={onChanged} /> : null}
            {picked ? (
              <Problems
                problems={[
                  ...agentProblems(target, agent, ["rollout.step"]),
                  ...firewallProblems(target, findings, fingerprint, windowAllowed.includes(target.id)),
                ]}
              />
            ) : null}
            {picked && (oneOnly || windowAllowed.includes(target.id)) ? (
              <label className="flex items-start gap-2 text-sm">
                <Checkbox checked={windowAllowed.includes(target.id)} onChange={(event) => onWindow(toggle(windowAllowed, target.id, event.target.checked))} />
                <span>{t("rollout.firewall.window")}</span>
              </label>
            ) : null}
          </fieldset>
        );
      })}
      {canWrite ? (
        <>
          <div>
            <Button type="button" variant="outline" aria-expanded={adding} onClick={() => setAdding((v) => !v)}>
              {t("rollout.firewall.add")}
            </Button>
          </div>
          {adding ? (
            <AddFirewall
              agents={agents.filter((a) => a.roles.includes("network") && a.presence.state !== "offboarded")}
              onAdded={(id) => {
                setAdding(false);
                onChoose([...chosen, id]);
                onChanged();
              }}
            />
          ) : null}
        </>
      ) : (
        <p className="text-sm">{t("rollout.firewall.needRight")}</p>
      )}
    </div>
  );
}

/** Reads the decryption rules of a firewall now, through its relay. */
function ReadRules({ target, onRead }: { target: DeploymentTarget; onRead: () => void }) {
  const { t } = useTranslation();
  const [state, setState] = useState<{ busy?: boolean; text?: string; error?: string }>({});
  async function read() {
    setState({ busy: true });
    try {
      const name = t("rollout.rules.sourceName", { firewall: target.name });
      const known = (await readPages((page) => api.discoverySources(page))).items.find((s) => s.name === name);
      const source =
        known ??
        (await api.createDiscoverySource({
          name,
          kind: "tls_inspection",
          config: { endpoint: target.config.endpoint, api_key_ref: target.config.api_key_ref, relay_agent_id: target.config.required_agent_id },
        }));
      await api.startDiscoveryRun({ source_id: source.id });
      setState({ text: t("rollout.rules.asked") });
    } catch (error) {
      setState({ error: apiProblemMessage(error, t("rollout.rules.failed")) });
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button type="button" size="sm" variant="outline" loading={state.busy} onClick={() => void read()}>
        {t("rollout.rules.read", { firewall: target.name })}
      </Button>
      <Button type="button" size="sm" variant="ghost" onClick={onRead}>
        {t("rollout.rules.refresh")}
      </Button>
      <p role="status" className="text-sm">
        {state.text}
      </p>
      {state.error ? (
        <p role="alert" className="text-sm text-destructive">
          {state.error}
        </p>
      ) : null}
    </div>
  );
}

const slug = (name: string) =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "") || "firewall";

function AddFirewall({ agents, onAdded }: { agents: Agent[]; onAdded: (id: string) => void }) {
  const { t } = useTranslation();
  const [fields, setFields] = useState({
    name: "",
    endpoint: "",
    admin: "trstctl",
    rule: "",
    vsys: "vsys1",
    relay: "",
    key: "",
    managed: "directly",
    peer: "",
    deviceGroup: "",
    template: "",
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const set = (field: keyof typeof fields) => (event: { target: { value: string } }) => setFields((f) => ({ ...f, [field]: event.target.value }));
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const secret = `connectors/${slug(fields.name)}-api-key`;
      // The key goes to the secret store once; an empty field uses the stored one.
      if (fields.key) await api.createSecret({ name: secret, value: fields.key });
      setFields((f) => ({ ...f, key: "" }));
      const created = await api.createConnectorTarget(
        {
          name: fields.name.trim(),
          connector: "paloalto",
          enabled: true,
          config: {
            endpoint: fields.endpoint.trim(),
            api_key_ref: `secret://${secret}`,
            commit_admin: fields.admin.trim(),
            inspection_rule: fields.rule.trim(),
            vsys: fields.vsys.trim() || "vsys1",
            required_agent_id: fields.relay,
            ...(fields.managed === "pair" ? { peer_endpoint: fields.peer.trim() } : {}),
            ...(fields.managed === "panorama" ? { manager: "panorama", device_group: fields.deviceGroup.trim(), template: fields.template.trim() } : {}),
          },
        },
        newIdempotencyKey(),
      );
      onAdded(created.id);
    } catch (cause) {
      setError(apiProblemMessage(cause, t("rollout.add.failed")));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Panel id="add-firewall" title={t("rollout.firewall.add")}>
      <form className="grid gap-3 md:grid-cols-2" onSubmit={(event) => void submit(event)}>
        <Field label={t("rollout.add.name")} required>
          {(c) => <Input {...c} required value={fields.name} onChange={set("name")} />}
        </Field>
        <Field label={t("rollout.add.managed")} required>
          {(c) => (
            <Select {...c} value={fields.managed} onChange={set("managed")}>
              <option value="directly">{t("rollout.add.managedDirectly")}</option>
              <option value="pair">{t("rollout.add.managedPair")}</option>
              <option value="panorama">{t("rollout.add.managedPanorama")}</option>
            </Select>
          )}
        </Field>
        {fields.managed === "pair" ? (
          <Field label={t("rollout.add.peer")} required>
            {(c) => <Input {...c} required type="url" value={fields.peer} onChange={set("peer")} />}
          </Field>
        ) : null}
        {fields.managed === "panorama" ? (
          <>
            <Field label={t("rollout.add.deviceGroup")} required>
              {(c) => <Input {...c} required value={fields.deviceGroup} onChange={set("deviceGroup")} />}
            </Field>
            <Field label={t("rollout.add.template")} description={t("rollout.add.templateHelp")} required>
              {(c) => <Input {...c} required value={fields.template} onChange={set("template")} />}
            </Field>
          </>
        ) : null}
        <Field label={t("rollout.add.endpoint")} description={t("rollout.add.endpointHelp")} required>
          {(c) => <Input {...c} required type="url" value={fields.endpoint} onChange={set("endpoint")} />}
        </Field>
        <Field label={t("rollout.add.admin")} description={t("rollout.add.adminHelp")} required>
          {(c) => <Input {...c} required value={fields.admin} onChange={set("admin")} />}
        </Field>
        <Field label={t("rollout.add.key")} description={t("rollout.add.keyHelp")}>
          {(c) => <Input {...c} type="password" autoComplete="off" value={fields.key} onChange={set("key")} />}
        </Field>
        <Field label={t("rollout.add.rule")} description={t("rollout.add.ruleHelp")} required>
          {(c) => <Input {...c} required value={fields.rule} onChange={set("rule")} />}
        </Field>
        <Field label={t("rollout.add.vsys")} required>
          {(c) => <Input {...c} required value={fields.vsys} onChange={set("vsys")} />}
        </Field>
        <Field label={t("rollout.add.relay")} description={t("rollout.add.relayHelp")} required>
          {(c) => (
            <Select {...c} required value={fields.relay} onChange={set("relay")}>
              <option value="">{t("rollout.choose")}</option>
              {agents.map((agent) => (
                <option key={agent.id} value={agent.id}>
                  {agent.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <div className="flex flex-wrap items-end gap-2">
          <Button type="submit" loading={busy}>
            {t("rollout.add.save")}
          </Button>
        </div>
        {error ? (
          <p role="alert" className="text-sm text-destructive md:col-span-2">
            {error}
          </p>
        ) : null}
      </form>
    </Panel>
  );
}
