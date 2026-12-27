// SPDX-License-Identifier: BUSL-1.1

import { useEffect, useState } from "react";
import { api, type BrokerAgent } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";
import { useTranslation } from "@/i18n/I18nProvider";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";

type Action = "register" | "release" | "withdraw";

const words = (value: string) => value.split(/[\s,]+/).filter(Boolean);

/** The registration as it stands, so that a change keeps what this form does not show. */
async function currentAgent(agentID: string): Promise<BrokerAgent | null> {
  let cursor = "";
  do {
    const page = await api.brokerAgents(cursor || undefined);
    const found = page.items.find((agent) => agent.agent_id === agentID);
    if (found) return found;
    cursor = page.next_cursor;
  } while (cursor);
  return null;
}

/** What a person decides about an agent of the broker: register or change it,
 * release its ID, or withdraw it with the agents it asked for. */
export function BrokerAgentActions({ agentID, onDone }: { agentID: string; onDone: () => Promise<void> }) {
  const { t } = useTranslation();
  const submitKey = useRetryKey();
  const [action, setAction] = useState<Action>("withdraw");
  const [method, setMethod] = useState("");
  const [subject, setSubject] = useState("");
  const [scopes, setScopes] = useState("");
  const [trustSource, setTrustSource] = useState("");
  const [requester, setRequester] = useState("");
  const [searched, setSearched] = useState("");
  const [also, setAlso] = useState<string[]>([]);
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const preview = useApiQuery(["broker-agent-withdrawal", agentID, searched], () => api.previewBrokerAgentWithdrawal(agentID, searched), {
    enabled: action === "withdraw",
    retry: false,
  });
  const current = useApiQuery(["broker-agent", agentID], () => currentAgent(agentID), { enabled: action === "register", retry: false });
  const agent = current.data;
  const sources = useApiQuery(["workload-trust-sources"], () => api.workloadAttesterTrustSources(), { enabled: action === "register", retry: false });
  const fitting = (sources.data?.items ?? []).filter((source) => source.method === method.trim() && source.enabled);
  useEffect(() => {
    if (!agent) return;
    setMethod(agent.method);
    setSubject(agent.subject);
    setScopes(agent.scopes.join(" "));
    setTrustSource(agent.trust_source);
  }, [agent]);
  // Nothing is sent before the registration as it stands was read.
  const ready = action === "register" ? current.data !== undefined && method.trim() && subject.trim() && words(scopes).length > 0 : confirmed;

  const submit = async () => {
    setBusy(true);
    setError(null);
    const registration = {
      edit_revision: agent?.edit_revision,
      method: method.trim(),
      subject: subject.trim(),
      scopes: words(scopes),
      issuer: agent?.issuer || undefined,
      // A source of another method belongs to the binding that is being replaced.
      trust_source: fitting.some((source) => source.id === trustSource) ? trustSource : undefined,
      max_ttl_seconds: agent?.max_ttl_seconds || undefined,
      requesters: agent?.requesters,
      principals: agent?.principals,
    };
    const withdrawal = { reason: "cessationOfOperation", also_agent_ids: also };
    const key = submitKey.keyFor([action, agentID, registration, withdrawal]);
    try {
      if (action === "register") await api.registerBrokerAgent(agentID, registration, key);
      else if (action === "release") await api.releaseBrokerAgent(agentID, "affiliationChanged", key);
      else await api.withdrawBrokerAgent(agentID, withdrawal, key);
      await onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  return (
    <div className="grid gap-3 text-sm">
      <Field label={t("allIdentities.agent.action")}>
        {(control) => (
          <Select
            {...control}
            value={action}
            onChange={(event) => {
              setAction(event.target.value as Action);
              setConfirmed(false);
              setError(null);
            }}
          >
            <option value="withdraw">{t("allIdentities.agent.withdraw")}</option>
            <option value="register">{t("allIdentities.agent.register")}</option>
            <option value="release">{t("allIdentities.agent.release")}</option>
          </Select>
        )}
      </Field>
      {action === "register" && (
        <>
          <Field label={t("allIdentities.agent.method")} required>
            {(control) => <Input {...control} value={method} onChange={(event) => setMethod(event.target.value)} />}
          </Field>
          <Field label={t("allIdentities.agent.subject")} required>
            {(control) => <Input {...control} value={subject} onChange={(event) => setSubject(event.target.value)} />}
          </Field>
          <Field label={t("allIdentities.agent.trustSource")} description={t("allIdentities.agent.trustSourceHelp")}>
            {(control) => (
              <Select {...control} value={trustSource} onChange={(event) => setTrustSource(event.target.value)}>
                <option value="">{t("allIdentities.agent.trustSourceAuto")}</option>
                {fitting.map((source) => (
                  <option key={source.id} value={source.id}>
                    {source.name}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("allIdentities.agent.scopes")} required>
            {(control) => <Input {...control} value={scopes} onChange={(event) => setScopes(event.target.value)} />}
          </Field>
        </>
      )}
      {action === "register" && current.error ? <p role="alert">{current.error}</p> : null}
      {action === "release" && <p>{t("allIdentities.agent.releaseHelp")}</p>}
      {action === "withdraw" && (
        <>
          <Field label={t("allIdentities.agent.requester")} description={t("allIdentities.agent.requesterHelp")}>
            {(control) => <Input {...control} value={requester} onChange={(event) => setRequester(event.target.value)} />}
          </Field>
          <Button type="button" variant="outline" onClick={() => setSearched(requester.trim())}>
            {t("allIdentities.agent.find")}
          </Button>
          {preview.data && (
            <>
              <p>{t("allIdentities.agent.live", { count: String(preview.data.live_certificates) })}</p>
              <p>{preview.data.guidance}</p>
              {preview.data.requested_agent_ids.map((id) => (
                <label key={id} className="flex items-center gap-2">
                  <Checkbox
                    checked={also.includes(id)}
                    onChange={(event) => setAlso(event.target.checked ? [...also, id] : also.filter((other) => other !== id))}
                  />
                  {t("allIdentities.agent.alsoWithdraw", { id })}
                </label>
              ))}
            </>
          )}
          {preview.error ? <p role="alert">{preview.error}</p> : null}
          <p>{t("allIdentities.agent.back")}</p>
        </>
      )}
      {action !== "register" && (
        <label className="flex items-center gap-2">
          <Checkbox checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />
          {t("allIdentities.retire.confirm")}
        </label>
      )}
      {error && <p role="alert">{error}</p>}
      <Button type="button" disabled={busy || !ready || (action === "withdraw" && !preview.data)} onClick={submit}>
        {t("allIdentities.agent.apply")}
      </Button>
    </div>
  );
}
