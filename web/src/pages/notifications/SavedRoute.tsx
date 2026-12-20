// SPDX-License-Identifier: BUSL-1.1
import { useId, useRef, useState, type FormEvent } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { api, type NotificationChannel, type NotificationRoutingPolicy, type NotificationRoutingPreview } from "@/lib/api";
import { useRuntimeOperationExecution } from "@/lib/capabilities";

type Scope = Parameters<typeof api.notificationRoutingPreview>[0];
type Answer = { policy?: NotificationRoutingPolicy; effective: string[]; missing: string[] };
const order = ["asset", "owner", "workspace", "global"] as const;

function channelIDs(values: string[] | null) {
  if (values === null) return [];
  if (!Array.isArray(values) || values.some((value) => typeof value !== "string" || !value.trim())) throw new Error();
  return values;
}

// Only use names from the current tenant's saved rules. The server decides
// inheritance and severity fallback. A stale catalog or conflicting response
// cannot safely identify a recipient.
function checkedAnswer(reply: NotificationRoutingPreview, scope: Scope, policies: NotificationRoutingPolicy[]): Answer {
  const match = reply.matched_policy;
  const effective = channelIDs(reply.effective_channels),
    missing = channelIDs(reply.missing_channels);
  if (
    JSON.stringify(reply.resolution_order) !== JSON.stringify(order) ||
    missing.some((id) => !effective.includes(id)) ||
    reply.delivery_ready !== (effective.length > 0 && missing.length === 0)
  )
    throw new Error();
  const refs = { global: "", owner: scope.owner_ref, asset: scope.asset_ref, workspace: scope.workspace };
  const policy = order
    .map((kind) => policies.find((p) => p.scope_kind === kind && refs[kind] !== undefined && (p.scope_ref || "") === refs[kind]))
    .find(Boolean);
  if (!policy) {
    if (match || effective.length > 0) throw new Error();
  } else if (
    !match ||
    !policy.id ||
    match.id !== policy.id ||
    match.tenant_id !== policy.tenant_id ||
    match.name !== policy.name ||
    match.scope_kind !== policy.scope_kind ||
    (match.scope_ref || "") !== (policy.scope_ref || "") ||
    match.updated_at !== policy.updated_at
  )
    throw new Error();
  if (policy) {
    const allowed = new Set([...(policy.default_channels ?? []), ...Object.values(policy.channels_by_severity ?? {}).flat()]);
    if (effective.some((id) => !allowed.has(id))) throw new Error();
  }
  return { policy, effective, missing };
}

export function SavedRoute({ policies, channels }: { policies: NotificationRoutingPolicy[]; channels: NotificationChannel[] }) {
  const { user } = useAuth();
  const read = useRuntimeOperationExecution("previewNotificationRouting");
  if (
    !read.enforced ||
    !read.runnable ||
    !user?.subject ||
    !user.tenant_id ||
    !hasPermission(user, "notifications:read") ||
    policies.some((p) => p.tenant_id !== user.tenant_id)
  )
    return null;
  const version = JSON.stringify([
    user.tenant_id,
    user.subject,
    user.permissions,
    policies.map((p) => [p.id, p.updated_at]),
    channels.map((c) => [c.id, c.enabled, c.configured]),
  ]);
  return <Lookup key={version} policies={policies} />;
}
function Lookup({ policies }: { policies: NotificationRoutingPolicy[] }) {
  const { t } = useTranslation();
  const [input, setInput] = useState<Scope>({ severity: "warning" });
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [answer, setAnswer] = useState<Answer | null>(null);
  const attempt = useRef(0);
  const ownerList = useId();
  const assetList = useId();
  const validOwner = !input.owner_ref || /^owner\/[^\s?#/]+$/.test(input.owner_ref);
  const validAsset = !input.asset_ref || /^[\w-]+\/[^\s?#/]+$/.test(input.asset_ref);
  function edit(change: Scope) {
    attempt.current++;
    setInput({ ...input, ...change });
    setAnswer(null);
    setBusy(false);
    setFailed(false);
  }
  async function check(event: FormEvent) {
    event.preventDefault();
    if (busy || !validOwner || !validAsset) return;
    const current = ++attempt.current;
    setAnswer(null);
    setBusy(true);
    setFailed(false);
    try {
      const reply = await api.notificationRoutingPreview(input);
      if (current === attempt.current) setAnswer(checkedAnswer(reply, input, policies));
    } catch {
      if (current === attempt.current) setFailed(true);
    } finally {
      if (current === attempt.current) setBusy(false);
    }
  }
  return (
    <details className="rounded-control border border-border p-3">
      <summary className="cursor-pointer font-medium">{t("notifications.lookup.title")}</summary>
      <form className="mt-3 grid gap-3" onSubmit={check}>
        <p className="text-sm text-muted-foreground">{t("notifications.lookup.help")}</p>
        <div className="grid gap-3 md:grid-cols-2">
          <Field label={t("notifications.lookup.severity")}>
            {(ctrl) => (
              <Select {...ctrl} value={input.severity} onChange={(e) => edit({ severity: e.target.value as Scope["severity"] })}>
                <option value="critical">{t("assistant.records.routeCritical")}</option>
                <option value="warning">{t("assistant.records.routeWarning")}</option>
                <option value="informational">{t("assistant.records.routeInfo")}</option>
                <option value="low">{t("assistant.records.routeLow")}</option>
              </Select>
            )}
          </Field>
          <Field label={t("notifications.lookup.workspace")}>
            {(ctrl) => (
              <Select {...ctrl} value={input.workspace || ""} onChange={(e) => edit({ workspace: e.target.value || undefined })}>
                <option value="">{t("notifications.lookup.unset")}</option>
                <option value="certificate-lifecycle">{t("nav.module.certificates")}</option>
                <option value="machine-workload-trust">{t("nav.space.workload")}</option>
                <option value="secrets-access">{t("nav.module.secrets")}</option>
                <option value="software-trust">{t("nav.space.posture")}</option>
                <option value="trust-operations">{t("nav.space.platform")}</option>
              </Select>
            )}
          </Field>
          <Field
            label={t("notifications.lookup.owner")}
            description={t("notifications.lookup.ownerHelp")}
            error={validOwner ? undefined : t("notifications.lookup.invalid")}
          >
            {(ctrl) => (
              <>
                <Input
                  {...ctrl}
                  value={input.owner_ref || ""}
                  autoComplete="off"
                  list={ownerList}
                  onChange={(e) => edit({ owner_ref: e.target.value || undefined })}
                />
                <datalist id={ownerList}>
                  {policies
                    .filter((p) => p.scope_kind === "owner" && p.scope_ref)
                    .map((p) => (
                      <option key={p.id} value={p.scope_ref} label={p.name} />
                    ))}
                </datalist>
              </>
            )}
          </Field>
          <Field
            label={t("notifications.lookup.asset")}
            description={t("notifications.lookup.assetHelp")}
            error={validAsset ? undefined : t("notifications.lookup.invalid")}
          >
            {(ctrl) => (
              <>
                <Input
                  {...ctrl}
                  value={input.asset_ref || ""}
                  autoComplete="off"
                  list={assetList}
                  onChange={(e) => edit({ asset_ref: e.target.value || undefined })}
                />
                <datalist id={assetList}>
                  {policies
                    .filter((p) => p.scope_kind === "asset" && p.scope_ref)
                    .map((p) => (
                      <option key={p.id} value={p.scope_ref} label={p.name} />
                    ))}
                </datalist>
              </>
            )}
          </Field>
        </div>
        <Button className="w-fit" variant="outline" disabled={!validOwner || !validAsset || busy} type="submit">
          {t("notifications.lookup.check")}
        </Button>
      </form>
      {failed ? (
        <p className="mt-3 text-sm text-risk-critical" role="alert">
          {t("notifications.lookup.failed")}
        </p>
      ) : null}
      {answer ? (
        <div role="status" className="mt-3 grid gap-1 wrap-anywhere text-sm">
          {answer.policy ? (
            <p>
              <span className="mr-2 text-muted-foreground">{t("notifications.lookup.match")}</span> <strong>{answer.policy.name}</strong> ·{" "}
              {answer.policy.scope_ref || t("notifications.routing.levelGlobal")}
            </p>
          ) : (
            <p>{t("notifications.lookup.none")}</p>
          )}
          {answer.effective.length ? (
            <p>
              <span className="mr-2 font-medium">{t("notifications.lookup.channels")}</span> {answer.effective.join(", ")}
            </p>
          ) : null}
          {answer.policy && !answer.effective.length ? <p>{t("notifications.lookup.empty")}</p> : null}
          {answer.missing.length ? (
            <p className="font-medium text-risk-critical">
              <span className="mr-2 font-medium">{t("notifications.lookup.missing")}</span> {answer.missing.join(", ")}
            </p>
          ) : null}
          <p className="text-muted-foreground">{t("notifications.lookup.proof")}</p>
        </div>
      ) : null}
    </details>
  );
}
