import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { MCPToolCall } from "@/lib/api-types.gen";

const workspaces = [
  ["certificate-lifecycle", "nav.module.certificates"],
  ["machine-workload-trust", "nav.space.workload"],
  ["secrets-access", "nav.module.secrets"],
  ["software-trust", "nav.space.posture"],
  ["trust-operations", "nav.space.platform"],
] as const;
const scopes = [
  ["manual", "notifications.routing.levelManual"],
  ["global", "notifications.routing.levelGlobal"],
  ["workspace", "notifications.routing.levelWorkspace"],
  ["owner", "notifications.routing.levelOwner"],
  ["asset", "notifications.routing.levelAsset"],
] as const;
const levels = ["critical", "warning", "informational", "low"] as const;

export const initialRoutePreview = {
  severity: "critical",
  workspace: "",
  owner: "",
  asset: "",
  scope: "manual",
  name: "",
  defaults: "",
  critical: "",
  warning: "",
  informational: "",
  low: "",
  ownerRef: "",
  ownerEmail: "",
  interval: "86400",
  timezone: "UTC",
};
type RouteFields = typeof initialRoutePreview;

export function routePreviewArgs(draft: boolean, f: RouteFields): MCPToolCall | null {
  const workspace = f.workspace,
    owner_ref = f.owner.trim(),
    asset_ref = f.asset.trim();
  const ownerOK = /^owner\/\S+$/.test(owner_ref),
    assetOK = /^[^/\s]+\/\S+$/.test(asset_ref);
  if (!draft) {
    if ((owner_ref && !ownerOK) || (asset_ref && !assetOK)) return null;
    return { query: { severity: f.severity, ...(workspace && { workspace }), ...(owner_ref && { owner_ref }), ...(asset_ref && { asset_ref }) } };
  }
  if (!f.name.trim() || (f.scope === "workspace" && !workspace) || (f.scope === "owner" && !ownerOK) || (f.scope === "asset" && !assetOK)) return null;
  const channels = (value: string) =>
    value
      .split(",")
      .map((id) => id.trim())
      .filter(Boolean);
  const default_channels = channels(f.defaults);
  const channels_by_severity: Record<string, string[]> = {};
  for (const level of levels) {
    const list = channels(f[level]);
    if (list.length) channels_by_severity[level] = list;
  }
  if (!default_channels.length && !Object.keys(channels_by_severity).length) return null;
  const interval = Number(f.interval);
  if (!Number.isInteger(interval) || interval < 3600 || interval > 604800 || !f.timezone.trim()) return null;
  const scope_ref = f.scope === "workspace" ? workspace : f.scope === "owner" ? owner_ref : f.scope === "asset" ? asset_ref : "";
  return {
    body: {
      name: f.name.trim(),
      scope_kind: f.scope,
      ...(scope_ref && { scope_ref }),
      default_channels,
      channels_by_severity,
      ...(f.ownerRef.trim() && { owner_ref: f.ownerRef.trim() }),
      ...(f.ownerEmail.trim() && { owner_email: f.ownerEmail.trim() }),
      digest_interval_seconds: interval,
      digest_timezone: f.timezone.trim(),
    },
  };
}

export function RoutePreviewFields({
  draft,
  fields,
  onChange,
  loading,
}: {
  draft: boolean;
  fields: RouteFields;
  onChange: (f: RouteFields) => void;
  loading: boolean;
}) {
  const { t } = useTranslation();
  function update(key: keyof RouteFields, value: string) {
    const reset = key === "scope" ? { asset: "", owner: "", workspace: "" } : {};
    onChange({ ...fields, ...reset, [key]: value });
  }
  function field(key: keyof RouteFields, label: MessageKey, hint?: MessageKey) {
    return (
      <Field className="min-w-0" label={t(label)} description={hint ? t(hint) : undefined}>
        {(control) => (
          <Input
            {...control}
            autoComplete="off"
            disabled={loading}
            value={fields[key]}
            onChange={(e) => update(key, e.target.value)}
            type={key === "interval" ? "number" : key === "ownerEmail" ? "email" : "text"}
            {...(key === "interval" ? { min: 3600, max: 604800, step: 1 } : {})}
            {...(key === "name" ? { maxLength: 120 } : {})}
            required={draft && ["name", "asset", "owner", "timezone", "interval"].includes(key)}
          />
        )}
      </Field>
    );
  }
  return (
    <>
      {draft ? (
        <>
          {field("name", "notifications.routing.name")}
          <Field className="min-w-0" label={t("notifications.routing.ruleLevel")}>
            {(control) => (
              <Select {...control} disabled={loading} value={fields.scope} onChange={(e) => update("scope", e.target.value)}>
                {scopes.map(([id, label]) => (
                  <option key={id} value={id}>
                    {t(label)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        </>
      ) : (
        <Field className="min-w-0" label={t("assistant.records.noticeSeverity")}>
          {(control) => (
            <Select {...control} disabled={loading} value={fields.severity} onChange={(e) => update("severity", e.target.value)}>
              {levels.map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
            </Select>
          )}
        </Field>
      )}
      {(!draft || fields.scope === "workspace") && (
        <Field className="min-w-0" label={t("notifications.routing.workspace")}>
          {(control) => (
            <Select {...control} required={draft} disabled={loading} value={fields.workspace} onChange={(e) => update("workspace", e.target.value)}>
              <option value="">{t(draft ? "assistant.records.chooseWorkspace" : "assistant.records.omitWorkspace")}</option>
              {workspaces.map(([id, label]) => (
                <option key={id} value={id}>
                  {t(label)}
                </option>
              ))}
            </Select>
          )}
        </Field>
      )}
      {(!draft || fields.scope === "owner") && field("owner", "notifications.routing.ownerRoute", "assistant.records.ownerExample")}
      {(!draft || fields.scope === "asset") && field("asset", "notifications.routing.assetRoute", "assistant.records.assetExample")}
      {draft && (
        <>
          <p className="col-span-full text-sm text-muted-foreground">{t("assistant.records.channelHelp")}</p>
          {field("defaults", "notifications.routing.defaultChannels")}
          {field("critical", "notifications.routing.criticalChannels")}
          {field("warning", "notifications.routing.warningChannels")}
          {field("low", "notifications.routing.lowChannels")}
          {field("informational", "assistant.records.infoChannels")}
          {field("interval", "assistant.records.intervalSeconds")}
          {field("timezone", "assistant.records.timeZone")}
          {field("ownerRef", "notifications.routing.ownerRef")}
          {field("ownerEmail", "notifications.routing.ownerEmail")}
        </>
      )}
    </>
  );
}
