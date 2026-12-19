// SPDX-License-Identifier: BUSL-1.1

import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { useCan } from "@/components/rbac";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type ConnectorCatalogItem } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { ApplianceKeyGenerationField } from "./ApplianceKeyGenerationField";
import { DestinationHostField } from "./DestinationHostField";

export function RenewalPolicy({ setup = false, device = false }: { setup?: boolean; device?: boolean }) {
  const { t } = useTranslation();
  const { user, preview } = useAuth();
  const read = useCan("access:read");
  const write = useCan("access:write");
  const enabled = read && Boolean(user?.tenant_id) && !preview;
  const policy = useApiQuery(["tenant", "key-generation", user?.tenant_id, user?.subject], () => api.controlPlaneKeygen(), { enabled, retry: false });
  const current = enabled && !policy.error && policy.data?.decided ? policy.data.enabled : undefined;
  const blocked = current === false;
  return (
    <div className="grid gap-1 rounded-control border border-border p-3 text-sm">
      <strong className={blocked ? "text-status-warning" : undefined}>{setup ? t("renewal.setup") : t("renewal.title")}</strong>
      {setup && <p>{t("renewal.scope")}</p>}
      <p role="status">
        {enabled && policy.loading
          ? t("wizard.health.loading")
          : current === undefined
            ? t("renewal.unknown")
            : blocked
              ? t("renewal.blocked")
              : t("renewal.allowed")}
      </p>
      {blocked && device && <p>{t("renewal.alternative")}</p>}
      {read && write && !preview ? (
        <Link className="text-link underline" to="/admin/system#keygen-heading" target="_blank" rel="noopener noreferrer">
          {t("renewal.review")}
        </Link>
      ) : (
        <p>{t("renewal.admin")}</p>
      )}
    </div>
  );
}

export function DestinationFields({
  item,
  config,
  onChange,
  required,
}: {
  item?: ConnectorCatalogItem;
  config: string;
  onChange: (value: string) => void;
  required: boolean;
}) {
  const { t } = useTranslation();
  if (!item) return null;
  if (item.target_vantage === "host_agent") return <DestinationHostField config={config} onChange={onChange} required={required} />;
  if (!item.appliance_key_generation && item.kind !== "cloud" && item.kind !== "appliance") return null;
  let parsed: Record<string, unknown> | null = null;
  try {
    const value: unknown = JSON.parse(config);
    if (value && typeof value === "object" && !Array.isArray(value)) parsed = value as Record<string, unknown>;
  } catch {
    /* Leave malformed JSON visible in the editor. */
  }
  const f5 = item.name === "f5";
  const pair = f5 && typeof parsed?.peer_endpoint === "string" && Boolean(parsed.peer_endpoint.trim());
  const device = Boolean(item.appliance_key_generation) && !pair;
  const onAppliance = device && parsed?.key_generation === "appliance";
  const set = (field: string, value: string) => {
    if (!parsed) return;
    const next = { ...parsed };
    if (value) next[field] = value;
    else delete next[field];
    onChange(JSON.stringify(next, null, 2));
  };
  const save = parsed?.configuration_save;
  const validSave = save === undefined || save === "manual" || save === "exclusive_device";
  return (
    <div className="grid gap-3">
      {item.appliance_key_generation && <ApplianceKeyGenerationField connector={item.name} config={config} onChange={onChange} required={required} />}
      {pair && parsed?.key_generation !== "appliance" && <p className="text-sm">{t("connectors.keyGeneration.f5Pair")}</p>}
      {!onAppliance && <RenewalPolicy device={device} />}
      {f5 && (
        <Field label={t("renewal.slot")} description={t("renewal.slotHelp")}>
          {(control) => (
            <Input
              {...control}
              disabled={!parsed}
              value={typeof parsed?.cert_key_chain_name === "string" ? parsed.cert_key_chain_name : ""}
              onChange={(event) => set("cert_key_chain_name", event.target.value)}
            />
          )}
        </Field>
      )}
      {(f5 || item.name === "netscaler") && (
        <Field label={t("renewal.save")} description={t("renewal.saveHelp")} error={!validSave ? t("renewal.invalidSave") : undefined}>
          {(control) => (
            <Select
              {...control}
              disabled={!parsed}
              value={validSave ? (save === "exclusive_device" ? "exclusive_device" : "manual") : "invalid"}
              onChange={(event) => set("configuration_save", event.target.value)}
            >
              {!validSave && (
                <option disabled value="invalid">
                  {t("renewal.invalidSave")}
                </option>
              )}
              <option value="manual">{t("renewal.manual")}</option>
              <option value="exclusive_device">{t("renewal.exclusive")}</option>
            </Select>
          )}
        </Field>
      )}
    </div>
  );
}
