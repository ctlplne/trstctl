// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import type { PaidPanelProps } from "@/edition/types";
import { useTranslation } from "@/i18n/I18nProvider";

const vendors = ["luna", "nshield", "dpod", "cloudhsm", "smartkey", "azure", "atos", "ibm"];
const keys = ["rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521"];
const settings = ["key_storage", "hsm_vendor", "hsm_partition", "hsm_key_type", "hsm_device_group", "hsm_overlap_days", "hsm_device_commands"];

/** The settings of an F5 destination whose keys are made in the BIG-IP's HSM. It edits the reviewed configuration itself. */
export function DestinationPanel({ config, onChange }: PaidPanelProps["connectors.applianceHSM"]) {
  const { t } = useTranslation();
  let parsed: Record<string, unknown> | null = null;
  try {
    const value: unknown = JSON.parse(config);
    if (value && typeof value === "object" && !Array.isArray(value)) parsed = value as Record<string, unknown>;
  } catch {
    /* The configuration field keeps the invalid input. */
  }
  if (!parsed) return null;
  const current = parsed;
  const set = (field: string, value: string | number | boolean | undefined) => {
    const next: Record<string, unknown> = { ...current };
    if (value === undefined || value === "" || value === false) delete next[field];
    else next[field] = value;
    onChange(JSON.stringify(next, null, 2));
  };
  const place = typeof current.key_storage === "string" ? current.key_storage : "";
  const text = (field: string) => (typeof current[field] === "string" || typeof current[field] === "number" ? String(current[field]) : "");
  const paired = text("peer_endpoint").trim() !== "";
  const choosePlace = (value: string) => {
    const next: Record<string, unknown> = { ...current };
    for (const field of settings) delete next[field];
    if (value) {
      next.key_storage = value;
      // The device makes the key in its HSM, so the other way of asking it goes.
      delete next.key_generation;
    }
    onChange(JSON.stringify(next, null, 2));
  };
  return (
    <fieldset className="grid gap-3 rounded-md border p-3">
      <legend className="text-sm font-medium">{t("applianceHsm.destination.title")}</legend>
      <Field label={t("applianceHsm.destination.where")} description={t("applianceHsm.destination.whereHelp")}>
        {(control) => (
          <Select {...control} value={place} onChange={(event) => choosePlace(event.target.value)}>
            <option value="">{t("applianceHsm.destination.notHsm")}</option>
            <option value="onboard_hsm">{t("applianceHsm.destination.onboard")}</option>
            <option value="network_hsm">{t("applianceHsm.destination.network")}</option>
          </Select>
        )}
      </Field>
      {place === "network_hsm" ? (
        <>
          <Field label={t("applianceHsm.destination.vendor")}>
            {(control) => (
              <Select {...control} value={text("hsm_vendor")} onChange={(event) => set("hsm_vendor", event.target.value)}>
                <option value="">{t("applianceHsm.destination.choose")}</option>
                {vendors.map((vendor) => (
                  <option key={vendor} value={vendor}>
                    {vendor}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("applianceHsm.destination.partition")} description={t("applianceHsm.destination.partitionHelp")}>
            {(control) => <Input {...control} value={text("hsm_partition")} onChange={(event) => set("hsm_partition", event.target.value)} />}
          </Field>
        </>
      ) : null}
      {place ? (
        <>
          <Field label={t("applianceHsm.destination.key")} description={t("applianceHsm.destination.keyHelp")}>
            {(control) => (
              <Select {...control} value={text("hsm_key_type") || "rsa-2048"} onChange={(event) => set("hsm_key_type", event.target.value)}>
                {keys.map((key) => (
                  <option key={key} value={key}>
                    {key}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          {paired ? (
            <Field label={t("applianceHsm.destination.group")}>
              {(control) => <Input {...control} value={text("hsm_device_group")} onChange={(event) => set("hsm_device_group", event.target.value)} />}
            </Field>
          ) : null}
          <Field label={t("applianceHsm.destination.overlap")}>
            {(control) => (
              <Input
                {...control}
                type="number"
                min={1}
                max={365}
                value={text("hsm_overlap_days")}
                placeholder="7"
                onChange={(event) => set("hsm_overlap_days", event.target.value ? Number(event.target.value) : undefined)}
              />
            )}
          </Field>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" checked={current.hsm_device_commands === true} onChange={(event) => set("hsm_device_commands", event.target.checked)} />
            <span>{t("applianceHsm.destination.commands")}</span>
          </label>
        </>
      ) : null}
    </fieldset>
  );
}
