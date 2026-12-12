import { useId } from "react";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CBOMCycloneDXExport } from "@/lib/api";

export type CycloneDXVersion = CBOMCycloneDXExport["spec_version"];

export function CycloneDXVersionField({
  value,
  disabled,
  onChange,
}: {
  value: CycloneDXVersion;
  disabled: boolean;
  onChange: (version: CycloneDXVersion) => void;
}) {
  const id = useId();
  const { t } = useTranslation();
  return (
    <div className="max-w-xs">
      <Field label={t("posture.cbom.cyclonedx.version")} controlId={id}>
        {(control) => (
          <Select {...control} value={value} disabled={disabled} onChange={(event) => onChange(event.target.value === "1.7" ? "1.7" : "1.6")}>
            {(["1.6", "1.7"] as const).map((version) => (
              <option key={version} value={version}>
                {version}
              </option>
            ))}
          </Select>
        )}
      </Field>
    </div>
  );
}
