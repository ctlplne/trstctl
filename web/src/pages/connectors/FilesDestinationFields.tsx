// SPDX-License-Identifier: BUSL-1.1

import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";

// Each setting with the message keys of its name and its help.
const FIELDS = [
  ["cert_path", "connectors.files.cert", "connectors.files.certHelp"],
  ["key_path", "connectors.files.key", "connectors.files.keyHelp"],
  ["chain_path", "connectors.files.chain", "connectors.files.chainHelp"],
  ["bundle_path", "connectors.files.bundle", "connectors.files.bundleHelp"],
  ["test_action", "connectors.files.test", "connectors.files.testHelp"],
  ["reload_action", "connectors.files.reload", "connectors.files.reloadHelp"],
] as const;

/** The settings of a destination for a service without a connector of its own.
 * The fields edit the same settings as the text box, which stays the record. */
export function FilesDestinationFields({ config, onChange }: { config: string; onChange: (value: string) => void }) {
  const { t } = useTranslation();
  let parsed: Record<string, unknown> | null = null;
  try {
    const value: unknown = JSON.parse(config);
    if (value && typeof value === "object" && !Array.isArray(value)) parsed = value as Record<string, unknown>;
  } catch {
    /* Leave malformed JSON visible in the editor. */
  }
  const set = (key: string, value: string) => {
    if (!parsed) return;
    const next = { ...parsed };
    if (value) next[key] = value;
    else delete next[key];
    onChange(JSON.stringify(next, null, 2));
  };
  return (
    <div className="grid gap-3 rounded-control border border-border p-3">
      <p className="text-sm text-muted-foreground">{t("connectors.files.intro")}</p>
      {FIELDS.map(([key, name, help]) => (
        <Field key={key} label={t(name)} description={t(help)}>
          {(control) => (
            <Input
              {...control}
              disabled={!parsed}
              autoComplete="off"
              spellCheck={false}
              value={typeof parsed?.[key] === "string" ? (parsed[key] as string) : ""}
              onChange={(event) => set(key, event.target.value)}
            />
          )}
        </Field>
      ))}
    </div>
  );
}
