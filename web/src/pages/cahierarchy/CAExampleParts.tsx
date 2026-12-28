import { useState } from "react";
import { shellArg } from "@/lib/agentInstall";
import { useAuth } from "@/auth/AuthProvider";
import { ScrollableRegion } from "@/components/ScrollableTableRegion";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { translateNow as t } from "@/i18n/I18nProvider";
import { CACheck } from "./CACheckParts";
import { caExampleSettings, type CAExample } from "./caExamples";

/** A settings entry made from what the person typed, where it goes, how to
 * check the file and then the connection. */
export function CAExampleSetup({ example }: { example: CAExample }) {
  const tenant = useAuth().user?.tenant_id ?? "";
  const [id, setID] = useState(example.id);
  const [values, setValues] = useState<Record<string, string>>({});
  const [copied, setCopied] = useState<boolean | null>(null);
  const entryID = id.trim() || example.id;
  const text = caExampleSettings(example, tenant, entryID, values);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="grid gap-1 text-sm">
          {t("caExample.id")}
          <Input value={id} onChange={(event) => setID(event.target.value)} />
        </label>
        {example.fields.map((field) => (
          <label key={field.key} className="grid gap-1 text-sm">
            {t(field.nameKey)}
            <Input
              placeholder={field.placeholder}
              value={values[field.key] ?? ""}
              onChange={(event) => setValues((current) => ({ ...current, [field.key]: event.target.value }))}
            />
          </label>
        ))}
      </div>
      <p className="text-sm">{t("caExample.where")}</p>
      <ScrollableRegion label={t("caExample.region.label")} className="max-h-64 overflow-y-auto bg-muted/40">
        <pre data-testid="ca-settings-example" className="p-3 font-mono text-xs">
          {text}
        </pre>
      </ScrollableRegion>
      <Button type="button" variant="outline" className="justify-self-start" onClick={() => void copy()}>
        {t("caExample.copy")}
      </Button>
      {copied === true && <p role="status">{t("caExample.copied")}</p>}
      {copied === false && <p role="alert">{t("vaultSetup.failed")}</p>}
      <p className="text-sm">{t("caExample.checkFile")}</p>
      <pre className="whitespace-pre-wrap break-all rounded-control bg-muted p-2 text-caption">
        <code>{`TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config --expect-external-ca ${shellArg(entryID)}`}</code>
      </pre>
      <p className="text-sm">{t("caExample.thenCheck")}</p>
      <CACheck id={entryID} name={entryID} />
    </>
  );
}
