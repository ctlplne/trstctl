import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";

export function HostCommand({ command, label }: { command: string; label: string }) {
  const { t } = useTranslation();
  const [result, setResult] = useState<"ok" | "failed" | null>(null);
  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setResult("ok");
    } catch {
      setResult("failed");
    }
  }
  return (
    <div className="grid min-w-0 justify-items-start gap-2">
      <Field className="w-full min-w-0" label={label}>
        {(control) => (
          <Textarea
            {...control}
            value={command}
            readOnly
            spellCheck={false}
            rows={Math.min(12, command.split("\n").length)}
            className="font-mono text-caption"
          />
        )}
      </Field>
      <Button variant="outline" type="button" onClick={() => void copy()}>
        {t("installedEnrollment.copy", { label })}
      </Button>
      {result && <p role="status">{t(result === "ok" ? "installedEnrollment.copied" : "credentialChip.copyFailed")}</p>}
    </div>
  );
}
