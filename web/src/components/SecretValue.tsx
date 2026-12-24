import { useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

/** A value that is shown once and must not sit in plain sight: an invitation link, an access key.
 * It stays hidden until the person chooses Show or Copy, as recovery codes do. */
export function SecretValue({ value, label }: { value: string; label: string }) {
  const { t } = useTranslation();
  const [shown, setShown] = useState(false);
  const [copy, setCopy] = useState<"idle" | "copied" | "failed">("idle");
  async function copyValue() {
    try {
      if (!navigator.clipboard?.writeText) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(value);
      setCopy("copied");
    } catch {
      setCopy("failed");
    }
  }
  return (
    <div className="grid gap-2">
      <code
        aria-label={label}
        data-testid="secret-value"
        className="break-all rounded-control border border-status-warning/40 bg-status-warning/10 p-3 text-xs"
      >
        {shown ? value : t("secretValue.hidden")}
      </code>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="outline" aria-pressed={shown} onClick={() => setShown((current) => !current)}>
          {shown ? t("secretValue.hide") : t("secretValue.show")}
        </Button>
        <Button type="button" size="sm" variant="outline" onClick={() => void copyValue()}>
          {t("secretValue.copy")}
        </Button>
        {copy === "copied" && (
          <span role="status" className="text-xs text-muted-foreground">
            {t("secretValue.copied")}
          </span>
        )}
        {copy === "failed" && (
          <span role="alert" className="text-xs text-status-warning">
            {t("secretValue.copyFailed")}
          </span>
        )}
      </div>
    </div>
  );
}
