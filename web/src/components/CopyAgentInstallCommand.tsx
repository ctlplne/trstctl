import { useState } from "react";
import { Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

export function CopyAgentInstallCommand({ command }: { command: string }) {
  const { t } = useTranslation();
  const [result, setResult] = useState<"copied" | "failed" | null>(null);

  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setResult("copied");
    } catch {
      setResult("failed");
    }
  }

  return (
    <div className="grid justify-items-start gap-1">
      <Button type="button" size="sm" variant="outline" onClick={() => void copy()} disabled={!command}>
        <Copy className="h-4 w-4" aria-hidden="true" />
        {t("source.copy.command.9a01feecae")}
      </Button>
      <span role="status" className="text-xs text-muted-foreground">
        {result === "copied" && t("source.copied.once.from.memory.ffb61f0314")}
        {result === "failed" && t("credentialChip.copyFailed")}
      </span>
    </div>
  );
}
