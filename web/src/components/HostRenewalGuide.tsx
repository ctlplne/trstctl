import { useTranslation } from "@/i18n/I18nProvider";

// A reviewed local connection plan must never silently grant host execution.
// Keep the example informational and separate from the runnable commands.
export function HostRenewalGuide() {
  const { t } = useTranslation();
  return (
    <details className="min-w-0 text-sm">
      <summary className="cursor-pointer font-medium text-brand-accent">{t("agents.renewal.guide")}</summary>
      <ol className="mt-2 grid list-decimal gap-2 ps-5 wrap-break-word">
        <li>{t("agents.renewal.scope")}</li>
        <li>{t("agents.renewal.ledger")}</li>
        <li>{t("agents.renewal.permission")}</li>
        <li>{t("agents.renewal.environment")}</li>
        <li>{t("agents.renewal.example")}</li>
        <li>{t("agents.renewal.verify")}</li>
      </ol>
    </details>
  );
}
