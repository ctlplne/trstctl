import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { useExternalCAChoices } from "@/lib/useExternalCAChoices";

export function ExternalCASetupLink() {
  const { t } = useTranslation();
  return (
    <a className="font-medium text-primary underline underline-offset-4" href="/ca-hierarchy?tab=authorities" target="_blank" rel="noopener noreferrer">
      {t("externalChoices.guide")}
    </a>
  );
}

export function ExternalCAStatus({ choices }: { choices: ReturnType<typeof useExternalCAChoices> }) {
  const { t } = useTranslation();
  switch (choices.state) {
    case "ready":
    case "loading":
      return null;
    case "setup":
      return (
        <p className="text-sm text-muted-foreground">
          {t("externalChoices.setup")} <ExternalCASetupLink />
        </p>
      );
    case "denied":
    case "unknown":
      return <p className="text-sm text-muted-foreground">{t(choices.state === "denied" ? "externalChoices.denied" : "externalChoices.unknown")}</p>;
    case "failed":
      return (
        <div role="alert" className="flex flex-wrap items-center gap-2 text-sm">
          <span>{t("connectors.binding.externalUnavailable")}</span>
          <Button type="button" variant="outline" size="sm" disabled={choices.fetching} onClick={choices.retry}>
            {t("externalChoices.retry")}
          </Button>
        </div>
      );
  }
}
