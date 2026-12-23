import { useId } from "react";
import { translateNow as t } from "@/i18n/I18nProvider";

/** Asked before the enrollment token exists, because the answer decides which command the person copies. */
export function HostDeployChoice({ deploy, onChange, disabled }: { deploy: boolean; onChange: (deploy: boolean) => void; disabled?: boolean }) {
  const name = useId();
  return (
    <fieldset className="grid gap-2 rounded-md border border-border p-3">
      <legend className="px-1 text-sm font-medium">{t("agents.install.question")}</legend>
      <label htmlFor={`${name}-yes`} className="grid grid-cols-[auto_1fr] items-start gap-x-2 text-sm">
        <input id={`${name}-yes`} type="radio" name={name} className="mt-1" checked={deploy} disabled={disabled} onChange={() => onChange(true)} />
        <span className="font-medium">{t("agents.install.yes")}</span>
        <span className="col-start-2 block text-muted-foreground">{t("agents.install.yesHelp")}</span>
      </label>
      <label htmlFor={`${name}-no`} className="grid grid-cols-[auto_1fr] items-start gap-x-2 text-sm">
        <input id={`${name}-no`} type="radio" name={name} className="mt-1" checked={!deploy} disabled={disabled} onChange={() => onChange(false)} />
        <span className="font-medium">{t("agents.install.no")}</span>
        <span className="col-start-2 block text-muted-foreground">{t("agents.install.noHelp")}</span>
      </label>
    </fieldset>
  );
}
