// SPDX-License-Identifier: BUSL-1.1

import { useTranslation } from "@/i18n/I18nProvider";

export function SecretChangePolicy({ required }: { required?: boolean }) {
  const { t } = useTranslation();
  return (
    <div className="grid max-w-3xl gap-1 text-sm">
      <p className="font-medium">
        {required === true ? t("secrets.policy.required") : required === false ? t("secrets.policy.immediate") : t("secrets.policy.unknown")}
      </p>
      <p className="text-muted-foreground">{t("secrets.policy.detail")}</p>
      <details className="text-muted-foreground">
        <summary className="cursor-pointer">{t("secrets.policy.configureLabel")}</summary>
        <p className="mt-1">{t("secrets.policy.configure")}</p>
      </details>
    </div>
  );
}
