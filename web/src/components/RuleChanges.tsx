// SPDX-License-Identifier: BUSL-1.1

import type { DiffRow } from "@/lib/profileDiff";
import { useTranslation } from "@/i18n/I18nProvider";

export function RuleChanges({ rows }: { rows: DiffRow[] }) {
  const { t } = useTranslation();
  return (
    <ul className="grid gap-2 text-sm">
      {rows.map((row) => (
        <li key={row.path} className="grid min-w-0 gap-1 rounded-control bg-muted/40 p-2 wrap-anywhere">
          <span className="font-medium">
            {row.path === "max_validity" ? (
              t("profiles.edit.lifetime")
            ) : row.path === "default_validity" ? (
              t("profiles.edit.defaultLifetime")
            ) : (
              <code>{row.path}</code>
            )}
          </span>
          <span>
            <span className="sr-only">{t("profiles.edit.before")} </span>
            <del>{row.before}</del> → <span className="sr-only">{t("profiles.edit.after")} </span>
            <ins>{row.after}</ins>
          </span>
        </li>
      ))}
    </ul>
  );
}
