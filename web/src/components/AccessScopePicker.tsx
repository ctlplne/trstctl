import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { commonScopeSets, scopeMeaningKeys } from "@/lib/accessScopes";

/** The scopes as a list a person can search and tick, with what each lets a key holder do. The typed
 * list above it stays the single source: ticking only edits that text. */
export function AccessScopePicker({
  typed,
  onChange,
  giveable,
}: {
  typed: readonly string[];
  onChange: (scopes: string[]) => void;
  giveable: readonly string[];
}) {
  const { t } = useTranslation();
  const [query, setQuery] = useState("");
  const id = useId();
  const needle = query.trim().toLowerCase();
  const shown = giveable.filter((scope) => {
    const meaningKey = scopeMeaningKeys[scope];
    return needle === "" || scope.includes(needle) || (meaningKey !== undefined && t(meaningKey).toLowerCase().includes(needle));
  });
  const chosen = new Set(typed);
  const toggle = (scope: string) => onChange(chosen.has(scope) ? typed.filter((item) => item !== scope) : [...typed, scope]);
  return (
    <fieldset className="grid gap-2 rounded-control border border-border p-3">
      <legend className="px-1 text-sm font-medium">{t("admin.access.scopePicker.legend")}</legend>
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t("admin.access.scopePicker.sets")}>
        {commonScopeSets.map((set) => (
          <Button
            key={set.id}
            type="button"
            size="sm"
            variant="outline"
            onClick={() => onChange([...new Set([...typed, ...set.scopes(giveable).filter((scope) => giveable.includes(scope))])])}
          >
            {t(set.labelKey)}
          </Button>
        ))}
      </div>
      <Input
        aria-label={t("admin.access.scopePicker.search")}
        placeholder={t("admin.access.scopePicker.search")}
        value={query}
        onChange={(event) => setQuery(event.target.value)}
      />
      {shown.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("admin.access.scopePicker.none")}</p>
      ) : (
        <ul className="grid max-h-56 gap-1 overflow-y-auto">
          {shown.map((scope) => {
            const meaningKey = scopeMeaningKeys[scope];
            return (
              <li key={scope}>
                <label htmlFor={`${id}-${scope}`} className="flex items-start gap-2 rounded-control px-1 py-1 text-sm">
                  <Checkbox id={`${id}-${scope}`} checked={chosen.has(scope)} onChange={() => toggle(scope)} />
                  <span className="grid">
                    <code className="text-xs">{scope}</code>
                    {meaningKey ? <span className="text-muted-foreground">{t(meaningKey)}</span> : null}
                  </span>
                </label>
              </li>
            );
          })}
        </ul>
      )}
    </fieldset>
  );
}
