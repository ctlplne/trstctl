import { Checkbox } from "@/components/ui/checkbox";
import { useTranslation } from "@/i18n/I18nProvider";
import { ApiError } from "@/lib/apiTransport";

// A static rotation may write the secret's value in another form than the one
// stored now (a complete connection URL where a bare password sat). The server
// refuses that until the operator accepts it; this says what changes and holds
// the acceptance. It shows forms only, never a value.

export type ValueFormFacts = {
  current_value_form?: string;
  new_value_form?: string;
  new_value_description?: string;
};

// The server marks the blocker with this request field; the notice below says
// the same thing in full, so the blocker list leaves it out.
export function isValueFormBlocker(blocker: string): boolean {
  return blocker.includes("accept_value_form_change");
}

// valueFormRefusal reads the server's 409 for a rotation or schedule that would
// change the form of the value (code value_form_change).
export function valueFormRefusal(error: unknown): ValueFormFacts | null {
  if (!(error instanceof ApiError) || error.status !== 409) return null;
  try {
    const body = JSON.parse(error.body) as { code?: unknown; current_value_form?: unknown; new_value_form?: unknown };
    if (body.code !== "value_form_change") return null;
    return {
      current_value_form: typeof body.current_value_form === "string" ? body.current_value_form : undefined,
      new_value_form: typeof body.new_value_form === "string" ? body.new_value_form : undefined,
    };
  } catch {
    return null;
  }
}

export function ValueFormChangeNotice({
  facts,
  checked,
  onChange,
  className,
}: {
  facts: ValueFormFacts;
  checked: boolean;
  onChange: (accepted: boolean) => void;
  className?: string;
}) {
  const { t } = useTranslation();
  const label = (form: string | undefined): string => {
    switch (form) {
      case "bare_value":
        return t("secrets.valueForm.bare_value");
      case "connection_url":
        return t("secrets.valueForm.connection_url");
      case "connection_keywords":
        return t("secrets.valueForm.connection_keywords");
      case "mysql_dsn":
        return t("secrets.valueForm.mysql_dsn");
      case "json":
        return t("secrets.valueForm.json");
      default:
        return form ?? t("secrets.valueForm.unknown");
    }
  };
  return (
    <div className={`grid gap-2 rounded-control border border-status-warning/50 p-3 text-sm ${className ?? ""}`}>
      <p>
        {t("secrets.valueForm.change", {
          current: label(facts.current_value_form),
          next: facts.new_value_description?.trim() || label(facts.new_value_form),
        })}
      </p>
      <label className="flex items-start gap-3 font-medium">
        <Checkbox checked={checked} onChange={(event) => onChange(event.target.checked)} />
        {t("secrets.valueForm.accept")}
      </label>
    </div>
  );
}
