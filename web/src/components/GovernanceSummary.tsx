import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

/** How requests are decided here: regulated or standard, how many approvals a request needs,
 * who can give them, and whether the organization has enough people for it. */
export function GovernanceSummary() {
  const { t } = useTranslation();
  const governance = useApiQuery(["governance"], () => api.governance(), { retry: false });
  const data = governance.data;
  if (!data?.kinds) return null;
  const short = data.kinds.filter((kind) => !kind.enough);
  return (
    <section aria-label={t("governance.heading")} className="min-w-0 rounded-control border border-border bg-muted/20 p-3 text-sm">
      <h2 className="font-semibold">{data.mode === "regulated" ? t("governance.regulated") : t("governance.standard")}</h2>
      <p>{data.second_person ? t("governance.needs", { count: data.approvals_required }) : t("governance.alone")}</p>
      {data.second_person ? (
        <dl className="mt-2 grid gap-1">
          {data.kinds.map((kind) => (
            <div key={kind.kind} className="wrap-anywhere">
              <dt className="inline font-medium">{kind.title}: </dt>
              <dd className="inline">{kind.deciders.length ? kind.deciders.join(", ") : t("governance.nobody")}</dd>
            </div>
          ))}
        </dl>
      ) : null}
      {short.length ? (
        <p role="alert" className="mt-2 text-status-warning">
          {t("governance.short", { count: data.approvals_required + 1, kinds: short.map((kind) => kind.title).join(", ") })}
        </p>
      ) : null}
    </section>
  );
}
