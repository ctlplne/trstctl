import { useState } from "react";
import { Button } from "@/components/ui/button";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { formatDateTime } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { CloudFootprint, CloudRemovalPlan } from "@/lib/cloudApi";

// What trstctl wrote into accounts and other targets. A secret copy is removed after a
// preview that reads the target; where two people decide, the removal waits for one approval.
export function CloudFootprintPanel() {
  const { t } = useTranslation();
  const canWrite = useCan("secrets:write");
  const [footprint, setFootprint] = useState<CloudFootprint | null>(null);
  const [plan, setPlan] = useState<CloudRemovalPlan | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<{ title: string; detail: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(title: string, action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (cause) {
      const detail = apiProblemMessage(cause, title);
      if (detail.includes("approval_required")) setNotice(t("cloudFootprint.approval"));
      else setError({ title, detail });
    } finally {
      setBusy(false);
    }
  }
  const load = () =>
    run(t("cloudFootprint.failed"), async () => {
      setFootprint(await api.cloudFootprint());
    });
  const preview = (target: string, name: string) =>
    run(t("cloudFootprint.removeFailed"), async () => {
      setNotice(null);
      setPlan(await api.previewCloudRemoval(target, name));
    });
  const remove = (reviewed: CloudRemovalPlan) =>
    run(t("cloudFootprint.removeFailed"), async () => {
      await api.removeCloudCopy(reviewed.target, reviewed.name, reviewed.plan_digest);
      setPlan(null);
      setNotice(t("cloudFootprint.queued"));
      setFootprint(await api.cloudFootprint());
    });
  const kinds = {
    secret: t("cloudFootprint.kind.secret"),
    certificate: t("cloudFootprint.kind.certificate"),
    decoy_user: t("cloudFootprint.kind.decoy_user"),
    retired_access_key: t("cloudFootprint.kind.retired_access_key"),
  };

  return (
    <section aria-labelledby="cloud-footprint-heading" className="grid gap-3 border-t border-border pt-4 text-sm">
      <div>
        <h3 id="cloud-footprint-heading" className="font-semibold">
          {t("cloudFootprint.title")}
        </h3>
        <p className="mt-1 max-w-3xl text-muted-foreground">{t("cloudFootprint.help")}</p>
      </div>
      <Button type="button" variant="outline" className="justify-self-start" disabled={busy} onClick={() => void load()}>
        {t("cloudFootprint.load")}
      </Button>
      {error ? <ErrorState title={error.title}>{error.detail}</ErrorState> : null}
      {notice ? <p role="status">{notice}</p> : null}
      {footprint && footprint.items.length === 0 ? <p className="text-muted-foreground">{t("cloudFootprint.empty")}</p> : null}
      {footprint && footprint.items.length > 0 ? (
        <ul className="grid gap-2">
          {footprint.items.map((item) => (
            <li key={`${item.kind}:${item.system}:${item.name}`} className="grid gap-1 rounded-control border border-border p-3">
              <p className="flex flex-wrap gap-2">
                <strong>{kinds[item.kind]}</strong>
                <span className="break-all font-mono text-xs">{item.name}</span>
                <span className="text-muted-foreground">{item.system}</span>
                {item.last_written_at ? <span>{t("cloudFootprint.written", { at: formatDateTime(item.last_written_at) })}</span> : null}
                {item.state ? <span>{item.state}</span> : null}
              </p>
              <p className="text-muted-foreground">{item.how_to_remove}</p>
              {item.removable && canWrite ? (
                <Button type="button" variant="outline" className="justify-self-start" disabled={busy} onClick={() => void preview(item.system, item.name)}>
                  {t("cloudFootprint.preview", { name: item.name })}
                </Button>
              ) : null}
              {plan && plan.target === item.system && plan.name === item.name ? (
                <div className="grid gap-2">
                  <p>{plan.reason}</p>
                  {plan.action === "delete" ? (
                    <Button type="button" className="justify-self-start" disabled={busy} onClick={() => void remove(plan)}>
                      {t("cloudFootprint.remove", { name: plan.name, target: plan.target })}
                    </Button>
                  ) : null}
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
