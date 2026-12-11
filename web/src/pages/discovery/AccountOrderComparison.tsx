import { useId, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { useApiQuery } from "@/lib/query";
import { Link } from "react-router-dom";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type DiscoveryRun } from "@/lib/api";

export function AccountOrderComparison({ run, onClose }: { run: DiscoveryRun; onClose: () => void }) {
  const { t } = useTranslation();
  const titleID = useId();
  const [cursors, setCursors] = useState(["0"]);
  const after = cursors[cursors.length - 1];
  const { user } = useAuth();
  const canCompare = user?.tenant_id === run.tenant_id && hasPermission(user, "discovery:read");
  const canInspect = canCompare && hasPermission(user, "certs:read");
  const canReview = canInspect && hasPermission(user, "certs:write") && hasPermission(user, "owners:read");
  const read = useApiQuery(
    ["discovery-account-orders", run.tenant_id, user?.subject, user?.permissions, run.id, after],
    async ({ signal }) => {
      const result = await api.getDiscoveryRun(run.id, after, { headers: { "X-Tenant-ID": run.tenant_id }, signal });
      if (result.tenant_id !== run.tenant_id || result.id !== run.id || !result.account_changes) throw new Error("Invalid discovery comparison");
      return result.account_changes;
    },
    { gcTime: 0, retry: false, enabled: canCompare },
  );
  const page = canCompare && !read.fetching && !read.error ? read.data : null;
  const labels = {
    observed: t("discovery.account.observed"),
    replaced: t("discovery.account.replaced"),
    unchanged: t("discovery.account.unchanged"),
    newly_reported: t("discovery.account.new"),
    no_longer_reported: t("discovery.account.absent"),
  };
  return (
    <Dialog open titleId={titleID} onClose={onClose} panelClassName="max-h-[85vh] w-full max-w-3xl overflow-y-auto rounded-lg bg-background p-5">
      <div className="flex items-center justify-between gap-4">
        <h2 id={titleID} className="text-lg font-semibold">
          {run.target_results?.[0]?.target === "sectigo-scm" ? t("discovery.account.sectigoTitle") : t("discovery.account.title")}
        </h2>
        <Button type="button" variant="outline" onClick={onClose}>
          {t("discovery.account.close")}
        </Button>
      </div>
      {canCompare && (read.loading || read.fetching) && <p role="status">{t("discovery.account.loading")}</p>}
      {(!canCompare || read.error) && <p role="alert">{t("discovery.account.readFailed")}</p>}
      {page && (
        <div className="mt-4 grid gap-3">
          {page.status === "baseline" && <p>{t("discovery.account.baseline")}</p>}
          {page.status === "unavailable" && <p>{t("discovery.account.unavailable")}</p>}
          {page.status === "compared" && <p>{t("discovery.account.previous", { id: page.previous_run_id ?? "" })}</p>}
          {page.status !== "unavailable" && !page.items.length && <p>{t("discovery.account.empty")}</p>}
          {page.items.map((item) => (
            <details key={item.order_id} className="border-b pb-2 text-sm">
              <summary className="cursor-pointer">
                {t("discovery.account.order", { id: item.order_id })} · {labels[item.status]}
              </summary>
              {item.previous_certificate_id && (
                <p className="mt-2 break-all font-mono">
                  {t("discovery.account.before", { id: item.previous_certificate_id, fingerprint: item.previous_fingerprint ?? "" })}
                </p>
              )}
              {item.current_certificate_id && (
                <p className="mt-2 break-all font-mono">
                  {t("discovery.account.after", { id: item.current_certificate_id, fingerprint: item.current_fingerprint ?? "" })}
                </p>
              )}
              <div className="mt-2 flex flex-wrap gap-3">
                {canInspect && item.previous_fingerprint && (
                  <Link className="text-brand-accent underline" to={`/certificates?fingerprint=${encodeURIComponent(item.previous_fingerprint)}`}>
                    {t("discovery.account.inspectPrevious")}
                  </Link>
                )}
                {canReview && item.current_fingerprint && (
                  <Link
                    className="text-brand-accent underline"
                    to={`/certificates?${new URLSearchParams({ import: "account", run: run.id, order: item.order_id, order_fingerprint: item.current_fingerprint })}`}
                  >
                    {t("discovery.account.reviewRenewal")}
                  </Link>
                )}
                {canInspect && item.current_fingerprint && (
                  <Link className="text-brand-accent underline" to={`/certificates?fingerprint=${encodeURIComponent(item.current_fingerprint)}`}>
                    {t("discovery.account.inspectCurrent")}
                  </Link>
                )}
              </div>
            </details>
          ))}
        </div>
      )}
      <div className="mt-3 flex gap-2">
        {cursors.length > 1 && (
          <Button type="button" variant="outline" onClick={() => setCursors(cursors.slice(0, -1))}>
            {t("discovery.account.back")}
          </Button>
        )}
        {page?.next_after && (
          <Button type="button" variant="outline" onClick={() => setCursors([...cursors, page.next_after!])}>
            {t("discovery.account.next")}
          </Button>
        )}
      </div>
    </Dialog>
  );
}
