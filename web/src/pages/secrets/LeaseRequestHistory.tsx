import { useState } from "react";
import { useLeaseDeadlines } from "@/pages/secrets/useLeaseDeadlines";
import { useAuth } from "@/auth/AuthProvider";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { ApiError, api, type DynamicLease, type DynamicLeaseReceipt } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery } from "@/lib/query";
import { leaseMetadataOnly } from "./SecretsPageParts";

// An intermediary can discard the whole reply. Treat the request ID as
// optional and always offer server-side recovery after an uncertain result.
export function pendingLeaseID(failure: unknown) {
  if (!(failure instanceof ApiError) || failure.status !== 504) return "";
  try {
    const problem = JSON.parse(failure.body) as { code?: string; lease_id?: unknown };
    return problem.code === "lease_request_pending" && typeof problem.lease_id === "string" && /^lease-[a-zA-Z0-9-]{1,80}$/.test(problem.lease_id)
      ? problem.lease_id
      : "";
  } catch {
    return "";
  }
}

export function LeaseRequestHistory({
  interrupted = false,
  requestID = "",
  disabled = false,
  onInspect,
}: {
  interrupted?: boolean;
  requestID?: string;
  disabled?: boolean;
  onInspect: (lease: DynamicLease) => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const [visible, setVisible] = useState(interrupted);
  const [cursor, setCursor] = useState("");
  const [loading, setLoading] = useState("");
  const [failure, setFailure] = useState<string | null>(null);
  const query = useApiQuery(
    ["my-dynamic-leases", user?.tenant_id, user?.subject, cursor],
    async ({ signal }) => {
      const page = await api.myDynamicLeases(cursor, signal);
      // Copy only receipt fields, even if an older service sends extra data.
      return {
        next_cursor: page.next_cursor,
        items: page.items.map(({ id, provider, role, requested_at, expires_at, state, revocation_status }) => ({
          id,
          provider,
          role,
          requested_at,
          expires_at,
          state,
          revocation_status,
        })),
      };
    },
    { enabled: visible, retry: false, gcTime: 0, live: visible ? { intervalMs: 5000 } : undefined },
  );
  const leaseNow = useLeaseDeadlines(query.data?.items);
  async function inspect(row: DynamicLeaseReceipt) {
    setLoading(row.id);
    setFailure(null);
    try {
      const current = await api.getDynamicLease(row.id);
      if (current.id !== row.id || current.provider !== row.provider || current.role !== row.role) throw new Error(t("secrets.dynamic.metadataMismatch"));
      setVisible(false);
      setCursor("");
      onInspect(leaseMetadataOnly(current));
    } catch (err) {
      setFailure(apiProblemMessage(err, t("secrets.history.loadFailed")));
    } finally {
      setLoading("");
    }
  }
  return (
    <section className="grid gap-2 rounded-control border border-border p-3 text-sm" aria-label={t("secrets.history.title")}>
      {interrupted ? (
        <p role="status" className="break-words">
          {requestID ? t("secrets.history.saved", { id: requestID }) : t("secrets.history.timeout")}
        </p>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          variant="outline"
          aria-expanded={visible}
          disabled={!!loading}
          onClick={() => {
            setFailure(null);
            setCursor("");
            if (!visible) query.refetch();
            setVisible(!visible);
          }}
        >
          {t("secrets.history.title")}
        </Button>
        {visible ? (
          <Button type="button" variant="ghost" disabled={query.fetching || !!loading} onClick={query.refetch}>
            {t("secrets.history.refresh")}
          </Button>
        ) : null}
      </div>
      {visible ? (
        <div className="grid gap-3">
          <p className="text-muted-foreground">{t("secrets.history.help")}</p>
          {query.error || failure ? <ErrorState title={t("secrets.history.loadFailed")}>{query.error ?? failure}</ErrorState> : null}
          {query.loading ? <LoadingState>{t("secrets.dynamic.loading")}</LoadingState> : null}
          {!query.error && query.data?.items.length === 0 ? <p>{t("secrets.history.empty")}</p> : null}
          {!query.error &&
            query.data?.items.map((row) => (
              <div key={row.id} className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
                <div className="min-w-0 space-y-1 break-words">
                  <div className="flex flex-wrap items-center gap-2">
                    <strong>
                      {row.provider} · {row.role}
                    </strong>
                    <StatusBadge value={row.state} />
                    {row.revocation_status === "completed"
                      ? t("secrets.history.finished")
                      : row.revocation_status === "failed"
                        ? t("secrets.dynamic.providerRevokeFailed")
                        : row.revocation_status === "pending"
                          ? t("secrets.dynamic.providerRevokePending")
                          : row.state === "active" && Date.parse(row.expires_at) <= leaseNow
                            ? t("secrets.history.expired")
                            : null}
                  </div>
                  <p className="break-all">{row.id}</p>
                  <p className="text-muted-foreground">
                    {t("secrets.history.requested", { date: formatDateTime(row.requested_at, undefined, { timeStyle: "long" }) })} ·{" "}
                    {t("secrets.history.expires", { date: formatDateTime(row.expires_at, undefined, { timeStyle: "long" }) })}
                  </p>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  type="button"
                  disabled={disabled || !!loading}
                  loading={loading === row.id}
                  aria-label={t("secrets.history.inspect", { id: row.id })}
                  onClick={() => void inspect(row)}
                >
                  {t("workloads.leases.loadButton")}
                </Button>
              </div>
            ))}
          <div className="flex flex-wrap gap-2">
            {cursor ? (
              <Button variant="ghost" type="button" disabled={!!loading} onClick={() => setCursor("")}>
                {t("secrets.history.latest")}
              </Button>
            ) : null}
            {query.data?.next_cursor && !query.error ? (
              <Button variant="outline" type="button" disabled={!!loading} onClick={() => setCursor(query.data?.next_cursor ?? "")}>
                {t("secrets.history.older")}
              </Button>
            ) : null}
          </div>
        </div>
      ) : null}
    </section>
  );
}
