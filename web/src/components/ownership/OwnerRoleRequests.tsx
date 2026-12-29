import { useState } from "react";
import { api } from "@/lib/api";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useToast } from "@/components/ToastProvider";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { who } from "@/lib/people";

/** What the signed-in person was asked to accept: the responsibility an owner record gives them,
 * with the deputy, and the two answers. Shown on Home and on Alerts. It shows nothing when
 * nobody asked. */
export function OwnerRoleRequests() {
  const { user } = useAuth();
  const allowed = !!user && hasPermission(user, "notifications:read");
  const query = useApiQuery(["owner-role-requests"], () => api.ownerRoleRequests(), { enabled: allowed });
  const items = query.data?.items ?? [];
  if (!allowed || items.length === 0) return null;
  return <RequestList items={items} canAnswer={hasPermission(user!, "notifications:write")} />;
}

type Items = NonNullable<Awaited<ReturnType<typeof api.ownerRoleRequests>>>["items"];

function RequestList({ items, canAnswer }: { items: Items; canAnswer: boolean }) {
  const { t, formatDate } = useTranslation();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [declining, setDeclining] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function answer(ownerID: string, role: "owner" | "backup", answer: "accepted" | "declined") {
    setBusy(true);
    setError(null);
    try {
      await api.answerOwnerRole(ownerID, { role, answer, reason: answer === "declined" ? reason.trim() : undefined }, newIdempotencyKey());
      toast({ kind: "success", title: t("owners.role.answered") });
      setDeclining(null);
      setReason("");
      await queryClient.invalidateQueries({ queryKey: ["owner-role-requests"] });
      void queryClient.invalidateQueries({ queryKey: ["owner-responsibility", ownerID] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="grid gap-3 rounded-panel border border-border bg-card p-4" aria-labelledby="owner-role-requests-title">
      <h2 id="owner-role-requests-title" className="text-title font-semibold">
        {t("owners.role.requests.heading")}
      </h2>
      <ul className="grid gap-4">
        {items.map((item) => {
          const key = `${item.owner_id}/${item.role}`;
          return (
            <li key={key} className="grid gap-2 text-sm">
              <p>
                {t("owners.role.requests.item", {
                  who: who(item.assigned_by, item.assigned_by_person) || t("owners.role.requests.unknownWho"),
                  owner: item.owner_name,
                  count: String(item.assets),
                })}
              </p>
              {!!item.asset_names?.length && (
                <p className="break-all font-medium">
                  <span>{item.asset_names.join(", ")}</span>
                  {item.assets > item.asset_names.length && (
                    <span className="ms-1">{t("owners.role.requests.more", { count: String(item.assets - item.asset_names.length) })}</span>
                  )}
                </p>
              )}
              {item.other && (
                <p>
                  {item.role === "owner" ? t("owners.role.requests.deputy", { name: item.other }) : t("owners.role.requests.ownerIs", { name: item.other })}
                </p>
              )}
              <p className="text-muted-foreground">{t("owners.role.requests.since", { date: formatDate(item.since) })}</p>
              {declining === key ? (
                <div className="grid gap-2">
                  <label className="grid gap-1 font-medium">
                    {t("owners.role.declineReason")}
                    <Textarea className="min-h-16 font-normal" value={reason} onChange={(event) => setReason(event.target.value)} maxLength={2000} />
                  </label>
                  <p className="text-muted-foreground">
                    {t("owners.role.declineNote", { name: who(item.assigned_by, item.assigned_by_person) || t("owners.role.requests.unknownWho") })}
                  </p>
                  <div className="flex gap-2">
                    <Button type="button" size="sm" disabled={busy || !reason.trim()} onClick={() => void answer(item.owner_id, item.role, "declined")}>
                      {t("owners.role.declineConfirm")}
                    </Button>
                    <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => setDeclining(null)}>
                      {t("source.cancel.19766ed6cc")}
                    </Button>
                  </div>
                </div>
              ) : (
                <div className="flex gap-2">
                  <Button type="button" size="sm" disabled={busy || !canAnswer} onClick={() => void answer(item.owner_id, item.role, "accepted")}>
                    {t("owners.role.accept")}
                  </Button>
                  <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => setDeclining(key)}>
                    {t("owners.role.decline")}
                  </Button>
                </div>
              )}
            </li>
          );
        })}
      </ul>
      {error && <p className="text-sm text-risk-critical">{error}</p>}
    </section>
  );
}
