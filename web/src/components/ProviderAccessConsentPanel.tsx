// SPDX-License-Identifier: BUSL-1.1

import { useLayoutEffect, useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { api, type Me, type ProviderAccessPolicy, type ProviderAccessRequest } from "@/lib/api";
import { hasPermission } from "@/lib/access";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { ProviderGrantHistory, PastProviderDecisions } from "@/components/ProviderGrantHistory";

export function ProviderAccessConsentPanel() {
  const { user } = useAuth();
  const read = useCan("access:read");
  const write = useCan("access:write") && hasPermission(user, "access:write");
  if (!user?.tenant_id || !user.subject || !read || !hasPermission(user, "access:read") || typeof api.providerAccessPolicy !== "function") return null;
  const scope = JSON.stringify([user.tenant_id, user.subject, user.signed_in_at, user.permissions, user.roles, write]);
  return <ConsentWorkspace key={scope} actor={user} write={write} />;
}

function validPolicy(p: ProviderAccessPolicy | null): p is ProviderAccessPolicy {
  return !!p && typeof p.require_tenant_consent === "boolean" && Number.isInteger(p.approvals) && p.approvals >= 1 && p.approvals <= 10;
}

function ConsentWorkspace({ actor, write }: { actor: Me; write: boolean }) {
  const { t } = useTranslation();
  const [scope] = useState(() => newIdempotencyKey());
  const options = { retry: false, gcTime: 0, live: { intervalMs: 30000 } } as const;
  const policy = useApiQuery(["provider-access", scope, "policy"], () => api.providerAccessPolicy(), options);
  const requests = useApiQuery(["provider-access", scope, "requests"], () => api.providerAccessRequests(), options);
  const p = !policy.error && validPolicy(policy.data) ? policy.data : null;
  const rows =
    !requests.error &&
    Array.isArray(requests.data) &&
    requests.data.every(
      (item) =>
        item &&
        /^[a-zA-Z0-9_-]{1,128}$/.test(item.grant_id) &&
        typeof item.reason === "string" &&
        typeof item.operator_email === "string" &&
        Number.isInteger(item.approvals) &&
        item.approvals >= 0 &&
        typeof item.denied === "boolean",
    ) &&
    new Set(requests.data.map((row) => row.grant_id)).size === requests.data.length
      ? requests.data
      : null;
  const [review, setReview] = useState<ProviderAccessPolicy | null>(null);
  const [selected, setSelected] = useState<ProviderAccessRequest | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const current = useRef(false);
  useLayoutEffect(() => {
    current.current = true;
    return () => {
      current.current = false;
    };
  }, []);
  const pending = useRef<{ input: string; key: string } | null>(null);

  async function save(prior: ProviderAccessPolicy) {
    if (!write || busy || prior !== p || review !== p || policy.fetching) return;
    setBusy(true);
    setError("");
    setNotice("");
    const input = { require_tenant_consent: !prior.require_tenant_consent, approvals: prior.approvals, edit_revision: prior.edit_revision };
    try {
      // A policy read must succeed before changing the two-custodian safeguard.
      const fresh = await api.providerAccessPolicy();
      if (!current.current) return;
      if (!validPolicy(fresh) || JSON.stringify(fresh) !== JSON.stringify(prior)) {
        setError(t("providerAccess.policy.changed"));
        return;
      }
      const snapshot = JSON.stringify(prior);
      if (pending.current?.input !== snapshot) pending.current = { input: snapshot, key: newIdempotencyKey() };
      const saved = await api.putProviderAccessPolicy(input, pending.current.key, { tenant_id: actor.tenant_id, subject: actor.subject });
      if (!current.current) return;
      const confirmed = await api.providerAccessPolicy();
      if (
        ![saved, confirmed].every(
          (item) => validPolicy(item) && item.require_tenant_consent === input.require_tenant_consent && item.approvals === input.approvals,
        )
      ) {
        setError(t("providerAccess.policy.changed"));
        return;
      }
      pending.current = null;
      setNotice(t(input.require_tenant_consent ? "providerAccess.policy.enabled" : "providerAccess.policy.disabled"));
    } catch {
      setError(t("providerAccess.policy.failed"));
    } finally {
      if (current.current) {
        setBusy(false);
        setReview(null);
        policy.refetch();
        requests.refetch();
      }
    }
  }
  return (
    <section aria-labelledby="provider-access-heading" className="ui-panel space-y-2 p-comfortable">
      <h2 id="provider-access-heading" className="text-title font-semibold">
        {t("providerAccess.heading")}
      </h2>
      <p className="text-caption text-muted-foreground">{t("providerAccess.intro")}</p>
      {policy.loading ? (
        <p role="status">{t("providerAccess.policy.loading")}</p>
      ) : p ? (
        <p className="text-sm">
          {p.require_tenant_consent ? t("providerAccess.policy.required", { approvals: p.approvals }) : t("providerAccess.policy.notRequired")}
        </p>
      ) : (
        <p role="alert">{t("providerAccess.policy.unavailable")}</p>
      )}
      {p &&
        write &&
        (review === p ? (
          <div className="grid gap-2">
            <p>{t(p.require_tenant_consent ? "providerAccess.policy.stopReview" : "providerAccess.policy.startReview", { count: p.approvals })}</p>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" disabled={busy} onClick={() => setReview(null)}>
                {t("source.cancel.19766ed6cc")}
              </Button>
              <Button type="button" variant="destructive" disabled={busy || policy.fetching} onClick={() => void save(p)}>
                {t("providerAccess.policy.confirm")}
              </Button>
            </div>
          </div>
        ) : (
          <Button
            type="button"
            variant="outline"
            disabled={busy || policy.fetching}
            onClick={() => {
              setSelected(null);
              setNotice("");
              setError("");
              setReview(p);
            }}
          >
            {t(p.require_tenant_consent ? "providerAccess.policy.turnOff" : "providerAccess.policy.turnOn")}
          </Button>
        ))}
      {notice && <p role="status">{notice}</p>}
      {error && <p role="alert">{error}</p>}
      <h3 className="text-sm font-semibold">{t("providerAccess.requests.heading")}</h3>
      {requests.loading ? (
        <p role="status">{t("providerAccess.requests.loading")}</p>
      ) : !rows ? (
        <p role="alert">{t("providerAccess.requests.unavailable")}</p>
      ) : rows.length === 0 ? (
        <p className="text-caption text-muted-foreground">{t("providerAccess.requests.none")}</p>
      ) : (
        <ul className="grid gap-2">
          {rows.map((request) => (
            <li key={request.grant_id} className="rounded-control border border-border p-2 text-sm">
              <p>
                <span className="font-mono">{request.grant_id}</span> · {request.operator_email || "-"}
              </p>
              <p>
                {request.reason} · {t("providerAccess.requests.expires", { at: formatDateTime(request.expires_at) })}
              </p>
              <p className="text-caption">
                {request.denied ? t("providerAccess.requests.denied") : t("providerAccess.requests.approvals", { count: request.approvals })}
              </p>
              {request === selected ? (
                <ProviderGrantHistory
                  key={JSON.stringify([request, p])}
                  actor={actor}
                  request={request}
                  policy={p}
                  canDecide={write && !policy.fetching && !requests.fetching && !busy}
                  refresh={requests.refetch}
                  close={() => setSelected(null)}
                />
              ) : (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => {
                    setReview(null);
                    setSelected(request);
                  }}
                >
                  {t("providerAccess.history.open")}
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      <Button
        type="button"
        variant="outline"
        disabled={busy || policy.fetching || requests.fetching}
        onClick={() => {
          setReview(null);
          setSelected(null);
          policy.refetch();
          requests.refetch();
          setNotice("");
          setError("");
        }}
      >
        {t("providerAccess.refresh")}
      </Button>
      <PastProviderDecisions />
    </section>
  );
}
