// SPDX-License-Identifier: BUSL-1.1

import { useEffect, useState } from "react";
import { api, type Me, type ProviderAccessPolicy, type ProviderAccessRequest, type ProviderAccessConsent } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

function validHistory(rows: ProviderAccessConsent[] | null, grant: string): rows is ProviderAccessConsent[] {
  return (
    Array.isArray(rows) &&
    rows.every(
      (row) =>
        row?.grant_id === grant &&
        typeof row.subject === "string" &&
        !!row.subject &&
        (row.reason === undefined || typeof row.reason === "string") &&
        typeof row.approve === "boolean" &&
        Number.isFinite(Date.parse(row.decided_at)),
    ) &&
    new Set(rows.map((row) => row.subject)).size === rows.length
  );
}

export function ProviderGrantHistory({
  actor,
  request,
  policy,
  canDecide,
  refresh,
  close,
}: {
  actor: Me;
  request: ProviderAccessRequest;
  policy: ProviderAccessPolicy | null;
  canDecide: boolean;
  refresh: () => void;
  close: () => void;
}) {
  const { t } = useTranslation();
  const [scope] = useState(() => newIdempotencyKey());
  const grant = request.grant_id;
  const history = useApiQuery(["provider-access", scope, "consents", grant], () => api.providerAccessConsents(grant), { retry: false, gcTime: 0 });
  const rows = !history.error && validHistory(history.data, grant) ? history.data : null;
  const expires = Date.parse(request.expires_at);
  const [expired, setExpired] = useState(() => !Number.isFinite(expires) || Date.now() >= expires);
  useEffect(() => {
    if (expired) return;
    const timer = window.setTimeout(() => setExpired(true), Math.max(0, expires - Date.now()));
    return () => window.clearTimeout(timer);
  }, [expired, expires]);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [receipt, setReceipt] = useState<ProviderAccessConsent | null>(null);
  const [uncertain, setUncertain] = useState(false);
  const stale = !!rows && (request.approvals !== rows.filter((row) => row.approve).length || request.denied !== rows.some((row) => !row.approve));
  const decided = rows?.some((row) => row.subject === actor.subject);
  const open =
    canDecide &&
    policy?.require_tenant_consent &&
    request.approvals < policy.approvals &&
    !request.denied &&
    rows &&
    !history.fetching &&
    !stale &&
    !decided &&
    !expired &&
    !receipt &&
    !uncertain;
  async function decide(approve: boolean) {
    if (!open || busy || (!approve && !reason.trim())) return;
    if (Date.now() >= expires) {
      setExpired(true);
      return;
    }
    setBusy(true);
    try {
      const recorded = await api.consentProviderAccess(grant, { approve, reason: reason.trim() }, newIdempotencyKey(), {
        tenant_id: actor.tenant_id,
        subject: actor.subject,
      });
      if (
        recorded.grant_id !== grant ||
        recorded.subject !== actor.subject ||
        recorded.approve !== approve ||
        !Number.isFinite(Date.parse(recorded.decided_at))
      ) {
        setUncertain(true);
        return;
      }
      setReceipt(recorded);
      setReason("");
      history.refetch();
      refresh();
    } catch {
      setUncertain(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="grid gap-2">
      <Button type="button" size="sm" variant="outline" disabled={busy} onClick={close}>
        {t("providerAccess.history.close")}
      </Button>
      <DecisionList loading={history.loading} rows={rows} />
      {expired ? (
        <p role="status">{t("providerAccess.history.expired")}</p>
      ) : stale && !receipt ? (
        <p role="alert">{t("providerAccess.history.stale")}</p>
      ) : decided && !receipt ? (
        <p>{t("providerAccess.history.decided")}</p>
      ) : null}
      {open && (
        <div className="grid gap-2">
          <label>
            {t("providerAccess.decision.reason")}
            <Input disabled={busy} value={reason} onChange={(e) => setReason(e.target.value)} />
          </label>
          <p>{t("providerAccess.history.help")}</p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" disabled={busy} onClick={() => void decide(true)}>
              {t("providerAccess.decision.approve")}
            </Button>
            <Button type="button" size="sm" variant="destructive-outline" disabled={busy || !reason.trim()} onClick={() => void decide(false)}>
              {t("providerAccess.decision.deny")}
            </Button>
          </div>
        </div>
      )}
      {receipt && <p role="status">{t(receipt.approve ? "providerAccess.decision.approved" : "providerAccess.decision.denied", { grant })}</p>}
      {uncertain && <p role="alert">{t("providerAccess.history.unconfirmed")}</p>}
    </div>
  );
}

function DecisionList({ loading, rows }: { loading: boolean; rows: ProviderAccessConsent[] | null }) {
  const { t } = useTranslation();
  return (
    <>
      {loading ? (
        <p role="status">{t("providerAccess.history.loading")}</p>
      ) : !rows ? (
        <p role="alert">{t("providerAccess.history.unavailable")}</p>
      ) : (
        <ul>
          {rows.map((row) => (
            <li key={row.subject} className="grid gap-1 break-words">
              <strong>{row.subject}</strong>
              <span>{t(row.approve ? "providerAccess.history.approved" : "providerAccess.history.denied", { at: formatDateTime(row.decided_at) })}</span>
              {row.reason && <p>{row.reason}</p>}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

// Closed grants drop out of the active queue. Looking up an ID never
// confers the right to decide on it.
export function PastProviderDecisions() {
  const { t } = useTranslation();
  const [value, setValue] = useState("");
  const [lookup, setLookup] = useState<{ id: string; nonce: string } | null>(null);
  const valid = /^[a-zA-Z0-9_-]{1,128}$/.test(value);
  const query = useApiQuery(["provider-access", "history", lookup?.nonce], () => api.providerAccessConsents(lookup!.id), {
    enabled: !!lookup,
    retry: false,
    gcTime: 0,
  });
  const rows = lookup && !query.error && validHistory(query.data, lookup.id) ? query.data : null;
  return (
    <div className="grid gap-2">
      <label>
        {t("providerAccess.history.id")}
        <Input
          autoComplete="off"
          value={value}
          onChange={(event) => {
            setLookup(null);
            setValue(event.target.value);
          }}
          maxLength={128}
        />
      </label>
      <Button
        type="button"
        variant="outline"
        disabled={!valid || (!!lookup && query.fetching)}
        onClick={() => {
          if (valid) setLookup({ id: value, nonce: newIdempotencyKey() });
        }}
      >
        {t("providerAccess.history.lookup")}
      </Button>
      {lookup && (rows?.length === 0 ? <p role="status">{t("providerAccess.history.none")}</p> : <DecisionList rows={rows} loading={query.loading} />)}
    </div>
  );
}
