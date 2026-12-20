import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type IdentityApplicationView, type IdentityTransitionPreview } from "@/lib/api";
import { lifecycleApproval, type LifecycleApproval } from "@/lib/lifecycleCommand";
import { useApiQuery } from "@/lib/query";
import { HostDeliveryRecovery, failedHostCheck } from "@/pages/connectors/HostDeliveryRecovery";

type Pool = NonNullable<IdentityApplicationView["host_pool"]>;
type Member = Pool["members"][number];
type Props = { view: IdentityApplicationView; pool: Pool; refresh: () => void };
type Review = { member: Member; plan: IdentityTransitionPreview; accepted?: boolean; approval?: LifecycleApproval; uncertain?: boolean };

function sameTarget(a: Member, b: Member) {
  return a.identity_id === b.identity_id && a.target_id === b.target_id && a.revision === b.revision && a.address === b.address;
}

function currentRoster(pool: Pool | undefined, group: string, rows: Review[]) {
  return (
    pool?.id === group && !pool.truncated && pool.members.length === rows.length && rows.every(({ member }) => pool.members.some((m) => sameTarget(m, member)))
  );
}

function unchanged(member: Member, latest: Member) {
  return (
    sameTarget(member, latest) && latest.state === "verified" && member.certificate_id === latest.certificate_id && member.fingerprint === latest.fingerprint
  );
}

// Re-read the receipt by ID. A matching DNS name or agent label is not an
// authorization to retry. The recovery component checks the signed attempt
// again before making the action available.
function Recovery({ member, tenant, refresh }: { member: Member; tenant: string; refresh: () => void }) {
  const { t } = useTranslation();
  const result = useApiQuery(
    ["application-host-receipt", tenant, member.receipt_id],
    async () => {
      const receipt = await api.connectorDelivery(member.receipt_id ?? "");
      if (
        receipt.id !== member.receipt_id ||
        receipt.identity_id !== member.identity_id ||
        receipt.target !== member.target_name ||
        receipt.tenant_id !== tenant ||
        receipt.fingerprint !== member.fingerprint ||
        !failedHostCheck(receipt) ||
        (receipt.retry && (receipt.retry.target_id !== member.target_id || receipt.retry.target_revision !== member.revision))
      )
        throw Error(t("hostPool.unavailable"));
      return receipt;
    },
    { retry: false },
  );
  if (result.error) return <p role="alert">{t("hostPool.unavailable")}</p>;
  if (!result.data) return <p role="status">{t("hostPool.inFlight")}</p>;
  return <HostDeliveryRecovery initial={result.data} onResult={refresh} />;
}

export function ApplicationHostPool(props: Props) {
  const { user } = useAuth();
  if (!user || user.tenant_id !== props.view.identity.tenant_id) return null;
  return <PoolReview key={JSON.stringify([user.tenant_id, user.subject, props.pool.id])} {...props} account={user} />;
}

function PoolReview({ view, pool, refresh, account }: Props & { account: { tenant_id: string; subject: string } }) {
  const { t, formatDateTime } = useTranslation();
  const [rows, setRows] = useState<Review[]>([]);
  const [started, setStarted] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [inspect, setInspect] = useState("");
  const inFlight = useRef<AbortController | null>(null);
  useEffect(
    () => () => {
      inFlight.current?.abort();
    },
    [],
  );
  const current = currentRoster(pool, pool.id, rows);
  const outstanding = rows.filter((r) => !r.accepted);
  const ready =
    pool.can_renew &&
    !pool.truncated &&
    pool.members.length >= 2 &&
    pool.verified === pool.members.length &&
    new Set(pool.members.map((m) => m.identity_id)).size === pool.members.length &&
    new Set(pool.members.map((m) => m.target_id)).size === pool.members.length &&
    pool.members.every((m) => m.state === "verified" && m.certificate_id && m.fingerprint && m.revision && m.target_id);
  const replaced = (r: Review) =>
    r.accepted &&
    pool.members.some(
      (m) =>
        sameTarget(m, r.member) &&
        m.state === "verified" &&
        !!m.fingerprint &&
        !!m.certificate_id &&
        m.fingerprint !== r.member.fingerprint &&
        m.certificate_id !== r.member.certificate_id,
    );
  const verified = rows.filter(replaced).length;
  const done = started && current && verified === rows.length;
  const active = started && outstanding.length > 0;
  function clear() {
    setRows([]);
    setError("");
    setStarted(false);
  }
  async function run(kind: "review" | "submit") {
    if (inFlight.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    inFlight.current = controller;
    setBusy(true);
    setError("");
    try {
      if (kind === "review") {
        if (!ready) return;
        const plans: Review[] = [];
        for (const member of pool.members) {
          signal.throwIfAborted();
          const plan = await api.previewSelectedRenewal(member.identity_id, member.certificate_id ?? "", account, signal);
          const s = plan.selected_renewal;
          if (
            !plan.ready ||
            !plan.request_fingerprint ||
            plan.to !== "renewing" ||
            plan.from !== "deployed" ||
            plan.identity_id !== member.identity_id ||
            plan.identity_name !== view.identity.name ||
            plan.owner_id !== view.identity.owner_id ||
            !s ||
            s.owner_id !== plan.owner_id ||
            s.certificate_id !== member.certificate_id ||
            s.fingerprint !== member.fingerprint ||
            s.target_id !== member.target_id ||
            s.target_revision !== member.revision ||
            s.issuer_id !== view.issuer.id ||
            s.issuer_source !== view.issuer.source
          )
            throw Error();
          plans.push({ member, plan });
        }
        if (!signal.aborted) setRows(plans);
        return;
      }
      // Recheck the whole explicit membership immediately before submitting.
      // Follow-up attempts use only unaccepted plans and their original keys.
      const latest = await api.identityApplication(view.identity.id);
      const fresh = latest.host_pool;
      if (
        latest.identity.id !== view.identity.id ||
        latest.identity.tenant_id !== account.tenant_id ||
        !fresh ||
        !currentRoster(fresh, pool.id, rows) ||
        (!started && !fresh.can_renew) ||
        !outstanding.every((r) => fresh.members.some((m) => unchanged(r.member, m)))
      )
        throw Error();
      signal.throwIfAborted();
      setStarted(true);
      for (const row of outstanding) {
        if (signal.aborted) return;
        const id = row.member.identity_id;
        let next: Review;
        try {
          const result = await api.applySelectedRenewal(row.plan, account, signal);
          if (result.id !== id || result.tenant_id !== account.tenant_id) throw Error();
          next = { member: row.member, plan: row.plan, accepted: true };
        } catch (err) {
          const approval = lifecycleApproval(err) ?? undefined;
          next = { member: row.member, plan: row.plan, approval, uncertain: !approval };
        }
        if (!signal.aborted) setRows((old) => old.map((r) => (r.member.identity_id === id ? next : r)));
      }
    } catch {
      if (!signal.aborted) setError(t("hostPool.drift"));
    } finally {
      if (!signal.aborted) {
        setBusy(false);
        if (kind === "submit") refresh();
      }
      inFlight.current = null;
    }
  }

  if (pool.truncated)
    return (
      <p role="alert" className="mt-3 text-body text-status-warning">
        {t("hostPool.missing")}
      </p>
    );
  return (
    <section className="my-4 min-w-0 space-y-3 rounded-control border border-border p-4 text-body" aria-labelledby="pool-heading">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 id="pool-heading" className="break-words font-semibold">
          {t("hostPool.title", { name: view.identity.name })}
        </h4>
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={refresh}>
          {t("hostPool.refresh")}
        </Button>
      </div>
      <p className="text-muted-foreground">{t("hostPool.help")}</p>
      <div role="status">
        <p className={pool.verified === pool.members.length ? "font-semibold" : "font-semibold text-status-warning"}>
          {t("hostPool.count", { verified: String(pool.verified), count: String(pool.members.length) })}
        </p>
        {started && current && <p>{done ? t("hostPool.done") : t("hostPool.progress", { verified: String(verified), count: String(rows.length) })}</p>}
      </div>
      <ul className="min-w-0 divide-y divide-border">
        {pool.members.map((m) => {
          const row = rows.find((r) => sameTarget(r.member, m));
          const binding = row?.plan.selected_renewal;
          const open = inspect === m.receipt_id;
          const name = m.target_name || m.identity_id;
          return (
            <li key={m.identity_id} className="min-w-0 space-y-2 py-3">
              <div className="flex flex-wrap justify-between gap-2">
                <Link
                  className="break-all font-semibold text-primary underline"
                  to={"/identities?identity=" + encodeURIComponent(m.identity_id)}
                  aria-label={t("hostPool.details", { name })}
                >
                  {name}
                </Link>
                <span className={m.state === "verified" ? "font-medium" : "font-medium text-status-warning"}>{t(`hostPool.${m.state}`)}</span>
              </div>
              {m.address && <p className="break-all text-caption">{m.address}</p>}
              {m.checked_at && <p className="text-caption text-muted-foreground">{t("hostPool.at", { at: formatDateTime(m.checked_at) })}</p>}
              {m.fingerprint && (
                <dl className="space-y-1 text-caption">
                  <dt>{t("hostPool.expected")}</dt>
                  <dd className="break-all font-mono">{m.fingerprint}</dd>
                  {m.state !== "verified" && (
                    <>
                      <dt>{t("hostPool.observed")}</dt>
                      <dd className="break-all font-mono">{m.observed_fingerprint || t("hostPool.unknown")}</dd>
                    </>
                  )}
                </dl>
              )}
              {binding && row && (
                <div className="space-y-1 break-words rounded-control bg-muted/40 p-2">
                  <p>
                    {t("hostPool.reviewRoute", {
                      issuer: view.issuer.name || binding.issuer_id,
                      profile: binding.profile.profile_name || t("hostPool.defaultProfile"),
                      target: name,
                    })}
                  </p>
                  {binding.certificate_owner_id && <p>{t("certificates.selectedRenewalResponder", { owner: binding.certificate_owner_id })}</p>}
                  {!started ? (
                    <p>{t(binding.approval_required ? "hostPool.approval" : "hostPool.direct")}</p>
                  ) : row.approval ? (
                    <Link className="text-primary underline" to={"/approvals?status=pending&request=" + encodeURIComponent(row.approval.requestId)}>
                      {t("hostPool.waiting", { status: row.approval.status })}
                    </Link>
                  ) : row.uncertain ? (
                    <p>{t("hostPool.uncertain")}</p>
                  ) : row.accepted ? (
                    <p>{t(replaced(row) ? "hostPool.proof" : "hostPool.submitted")}</p>
                  ) : null}
                </div>
              )}
              {m.state === "failed" && m.receipt_id && (
                <>
                  <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => setInspect(open ? "" : (m.receipt_id ?? ""))}>
                    {open ? t("hostPool.close") : t("hostPool.recheck", { name })}
                  </Button>
                  {open && <Recovery key={m.receipt_id} member={m} tenant={account.tenant_id} refresh={refresh} />}
                </>
              )}
            </li>
          );
        })}
      </ul>
      {error && (
        <p className="text-status-warning" role="alert">
          {error}
        </p>
      )}
      {rows.length > 0 && !current && <p role="alert">{t("hostPool.changes")}</p>}
      {!!rows.length && !started && current && <p>{t("hostPool.reviewHelp")}</p>}
      {active && !busy && <p>{t("hostPool.partial")}</p>}
      {!rows.length && !ready && <p className="text-muted-foreground">{t("hostPool.notReady")}</p>}
      <div className="flex flex-wrap gap-2">
        {!rows.length && ready && (
          <Button type="button" loading={busy} disabled={busy} onClick={() => void run("review")}>
            {t("hostPool.review")}
          </Button>
        )}
        {!!rows.length && current && (active || (!started && ready)) && (
          <Button type="button" loading={busy} disabled={busy} onClick={() => void run("submit")}>
            {t(started ? "hostPool.resume" : "hostPool.apply")}
          </Button>
        )}
        {!!rows.length && (
          <Button type="button" variant="outline" disabled={busy} onClick={clear}>
            {t(done ? "hostPool.discard" : "hostPool.cancel")}
          </Button>
        )}
      </div>
    </section>
  );
}
