import { KeyStanding } from "@/components/KeyStanding";
import { useRef, useState, type ReactNode } from "react";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { ApiError, api, type APIToken, type APITokenList } from "@/lib/api";
import { who } from "@/lib/people";

type Props = {
  page: APITokenList;
  renderRegion: (table: ReactNode) => ReactNode;
  admin?: boolean;
  canRevoke: boolean;
  onAccepted?: (id: string) => void;
  onRefresh: (page: APITokenList) => void;
};

function expired(token: APIToken) {
  return !!token.expires_at && Date.parse(token.expires_at) <= Date.now();
}

// Only public metadata enters this component. A matching subject and scopes
// do not establish which credential the operator intended to withdraw.
export function AccessKeyLedger({ page, admin = false, canRevoke, onAccepted, onRefresh, renderRegion }: Props) {
  const { t, locale, timeZone } = useTranslation();
  const [review, setReview] = useState<APIToken | null>(null);
  const cursors = useRef(new Map<string, string>());
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [unconfirmed, setUnconfirmed] = useState<string[]>([]);
  const label = t(admin ? "admin.access.accessKeysRegion" : "secrets.grant.ledgerCaption");
  const current = page.items.find((row) => row.id === review?.id);
  const selected = canRevoke && current && current.tenant_id === review?.tenant_id && !current.revoked_at ? current : null;
  const active = admin ? translateNow("source.active.9687961165") : t("secrets.grant.statusActive");
  const revoked = admin ? translateNow("source.revoked.4bb47f186d") : t("secrets.grant.statusRevoked");
  function close() {
    if (lock.current) return;
    setReview(null);
    setError(null);
  }
  async function loadMore() {
    if (lock.current || !page.next_cursor) return;
    lock.current = true;
    setBusy(true);
    setError(null);
    try {
      const next = await api.apiTokens({ includeRevoked: true, limit: 50, cursor: page.next_cursor });
      const items = new Map(page.items.map((item) => [item.id, item]));
      for (const row of next.items ?? []) {
        items.set(row.id, row);
        cursors.current.set(row.id, page.next_cursor);
      }
      onRefresh({ items: [...items.values()], next_cursor: next.next_cursor });
    } catch {
      setError(t("keyReview.loadFailed"));
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  async function revoke() {
    if (lock.current || !selected || !selected.id || expired(selected) || unconfirmed.includes(selected.id)) return;
    const id = selected.id;
    lock.current = true;
    setBusy(true);
    setError(null);
    setMessage(null);
    let accepted = false;
    try {
      await api.revokeAPIToken(id);
      accepted = true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setError(t("keyReview.denied"));
        lock.current = false;
        setBusy(false);
        return;
      }
      // A lost reply can follow a successful revocation. Do a read before
      // offering another action and keep raw server errors out of the dialog.
    }
    // A successful DELETE and the subsequently projected list can disagree.
    // Retire the reveal immediately, never re-enable a stale row, and report
    // confirmed revocation only after reading the matching record.
    onAccepted?.(id);
    setUnconfirmed((ids) => [...ids, id]);
    setReview(null);
    let verified = false;
    try {
      const latest = await api.apiTokens({ includeRevoked: true, limit: 50, cursor: cursors.current.get(id) });
      const match = latest.items?.find((item) => item.id === id && item.tenant_id === selected.tenant_id && item.revoked_at);
      if (match) {
        onRefresh({ ...page, items: page.items.map((item) => (item.id === id ? match : item)) });
        verified = true;
      }
    } catch {
      // Keep a successful request distinct from unavailable verification.
    } finally {
      setMessage(t(verified ? "keyReview.verified" : accepted ? "keyReview.unconfirmed" : "keyReview.failed", { id }));
      lock.current = false;
      setBusy(false);
    }
  }
  return (
    <>
      {message && (
        <p role="status" className="break-words text-sm">
          {message}
        </p>
      )}
      {error && !selected && <p role="alert">{error}</p>}
      {renderRegion(
        <table className="ui-table min-w-3xl">
          <caption className="sr-only">{label}</caption>
          <thead>
            <tr>
              <th scope="col">{t("admin.access.keyId")}</th>
              <th scope="col">{t("secrets.grant.ledgerSubject")}</th>
              <th scope="col">{admin ? t("admin.access.keyMinter") : t("secrets.grant.ledgerMinter")}</th>
              <th scope="col">{t("secrets.grant.ledgerScopes")}</th>
              <th scope="col">{t("secrets.grant.ledgerStatus")}</th>
              <th scope="col">{translateNow("source.created.d70b9e24bc")}</th>
              <th scope="col">{t("secrets.grant.ledgerExpires")}</th>
              {canRevoke && <th scope="col">{t("secrets.grant.ledgerActions")}</th>}
            </tr>
          </thead>
          <tbody>
            {page.items.map((token) => {
              const pending = unconfirmed.includes(token.id);
              const ended = expired(token);
              return (
                <tr key={token.id} className="align-top">
                  <td className="font-mono text-xs">{token.id}</td>
                  <td className="font-medium">
                    {token.subject}
                    {token.assistant && <span className="block text-xs font-normal text-muted-foreground">{t("admin.access.assistantKey")}</span>}
                  </td>
                  <td>
                    {token.made_on_host_by
                      ? t("keyReview.madeOnHost", { user: token.made_on_host_by, host: token.made_on_host || "?" })
                      : who(token.minted_by, token.minted_by_person) || "—"}
                  </td>
                  <td className="font-mono text-xs">
                    {token.scopes.join(", ")}
                    <KeyStanding effective={token.effective_scopes} rests={token.rests_because} />
                    {token.authority_id && token.profile_name && (
                      <span className="block font-sans text-muted-foreground">
                        {t("keyReview.limit", { authority: token.authority_id, rule: token.profile_name })}
                      </span>
                    )}
                  </td>
                  <td>
                    {token.revoked_at ? revoked : pending ? t("keyReview.pending") : ended ? translateNow("source.expired.424a2551d3") : active}
                    {token.ends_soon && !token.revoked_at && !pending && !ended && (
                      <span className="block text-xs font-medium text-status-warning">{t("keyReview.endsSoon")}</span>
                    )}
                  </td>
                  <td>{formatDateTime(token.created_at, { locale, timeZone })}</td>
                  <td>{token.expires_at ? formatDateTime(token.expires_at, { locale, timeZone }) : "—"}</td>
                  {canRevoke && (
                    <td>
                      {!!token.id && !token.revoked_at && !pending && !ended && (
                        <Button
                          size="sm"
                          type="button"
                          variant="outline"
                          disabled={busy}
                          onClick={() => {
                            setError(null);
                            setReview(token);
                          }}
                        >
                          {t("secrets.grant.revoke")}
                        </Button>
                      )}
                    </td>
                  )}
                </tr>
              );
            })}
            {page.items.length === 0 && (
              <tr>
                <td colSpan={canRevoke ? 8 : 7} className="text-muted-foreground">
                  {t("secrets.grant.ledgerEmpty")}
                </td>
              </tr>
            )}
          </tbody>
        </table>,
      )}
      {page.next_cursor && (
        <Button type="button" variant="outline" size="sm" className="justify-self-start" disabled={busy} onClick={() => void loadMore()}>
          {t("admin.access.memberKeysNext")}
        </Button>
      )}
      {selected && (
        <Dialog open role="alertdialog" titleId="key-review-heading" descriptionId="key-review-detail" onClose={close} className="fixed inset-0 z-50">
          <h2 id="key-review-heading" className="text-title font-semibold">
            {t("keyReview.title")}
          </h2>
          <p id="key-review-detail">{t("keyReview.explain")}</p>
          <dl className="grid gap-2 text-sm">
            <div>
              <dt>{t("admin.access.keyId")}</dt>
              <dd className="font-mono break-all">{selected.id}</dd>
            </div>
            <div>
              <dt>{t("secrets.grant.ledgerSubject")}</dt>
              <dd>{selected.subject}</dd>
            </div>
            <div>
              <dt>{t("secrets.grant.ledgerScopes")}</dt>
              <dd>{selected.scopes.join(", ")}</dd>
            </div>
            {selected.authority_id && selected.profile_name && (
              <div>
                <dt>{t("keyReview.limitHeading")}</dt>
                <dd>{t("keyReview.limit", { authority: selected.authority_id, rule: selected.profile_name })}</dd>
              </div>
            )}
            <div>
              <dt>{translateNow("source.created.d70b9e24bc")}</dt>
              <dd>{formatDateTime(selected.created_at, { locale, timeZone })}</dd>
            </div>
          </dl>
          {error && <p role="alert">{error}</p>}
          <div className="flex flex-wrap justify-end gap-2">
            <Button type="button" variant="outline" disabled={busy} onClick={close}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
            <Button type="button" variant="destructive" disabled={busy || expired(selected)} onClick={() => void revoke()}>
              {t("keyReview.confirm")}
            </Button>
          </div>
        </Dialog>
      )}
    </>
  );
}
