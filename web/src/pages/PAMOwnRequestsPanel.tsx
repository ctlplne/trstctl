import { useId, useMemo, useState } from "react";
import { useLoadMore } from "@/lib/useLoadMore";
import { api, type PAMOwnRequest } from "@/lib/api";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";
import { hasSSHGateway, PAM_BROWSER_TYPES } from "@/lib/pamSession";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime, type FormatPolicy } from "@/i18n/format";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Textarea } from "@/components/ui/textarea";
import { Dialog } from "@/components/Dialog";
import { StatusBadge } from "@/components/StatusBadge";
import { ErrorState, LoadingState, UnavailableState } from "@/components/StatePrimitives";
import type { StatusTone } from "@/lib/statusVocab";

/** What the person adds when an approved request is activated again: a direct
 * SSH target needs the public key the request named, because the server keeps
 * only its digest. */
export interface OwnRequestActivation {
  sshPublicKey?: string;
  browser?: boolean;
}

export const OWN_REQUESTS_KEY = ["pam-own-requests"];

const SHOWN = new Set(["pending", "approved", "denied", "expired", "superseded", "withdrawn"]);

function tone(status: string): StatusTone {
  if (status === "approved") return "success";
  if (status === "pending") return "warning";
  if (status === "denied") return "critical";
  return "neutral";
}

/** The signed-in person's own privileged session requests. A request that was
 * approved while its dialog was closed is activated from here. */
export function PAMOwnRequestsPanel({ onActivate }: { onActivate: (request: PAMOwnRequest, activation: OwnRequestActivation) => void }) {
  const { locale, timeZone, t } = useTranslation();
  const policy = useMemo<FormatPolicy>(() => ({ locale, timeZone }), [locale, timeZone]);
  const queryClient = useQueryClient();
  const requests = useApiQuery(OWN_REQUESTS_KEY, () => api.pamOwnRequests({ limit: 50 }), { retry: false, live: { intervalMs: 15_000 } });
  const targets = useApiQuery(["pam-targets"], api.pamTargets, { retry: false });
  const withdrawKey = useRetryKey();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [choosing, setChoosing] = useState<PAMOwnRequest | null>(null);

  const paged = useLoadMore(
    requests.data,
    "own",
    (row) => row.approval_request_id,
    (cursor) => api.pamOwnRequests({ limit: 50, cursor }),
  );
  const rows = paged.items.filter((row) => SHOWN.has(row.status));

  async function withdraw(row: PAMOwnRequest) {
    setBusy(row.approval_request_id);
    setError(null);
    setNotice(null);
    try {
      await api.withdrawPAMRequest(row.approval_request_id, withdrawKey.keyFor(row.approval_request_id));
      withdrawKey.finish();
      setNotice(t("admin.access.myRequests.withdrawn"));
      await queryClient.invalidateQueries({ queryKey: OWN_REQUESTS_KEY });
    } catch (err) {
      setError(err instanceof Error ? err.message : t("admin.access.myRequests.withdrawFailed"));
    } finally {
      setBusy(null);
    }
  }

  function statusLabel(row: PAMOwnRequest): string {
    switch (row.status) {
      case "pending":
        return t("admin.access.myRequests.statusWaiting", { approved: row.approval_count, required: row.required_approvals });
      case "approved":
        return t("admin.access.myRequests.statusApproved");
      case "denied":
        return t("admin.access.myRequests.statusDenied");
      case "expired":
        return t("admin.access.myRequests.statusExpired");
      case "superseded":
        return t("admin.access.myRequests.statusReplaced");
      default:
        return t("admin.access.myRequests.statusWithdrawn");
    }
  }

  function activate(row: PAMOwnRequest) {
    const catalog = targets.data;
    const gateway = row.target_type === "ssh" ? !!hasSSHGateway(catalog, row.target_id, true) : false;
    const needsKey = row.target_type === "ssh" && !gateway;
    const canBrowser =
      PAM_BROWSER_TYPES.has(row.target_type) &&
      !!catalog?.items.some((target) => target.target_type === row.target_type && target.id === row.target_id && !!target.gateway_agent_id?.trim());
    if (needsKey || canBrowser) setChoosing(row);
    else onActivate(row, {});
  }

  return (
    <section aria-labelledby="pam-own-requests-heading" className="grid gap-3">
      <div>
        <h3 id="pam-own-requests-heading" tabIndex={-1} className="text-body font-semibold">
          {t("admin.access.myRequests.heading")}
        </h3>
        <p className="text-sm text-muted-foreground">{t("admin.access.myRequests.description")}</p>
      </div>
      {notice ? (
        <p role="status" className="text-sm text-status-success">
          {notice}
        </p>
      ) : null}
      {error ? <ErrorState title={t("admin.access.myRequests.withdrawFailed")}>{error}</ErrorState> : null}
      {requests.loading ? <LoadingState>{t("admin.access.myRequests.loading")}</LoadingState> : null}
      {requests.errorValue ? <ErrorState title={t("admin.access.myRequests.loadFailed")}>{t("admin.access.myRequests.loadFailedBody")}</ErrorState> : null}
      {requests.data && rows.length === 0 && !paged.more ? <UnavailableState title={t("admin.access.myRequests.none")} /> : null}
      {rows.length > 0 ? (
        // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- The table region needs keyboard focus for horizontal scrolling.
        <div className="overflow-auto" tabIndex={0} role="region" aria-label={t("admin.access.myRequests.table")}>
          <table className="ui-table">
            <caption className="sr-only">{t("admin.access.myRequests.table")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("admin.access.target")}</th>
                <th scope="col">{t("admin.access.myRequests.role")}</th>
                <th scope="col">{t("admin.access.myRequests.reason")}</th>
                <th scope="col">{t("admin.access.myRequests.status")}</th>
                <th scope="col">{t("admin.access.myRequests.until")}</th>
                <th scope="col">{t("admin.access.myRequests.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.approval_request_id}>
                  <td>
                    <span className="break-all">{row.target_id}</span> <span className="text-muted-foreground">({row.target_type})</span>
                  </td>
                  <td>{row.role}</td>
                  <td className="break-words">{row.reason || t("admin.access.myRequests.noReason")}</td>
                  <td>
                    <StatusBadge value={row.status} tone={tone(row.status)} label={statusLabel(row)} />
                  </td>
                  <td>{formatDateTime(row.expires_at, policy)}</td>
                  <td>
                    <div className="flex flex-wrap gap-2">
                      {row.status === "approved" && row.personal ? (
                        <Button type="button" size="sm" disabled={busy !== null} onClick={() => activate(row)}>
                          {t("admin.access.myRequests.activate", { target: row.target_id })}
                        </Button>
                      ) : null}
                      {row.status === "pending" || row.status === "approved" ? (
                        <Button type="button" size="sm" variant="outline" disabled={busy !== null} onClick={() => void withdraw(row)}>
                          {t("admin.access.myRequests.withdraw", { target: row.target_id })}
                        </Button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {paged.error ? <ErrorState title={t("admin.access.myRequests.loadFailed")}>{paged.error}</ErrorState> : null}
      {paged.more ? (
        <Button type="button" variant="outline" disabled={paged.busy} onClick={() => void paged.loadMore()}>
          {t("common.loadMore")}
        </Button>
      ) : null}
      {choosing ? (
        <ActivationChoices
          request={choosing}
          targets={targets.data}
          onCancel={() => setChoosing(null)}
          onContinue={(activation) => {
            const row = choosing;
            setChoosing(null);
            onActivate(row, activation);
          }}
        />
      ) : null}
    </section>
  );
}

function ActivationChoices({
  request,
  targets,
  onCancel,
  onContinue,
}: {
  request: PAMOwnRequest;
  targets: Parameters<typeof hasSSHGateway>[0];
  onCancel: () => void;
  onContinue: (activation: OwnRequestActivation) => void;
}) {
  const { t } = useTranslation();
  const ids = { key: useId(), browser: useId() };
  const needsKey = request.target_type === "ssh" && !hasSSHGateway(targets, request.target_id, true);
  const canBrowser =
    PAM_BROWSER_TYPES.has(request.target_type) &&
    !!targets?.items.some((target) => target.target_type === request.target_type && target.id === request.target_id && !!target.gateway_agent_id?.trim());
  const [key, setKey] = useState("");
  const [browser, setBrowser] = useState(false);
  const useBrowser = canBrowser && browser;
  const missingKey = needsKey && !key.trim();
  return (
    <Dialog
      open
      onClose={onCancel}
      titleId="pam-own-activate-heading"
      descriptionId="pam-own-activate-description"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative w-full max-w-lg rounded-panel border border-border bg-card p-5 shadow-elevation2"
    >
      <form
        className="grid gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (missingKey) return;
          onContinue({ ...(needsKey ? { sshPublicKey: key.trim() } : {}), ...(useBrowser ? { browser: true } : {}) });
        }}
      >
        <h2 id="pam-own-activate-heading" className="text-title font-semibold">
          {t("admin.access.myRequests.activateTitle", { target: request.target_id })}
        </h2>
        <p id="pam-own-activate-description" className="text-sm text-muted-foreground">
          {t("admin.access.myRequests.activateHelp")}
        </p>
        {needsKey ? (
          <div className="grid gap-1 text-sm">
            <label htmlFor={ids.key}>{t("admin.access.myRequests.keyLabel")}</label>
            <Textarea
              id={ids.key}
              aria-describedby={`${ids.key}-help`}
              value={key}
              onChange={(event) => setKey(event.target.value)}
              rows={3}
              className="font-mono text-xs"
            />
            <span id={`${ids.key}-help`} className="text-xs text-muted-foreground">
              {t("admin.access.myRequests.keyHelp")}
            </span>
          </div>
        ) : null}
        {canBrowser ? (
          <label htmlFor={ids.browser} className="flex items-center gap-2 text-sm">
            <Checkbox id={ids.browser} checked={browser} onChange={(event) => setBrowser(event.target.checked)} />
            {t("admin.access.myRequests.inBrowser")}
          </label>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onCancel}>
            {t("admin.access.myRequests.cancel")}
          </Button>
          <Button type="submit" disabled={missingKey}>
            {t("admin.access.myRequests.continue")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
