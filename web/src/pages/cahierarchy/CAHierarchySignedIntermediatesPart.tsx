import { useEffect, useState } from "react";
import { X } from "lucide-react";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";
import { api, type CAAuthority } from "@/lib/api";
import type { CASignedIntermediate, CASignedIntermediateList } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { downloadText } from "@/lib/downloadText";
import { who, whoAll } from "@/lib/people";

/**
 * The CA certificates that an authority signed for keys held outside trstctl, for another
 * PKI product, a service mesh or an appliance. The list says who allowed each, when it ends and
 * how much it may sign below it, and lets the certificate be downloaded again. It also says
 * from when the list is complete: an older signing kept no certificate.
 */
export function SignedIntermediatesDialog({ authority, onClose }: { authority: CAAuthority; onClose: () => void }) {
  const { t, formatDateTime } = useTranslation();
  const [items, setItems] = useState<CASignedIntermediate[] | null>(null);
  const [before, setBefore] = useState<CASignedIntermediateList["before"] | null>(null);
  const [next, setNext] = useState("");
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const titleId = "signed-intermediates-heading";

  useEffect(() => {
    let cancelled = false;
    api.listCASignedIntermediates(authority.id).then(
      (page) => {
        if (cancelled) return;
        setItems(page.items);
        setBefore(page.before);
        setNext(page.next_cursor);
        setLoadError(null);
      },
      (err: unknown) => {
        if (!cancelled) setLoadError(apiProblemMessage(err, translateNow("caHierarchy.signed.loadFailed")));
      },
    );
    return () => {
      cancelled = true;
    };
  }, [authority.id]);

  async function more() {
    setLoadingMore(true);
    try {
      const page = await api.listCASignedIntermediates(authority.id, next);
      setItems((current) => [...(current ?? []), ...page.items]);
      setNext(page.next_cursor);
    } catch (err) {
      setLoadError(apiProblemMessage(err, t("caHierarchy.signed.loadFailed")));
    } finally {
      setLoadingMore(false);
    }
  }

  function pathLength(item: CASignedIntermediate): string {
    return item.max_path_len < 0 ? t("caHierarchy.signed.pathNone") : String(item.max_path_len);
  }

  function limits(item: CASignedIntermediate): string {
    const parts = [
      ...item.permitted_dns_domains.map((name) => t("caHierarchy.signed.permits", { name })),
      ...item.permitted_uri_domains.map((name) => t("caHierarchy.signed.permits", { name })),
      ...item.excluded_dns_domains.map((name) => t("caHierarchy.signed.excludes", { name })),
    ];
    return parts.length === 0 ? t("caHierarchy.signed.noLimits") : parts.join(", ");
  }

  function allowedBy(item: CASignedIntermediate): string {
    if (item.standing_approval_id) {
      return t("caHierarchy.signed.byStandingApproval", { principal: item.standing_approval_principal || item.standing_approval_id });
    }
    const approvers = item.ceremony_approved_by.length > 0 ? whoAll(item.ceremony_approved_by, item.ceremony_approved_by_people) : "-";
    return t("caHierarchy.signed.byCeremony", { opener: who(item.ceremony_opened_by, item.ceremony_opened_by_person) || "-", approvers });
  }

  function state(item: CASignedIntermediate): string {
    if (item.status === "revoked") {
      return item.revoked_at
        ? t("caHierarchy.signed.status.revokedAt", { time: formatDateTime(item.revoked_at), reason: item.revocation_reason ?? "" })
        : t("caHierarchy.signed.status.revoked");
    }
    return item.status === "ended" ? t("caHierarchy.signed.status.ended") : t("caHierarchy.signed.status.active");
  }

  return (
    <Dialog
      open
      onClose={onClose}
      titleId={titleId}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-5xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="truncate text-title font-semibold">
            {t("caHierarchy.signed.title", { authority: authority.common_name })}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("caHierarchy.signed.description")}</p>
        </div>
        <Button type="button" variant="ghost" size="icon" onClick={onClose} aria-label={t("caHierarchy.signed.close")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>
      <div className="grid gap-4 p-5 text-sm">
        {loadError && <ErrorState title={t("caHierarchy.signed.errorTitle")}>{loadError}</ErrorState>}
        {before && before.count > 0 && (
          <p role="note" className="rounded-control border border-border bg-muted/40 p-3">
            {t("caHierarchy.signed.before", {
              count: before.count,
              serial: before.oldest_serial ?? "-",
              oldest: before.oldest_signed_at ? formatDateTime(before.oldest_signed_at) : "-",
              since: before.complete_since ? formatDateTime(before.complete_since) : "-",
            })}
          </p>
        )}
        {items !== null && items.length === 0 && <p className="text-muted-foreground">{t("caHierarchy.signed.none")}</p>}
        {items !== null && items.length > 0 && (
          <table className="ui-table" aria-label={t("caHierarchy.signed.tableLabel")}>
            <thead>
              <tr>
                <th scope="col">{t("caHierarchy.signed.subject")}</th>
                <th scope="col">{t("caHierarchy.signed.serial")}</th>
                <th scope="col">{t("caHierarchy.signed.ends")}</th>
                <th scope="col">{t("caHierarchy.signed.pathLength")}</th>
                <th scope="col">{t("caHierarchy.signed.nameLimits")}</th>
                <th scope="col">{t("caHierarchy.signed.allowedBy")}</th>
                <th scope="col">{t("caHierarchy.signed.state")}</th>
                <th scope="col">
                  <span className="sr-only">{t("caHierarchy.signed.actions")}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.certificate_id}>
                  <td className="max-w-64 break-words font-medium">{item.subject}</td>
                  <td className="font-mono">{item.serial}</td>
                  <td>{formatDateTime(item.not_after)}</td>
                  <td>{pathLength(item)}</td>
                  <td>{limits(item)}</td>
                  <td>{allowedBy(item)}</td>
                  <td>{state(item)}</td>
                  <td>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => downloadText(`ca-${item.serial}.pem`, item.certificate_pem, "application/x-pem-file")}
                    >
                      {t("caHierarchy.signed.download")}
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {next !== "" && (
          <div>
            <Button type="button" variant="outline" loading={loadingMore} onClick={() => void more()}>
              {t("caHierarchy.signed.more")}
            </Button>
          </div>
        )}
        <footer className="flex justify-end border-t border-border pt-4">
          <Button type="button" variant="ghost" onClick={onClose}>
            {t("caHierarchy.signed.closeButton")}
          </Button>
        </footer>
      </div>
    </Dialog>
  );
}
