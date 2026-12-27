import { useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { hostFilesApi, type HostFileFilter } from "@/lib/hostFilesApi";
import { useApiQuery } from "@/lib/query";

/** The open changes to installed files, everywhere or for one certificate or destination. */
export function useHostFileChanges(filter: HostFileFilter = {}) {
  const { user, preview } = useAuth();
  return useApiQuery(["host-file-changes", filter], () => hostFilesApi.list(filter), {
    enabled: !preview && hasPermission(user, "connectors:read"),
    live: { intervalMs: 30_000 },
    retry: false,
  });
}

/** Installed certificate and key files that are no longer as the agent left them. */
export function ChangedHostFiles({ filter }: { filter?: HostFileFilter }) {
  const { user } = useAuth();
  const { t, formatDateTime } = useTranslation();
  const changes = useHostFileChanges(filter);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState("");
  const items = changes.data?.items ?? [];
  if (items.length === 0) return null;
  const act = async (id: string, action: "putBack" | "release") => {
    setBusy(id);
    setNote("");
    try {
      await hostFilesApi[action](id, newIdempotencyKey());
      setNote(t(action === "putBack" ? "hostFiles.putBackQueued" : "hostFiles.released"));
      changes.refetch();
    } catch (error) {
      setNote(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy("");
    }
  };
  const canAct = hasPermission(user, "connectors:write");
  return (
    <section aria-labelledby="changed-host-files" className="ui-panel grid gap-3 border-status-critical/40 p-comfortable text-sm">
      <h2 id="changed-host-files" className="text-title font-semibold">
        {t("hostFiles.title")}
      </h2>
      <ul className="grid gap-3">
        {items.map((change) => (
          <li key={change.id} className="grid gap-1">
            <p>
              <span className="font-semibold">{t("hostFiles.where", { path: change.path, host: change.host })}</span> {change.difference}.
            </p>
            <p className="text-muted-foreground">
              {change.consequence} {t("hostFiles.since", { at: formatDateTime(change.detected_at) })}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              {canAct && (
                <>
                  <Button type="button" size="sm" loading={busy === change.id} onClick={() => void act(change.id, "putBack")}>
                    {t(change.put_back === "same_certificate" ? "hostFiles.putBack" : "hostFiles.newKey")}
                  </Button>
                  <Button type="button" size="sm" variant="outline" disabled={busy === change.id} onClick={() => void act(change.id, "release")}>
                    {t("hostFiles.release")}
                  </Button>
                </>
              )}
              {change.certificate_id ? (
                <Link className="font-semibold text-brand-accent underline" to={`/certificates?certificate=${change.certificate_id}`}>
                  {t("hostFiles.certificate")}
                </Link>
              ) : null}
            </div>
          </li>
        ))}
      </ul>
      {note ? <p role="status">{note}</p> : null}
    </section>
  );
}
