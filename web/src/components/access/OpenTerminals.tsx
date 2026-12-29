import { useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

/**
 * OpenTerminals lists the terminals a person still has open on a session, so
 * that after a reload they can go back to one or close it. Closing a terminal
 * ends that shell; the session stays open.
 */
export function OpenTerminals({ sessionID, onReconnect }: { sessionID: string; onReconnect: (terminalID: string) => void }) {
  const { t } = useTranslation();
  const terminals = useApiQuery(["access-terminals", sessionID], () => api.pamTerminals(sessionID), { retry: false });
  const [closing, setClosing] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const items = terminals.data?.items ?? [];
  if (items.length === 0 && !error) return null;

  async function close(id: string) {
    setClosing(id);
    setError(null);
    try {
      await api.closePAMTerminal(sessionID, id);
      terminals.refetch();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setClosing(null);
    }
  }

  return (
    <section aria-labelledby={`open-terminals-${sessionID}`} className="grid gap-2 rounded-control border border-border p-3">
      <h3 id={`open-terminals-${sessionID}`} className="text-sm font-semibold">
        {t("admin.access.terminal.openHeading", { count: items.length })}
      </h3>
      <p className="text-caption text-muted-foreground">{t("admin.access.terminal.openHelp")}</p>
      <ul className="grid gap-2">
        {items.map((terminal, index) => (
          <li key={terminal.id} className="flex flex-wrap items-center justify-between gap-2 text-sm">
            <span>{t("admin.access.terminal.openItem", { number: index + 1, size: `${terminal.cols ?? "?"}×${terminal.rows ?? "?"}` })}</span>
            <span className="flex gap-2">
              <Button type="button" size="sm" variant="outline" onClick={() => onReconnect(terminal.id)}>
                {t("admin.access.terminal.reconnect")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                loading={closing === terminal.id}
                disabled={closing !== null}
                onClick={() => void close(terminal.id)}
              >
                {t("admin.access.terminal.closeOne")}
              </Button>
            </span>
          </li>
        ))}
      </ul>
      {error && (
        <p role="alert" className="text-sm text-risk-critical">
          {error}
        </p>
      )}
    </section>
  );
}
