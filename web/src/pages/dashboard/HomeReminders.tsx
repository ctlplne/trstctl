import { useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Agent } from "@/lib/api";
import { hasPermission } from "@/lib/access";
import { useApiQuery } from "@/lib/query";
import { dismissWarningsReminder, warningChannelReady, warningsReminderDismissed } from "@/lib/warningsReminder";

/** A host agent that serves sites and has stopped reporting. An agent that serves nothing, one that
 * never reported, and one that was offboarded raise no line: nothing stops without them. */
export function offlineHostsWithSites(agents: Agent[] | null | undefined): Agent[] {
  return (agents ?? [])
    .filter(
      (agent) =>
        agent.status !== "offboarded" &&
        !agent.presence.online &&
        ["stale", "clock_skew"].includes(agent.presence.state) &&
        (agent.sites_served?.count ?? 0) > 0,
    )
    .sort((a, b) => (a.sites_served?.first_ends_at ?? "9").localeCompare(b.sites_served?.first_ends_at ?? "9"));
}

/** How long ago, as the largest whole unit: "5 minutes", "3 hours", "2 days". */
export function spanText(ms: number, locale: string): string {
  const minutes = Math.max(1, Math.floor(ms / 60_000));
  const [value, unit] = minutes < 60 ? [minutes, "minute"] : minutes < 2880 ? [Math.floor(minutes / 60), "hour"] : [Math.floor(minutes / 1440), "day"];
  return new Intl.NumberFormat(locale, { style: "unit", unit, unitDisplay: "long" }).format(value);
}

/** One line per host agent that serves sites and is offline, with a link to exactly those sites. */
export function OfflineHostLines() {
  const { user, preview } = useAuth();
  const { t, locale, formatDate } = useTranslation();
  const agents = useApiQuery(["home-agents"], () => api.agents(), {
    enabled: !preview && hasPermission(user, "agents:read"),
    live: { intervalMs: 60_000 },
    retry: false,
  });
  const offline = offlineHostsWithSites(agents.data);
  if (offline.length === 0) return null;
  return (
    <ul className="grid gap-2" aria-label={t("home.hostOffline.label")}>
      {offline.slice(0, 3).map((agent) => {
        // The server's own clock says how long ago: the browser's may differ.
        const since = agent.last_seen_at ? new Date(agent.presence.evaluated_at).getTime() - new Date(agent.last_seen_at).getTime() : 0;
        const values = { agent: agent.name, span: spanText(since, locale), count: agent.sites_served?.count ?? 0 };
        const first = agent.sites_served?.first_ends_at;
        return (
          <li key={agent.id} className="ui-panel flex flex-wrap items-center gap-x-3 gap-y-1 border-status-warning/40 p-comfortable text-sm">
            <span>{first ? t("home.hostOffline", { ...values, date: formatDate(first) }) : t("home.hostOffline.noEnd", values)}</span>
            <Link to={`/identities?agent=${encodeURIComponent(agent.name)}`} className="font-semibold text-brand-accent underline">
              {t("home.hostOffline.sites")}
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

/** One line, shown until a warning destination exists or the person says not now. */
export function WarningsReminder() {
  const { user, preview } = useAuth();
  const { t } = useTranslation();
  const [dismissed, setDismissed] = useState(() => warningsReminderDismissed(user?.tenant_id));
  const channels = useApiQuery(["alert-center", "channels"], () => api.notificationChannels(), {
    enabled: !preview && !dismissed && hasPermission(user, "notifications:read"),
    retry: false,
  });
  if (preview || dismissed || !channels.data || warningChannelReady(channels.data.items)) return null;
  return (
    <p className="ui-panel flex flex-wrap items-center gap-x-3 gap-y-1 p-comfortable text-sm">
      <span>{t("home.warnings.reminder")}</span>
      <Link to="/notifications" className="font-semibold text-brand-accent underline">
        {t("home.warnings.action")}
      </Link>
      <Button
        type="button"
        size="sm"
        variant="ghost"
        onClick={() => {
          dismissWarningsReminder(user?.tenant_id);
          setDismissed(true);
        }}
      >
        {t("home.warnings.dismiss")}
      </Button>
    </p>
  );
}
