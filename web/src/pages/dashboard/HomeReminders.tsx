import type { ReactNode } from "react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/auth/AuthProvider";
import { formatSpan } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Agent } from "@/lib/api";
import { hasPermission } from "@/lib/access";
import { useApiQuery } from "@/lib/query";
import { TestCAConnection } from "@/components/certs/TestCAConnection";
import { TryInstallAgain } from "@/components/certs/TryInstallAgain";
import { channelReason } from "@/lib/notificationAttention";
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

/** One line per host agent that serves sites and is offline, with a link to exactly those sites. */
export function OfflineHostLines() {
  const { user, preview } = useAuth();
  const { t, formatDate } = useTranslation();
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
        // The server's own clock says how long ago: the browser's may differ. A server that was away heard
        // from no agent, so the count starts when it came back at the earliest.
        const offlineSince = agent.presence.offline_since ?? agent.last_seen_at;
        const since = offlineSince ? new Date(agent.presence.evaluated_at).getTime() - new Date(offlineSince).getTime() : 0;
        const values = { agent: agent.name, span: formatSpan(since), count: agent.sites_served?.count ?? 0 };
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

/** One line per notification channel that delivers nothing: it failed three times in a row or has had a notice waiting for five minutes. The line leaves with the first delivery. */
export function ChannelProblemLines() {
  const { user, preview } = useAuth();
  const { t, formatDate } = useTranslation();
  const channels = useApiQuery(["home-channels"], () => api.notificationChannels(), {
    enabled: !preview && hasPermission(user, "notifications:read"),
    live: { intervalMs: 30_000 },
    retry: false,
  });
  const failing = (channels.data?.items ?? []).filter((channel) => channel.delivery_problem);
  const linksUnknown = channels.data?.links_work === false && (channels.data.items ?? []).some((channel) => channel.configured);
  if (failing.length === 0 && !linksUnknown) return null;
  return (
    <ul className="grid gap-2" aria-label={t("home.channel.label")}>
      {linksUnknown ? (
        <li className="ui-panel flex flex-wrap items-center gap-x-3 gap-y-1 border-status-warning/40 p-comfortable text-sm">
          <span>{t("notifications.links.notSet")}</span>
        </li>
      ) : null}
      {failing.map((channel) => {
        const problem = channel.delivery_problem!;
        return (
          <li key={channel.id} className="ui-panel flex flex-wrap items-center gap-x-3 gap-y-1 border-status-warning/40 p-comfortable text-sm">
            <span>
              {t("home.channel.failing", {
                channel: channel.label,
                date: formatDate(problem.since),
                count: problem.waiting,
                reason: channelReason(t, problem),
              })}
            </span>
            <Link to={`/notifications?channel=${encodeURIComponent(channel.id)}`} className="font-semibold text-brand-accent underline">
              {t("home.channel.fix")}
            </Link>
          </li>
        );
      })}
    </ul>
  );
}

type AttentionLine = "ended" | "renewals" | "revoked" | "owners" | "rules";

/** The lines of Home that come from the server's one read of what will hurt first. A part that the reader may not read is not in the answer, and its line is left out. */
export function AttentionLines({ lines }: { lines: AttentionLine[] }) {
  const { user, preview } = useAuth();
  const { t, formatDate } = useTranslation();
  const read = useApiQuery(["home-attention"], () => api.homeAttention(), {
    enabled: !preview && hasPermission(user, "identities:read"),
    live: { intervalMs: 30_000 },
  });
  const data = read.data;
  if (!data) return null;
  const rows: Array<{ key: string; text: string; to: string; show?: string; action?: ReactNode }> = [];
  if (lines.includes("ended") && data.ended_served && data.ended_served.count > 0) {
    const first = data.ended_served.first_ends_at;
    rows.push({
      key: "ended",
      to: "/identities?attention=ended",
      text: first
        ? t("home.attention.ended", { count: data.ended_served.count, date: formatDate(first) })
        : t("home.attention.endedNoDate", { count: data.ended_served.count }),
    });
  }
  if (lines.includes("renewals") && (data.revocation_lists_failed ?? 0) > 0)
    rows.push({ key: "crl", to: "/ca-hierarchy", text: t("home.attention.revocationLists", { count: data.revocation_lists_failed ?? 0 }) });
  if (lines.includes("renewals")) {
    if ((data.renewals_failed ?? 0) > 0)
      rows.push({ key: "failed", to: "/identities?attention=failed", text: t("home.attention.failed", { count: data.renewals_failed ?? 0 }) });
    // The lines below name the first refused installations; the count is for the others.
    const named = (data.installations_refused ?? []).slice(0, 3).filter((site) => !site.renewal).length;
    if ((data.deliveries_failed ?? 0) > named)
      rows.push({
        key: "undelivered",
        to: "/identities?attention=undelivered",
        text: t("home.attention.undelivered", { count: data.deliveries_failed ?? 0 }),
      });
    if ((data.installations_unconfirmed ?? 0) > 0)
      rows.push({
        key: "unconfirmed",
        to: "/identities?attention=unconfirmed",
        text: t("home.attention.unconfirmed", { count: data.installations_unconfirmed ?? 0 }),
      });
    if ((data.renewals_held ?? 0) > 0)
      rows.push({ key: "held", to: "/identities?attention=held", text: t("home.attention.held", { count: data.renewals_held ?? 0 }) });
  }
  if (lines.includes("renewals") && data.old_agents) {
    const { count, names, ends_at } = data.old_agents;
    const more = count - names.length;
    rows.push({
      key: "old-agents",
      to: "/agents",
      text: t("home.attention.oldAgents", {
        count,
        names: names.join(", ") + (more > 0 ? t("home.attention.oldAgents.more", { count: more }) : ""),
        date: formatDate(ends_at),
      }),
    });
  }
  if (lines.includes("renewals")) {
    for (const site of (data.agents_to_replace ?? []).slice(0, 3)) {
      rows.push({
        key: "agent-" + site.identity_id,
        to: `/identities?identity=${encodeURIComponent(site.identity_id)}`,
        text: t("home.attention.replaceAgent", { site: site.name, agent: site.agent_name, release: site.agent_release, date: formatDate(site.ends_at) }),
      });
    }
  }
  if (lines.includes("renewals")) {
    for (const wait of (data.renewals_waiting ?? []).slice(0, 3)) {
      rows.push({
        key: "waits-" + wait.identity_id,
        to: `/identities?identity=${encodeURIComponent(wait.identity_id)}`,
        text:
          wait.reason && wait.reason !== "agent_absent"
            ? t("home.attention.siteWaits", { site: wait.name, detail: wait.detail })
            : wait.agent_name
              ? t("home.attention.renewalWaits", { site: wait.name, agent: wait.agent_name })
              : t("home.attention.renewalWaitsUnnamed", { site: wait.name }),
      });
    }
  }
  if (lines.includes("renewals")) {
    for (const refused of (data.refused_certificates ?? []).slice(0, 3)) {
      rows.push({
        key: "refused-" + refused.identity_id,
        to: `/identities?identity=${encodeURIComponent(refused.identity_id)}`,
        text: t("home.attention.refusedCertificate", { detail: refused.detail }),
      });
    }
  }
  if (lines.includes("renewals")) {
    for (const site of (data.installations_refused ?? []).slice(0, 3)) {
      const key = site.not_signed
        ? site.renewal
          ? "home.attention.renewalNotSigned"
          : "home.attention.notSigned"
        : site.renewal
          ? "home.attention.renewalNotInstalled"
          : "home.attention.notInstalled";
      rows.push({
        key: "not-installed-" + site.identity_id,
        to: `/identities?identity=${encodeURIComponent(site.identity_id)}`,
        show: t("home.attention.showSite"),
        text: t(key, { name: site.name, destination: site.destination, detail: site.detail }),
        action: (
          <>
            <TryInstallAgain identityId={site.identity_id} refusal={site} />
            <TestCAConnection authority={site.unavailable_ca} />
          </>
        ),
      });
    }
  }
  if (lines.includes("revoked") && (data.revoked_served ?? 0) > 0) {
    rows.push({ key: "revoked", to: "/identities?attention=revoked", text: t("home.attention.revoked", { count: data.revoked_served ?? 0 }) });
  }
  if (lines.includes("owners") && (data.owners_lapsed ?? 0) > 0) {
    const key = data.ownership_lapse_stops_renewal ? "home.attention.lapsedStop" : "home.attention.lapsedAsk";
    rows.push({ key: "owners", to: "/identities?attention=lapsed", text: t(key, { owners: data.owners_lapsed ?? 0, sites: data.lapsed_sites ?? 0 }) });
  }
  if (lines.includes("rules") && data.rules_ending && data.rules_ending.length > 0) {
    const rules = data.rules_ending;
    rows.push({
      key: "rules",
      to: "/profiles",
      show: t("home.attention.rulesShow"),
      text: t("home.attention.rulesEnding", {
        count: rules.length,
        names: rules[0].name,
        date: formatDate(rules[0].ends_at),
        sites: rules.reduce((total, rule) => total + rule.identities, 0),
      }),
    });
  }
  if (rows.length === 0) return null;
  return (
    <ul className="grid gap-2" aria-label={t("home.attention.label")}>
      {rows.map((row) => (
        <li key={row.key} className="ui-panel flex flex-wrap items-center gap-x-3 gap-y-1 border-status-warning/40 p-comfortable text-sm">
          <span>{row.text}</span>
          <Link to={row.to} className="font-semibold text-brand-accent underline">
            {row.show ?? t("home.attention.show")}
          </Link>
          {row.action}
        </li>
      ))}
    </ul>
  );
}
