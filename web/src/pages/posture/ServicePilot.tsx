import { useTranslation } from "@/i18n/I18nProvider";
import type { ApplicationCatalogComparison } from "@/lib/api";

type Check = NonNullable<ApplicationCatalogComparison["services"][number]["pilot_checks"]>[number];

export const pilotReasons = {
  pilot_missing: "posture.appPilot.pilot_missing",
  pilot_scope_changed: "posture.appPilot.pilot_scope_changed",
  pilot_issuer_unconfirmed: "posture.appPilot.pilot_issuer_unconfirmed",
  pilot_running: "posture.appPilot.pilot_running",
  pilot_incomplete: "posture.appPilot.pilot_incomplete",
  pilot_signature_unconfirmed: "posture.appPilot.pilot_signature_unconfirmed",
  pilot_stale: "posture.appPilot.pilot_stale",
  pilot_listener_unconfirmed: "posture.appPilot.pilot_listener_unconfirmed",
  pilot_probe_unconfirmed: "posture.appPilot.pilot_probe_unconfirmed",
  pilot_traffic_unconfirmed: "posture.appPilot.pilot_traffic_unconfirmed",
  pilot_needs_readback: "posture.appPilot.pilot_needs_readback",
  pilot_halted: "posture.appPilot.pilot_halted",
} as const;
const labels = {
  ...pilotReasons,
  confirmed: "posture.appPilot.confirmed",
  negotiated: "posture.appPilot.negotiated",
  rejected: "posture.appPilot.rejected",
  unreachable: "posture.appPilot.unreachable",
  observed: "posture.appPilot.observed",
  unobserved: "posture.appPilot.unobserved",
} as const;

function label(state?: string) {
  return state && Object.prototype.hasOwnProperty.call(labels, state) ? labels[state as keyof typeof labels] : "posture.appPilot.unknown";
}

export function ServicePilot({ checks }: { checks: Check[] }) {
  const { t } = useTranslation();
  if (!checks.length) return null;
  return (
    <div className="grid gap-1">
      <h5 className="font-medium">{t("posture.appPilot.heading")}</h5>
      <p className="text-caption text-muted-foreground">{t("posture.appPilot.hint")}</p>
      {checks.map((check) => (
        <details key={check.identity_id}>
          <summary className="cursor-pointer">
            {t("posture.appPilot.total", { count: check.confirmed, total: check.expected })} · {check.identity_id}
          </summary>
          <p className="font-medium">{t(label(check.state))}</p>
          <p>{t(check.signature_verified ? "posture.appPilot.signed" : "posture.appPilot.unconfirmed")}</p>
          <code className="text-caption">{check.id}</code>
          <p>
            {t("posture.appPilot.expected")} · <code>{check.authority_id}</code>
          </p>
          <p>
            {t("posture.appPilot.actual")} · <code>{check.issuer || t("posture.appPilot.unknown")}</code>
          </p>
          <ul className="divide-y divide-border">
            {check.results?.map((item) => (
              <li key={item.target_id} className="grid gap-1 py-2">
                <span className="font-medium">
                  {item.target_id} · {t(label(item.state))}
                </span>
                <span>
                  {t("posture.appPilot.relay")} · {t(label(item.relay))}
                </span>
                <span>
                  {t("posture.appPilot.traffic")} · {t(label(item.traffic))}
                </span>
                {item.last_seen && (
                  <time className="text-caption" dateTime={item.last_seen}>
                    {item.last_seen}
                  </time>
                )}
                {item.finding_id && <code className="text-caption">{item.finding_id}</code>}
              </li>
            ))}
          </ul>
        </details>
      ))}
    </div>
  );
}
