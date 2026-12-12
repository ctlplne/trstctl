import { useTranslation } from "@/i18n/I18nProvider";
import type { ApplicationCatalogComparison } from "@/lib/api";

type Check = NonNullable<ApplicationCatalogComparison["services"][number]["client_checks"]>[number];

export const clientReasons = {
  client_missing: "posture.clients.client_missing",
  client_scope_changed: "posture.clients.client_scope_changed",
  client_stale: "posture.clients.client_stale",
  client_rejected: "posture.clients.client_rejected",
  client_unreachable: "posture.clients.client_unreachable",
  client_wrong_certificate: "posture.clients.client_wrong_certificate",
  client_target_unverified: "posture.clients.client_target_unverified",
  client_needs_readback: "posture.clients.client_needs_readback",
} as const;

function resultLabel(state: string) {
  if (state === "accepted") return "posture.clients.accepted";
  return Object.prototype.hasOwnProperty.call(clientReasons, state) ? clientReasons[state as keyof typeof clientReasons] : "posture.estate.failure";
}

export function ServiceClients({ checks }: { checks: Check[] }) {
  const { t } = useTranslation();
  if (!checks.length) return <p className="text-caption text-muted-foreground">{t("posture.clients.absent")}</p>;
  return (
    <div className="grid gap-1">
      <h5 className="font-medium">{t("posture.clients.title")}</h5>
      <p className="text-caption text-muted-foreground">{t("posture.clients.limits")}</p>
      {checks.map((check) => (
        <details key={check.identity_id}>
          <summary className="cursor-pointer">
            {t("posture.clients.summary", { count: check.accepted, total: check.expected })} · {check.identity_id}
          </summary>
          <p className="text-caption">
            {t("posture.clients.scope")} · <code>{check.scope_digest}</code>
          </p>
          <ul className="divide-y divide-border">
            {check.results.map((r, i) => (
              <li key={i} className="grid gap-1 py-2">
                <span className="font-medium">
                  {r.client} · {r.target_id}
                </span>
                <span>{t(resultLabel(r.state))}</span>
                {r.report && (
                  <>
                    <time className="text-caption" dateTime={r.report.observed_at}>
                      {r.report.observed_at}
                    </time>
                    {r.report.observed_fingerprint && (
                      <span className="text-caption">
                        {t("posture.clients.observed")} · <code>{r.report.observed_fingerprint}</code>
                      </span>
                    )}
                    <span className="text-caption">
                      {t("posture.clients.evidence")} · <code>{r.report.evidence_digest}</code>
                    </span>
                  </>
                )}
              </li>
            ))}
          </ul>
        </details>
      ))}
    </div>
  );
}
