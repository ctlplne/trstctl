// SPDX-License-Identifier: BUSL-1.1
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime, formatNumber, formatSpan, type FormatPolicy } from "@/i18n/format";
import type { SystemDependency, SystemExtension, SystemRegionPeer } from "@/lib/api-types.gen";
import { systemChecks } from "@/lib/systemChecks";

/** Every check of the readiness answer, with what it means when it fails. */
export function SystemChecksPanel({ dependencies, formatPolicy }: { dependencies: SystemDependency[]; formatPolicy: FormatPolicy }) {
  const { t } = useTranslation();
  if (dependencies.length === 0) return null;
  return (
    <section className="grid gap-3" aria-labelledby="dependency-readiness-heading">
      <h2 id="dependency-readiness-heading" className="text-title font-semibold">
        {t("admin.system.serviceReadiness")}
      </h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t("admin.check.rule")}</p>
      <ul className="grid gap-3 text-sm lg:grid-cols-2">
        {dependencies.map((dependency) => {
          const copy = systemChecks[dependency.name];
          const name = copy ? t(copy.titleKey) : (dependency.title ?? dependency.name);
          const state = dependency.ready ? "ok" : dependency.state === "degraded" ? "degraded" : "failed";
          return (
            <li key={dependency.name} className="grid min-w-0 content-start gap-1 rounded-control border border-border p-3">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h3 className="font-medium">{name}</h3>
                <span className={state === "ok" ? "text-status-success" : "font-semibold text-status-warning"}>
                  {t(state === "ok" ? "admin.system.serviceReady" : state === "degraded" ? "admin.check.degraded" : "admin.system.serviceUnavailable")}
                </span>
              </div>
              {dependency.since ? (
                <p className="text-caption text-muted-foreground">{t("admin.check.since", { time: formatDateTime(dependency.since, formatPolicy) })}</p>
              ) : null}
              {copy ? (
                <dl className="grid gap-1">
                  <div>
                    <dt className="inline font-medium">{t("admin.check.stops")}</dt> <dd className="inline text-muted-foreground">{t(copy.stopsKey)}</dd>
                  </div>
                  <div>
                    <dt className="inline font-medium">{t("admin.check.advice")}</dt> <dd className="inline text-muted-foreground">{t(copy.adviceKey)}</dd>
                  </div>
                </dl>
              ) : null}
              {dependency.guide ? (
                <a
                  className="justify-self-start text-link underline"
                  href={dependency.guide}
                  target="_blank"
                  rel="noreferrer"
                  aria-label={t("admin.check.guideFor", { check: name })}
                >
                  {t("admin.check.guide")}
                </a>
              ) : null}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** How far this installation is behind the one that it copies from. */
export function SystemRegionPanel({ peers, ownOnly, formatPolicy }: { peers: SystemRegionPeer[]; ownOnly: boolean; formatPolicy: FormatPolicy }) {
  const { t } = useTranslation();
  if (peers.length === 0) return null;
  const when = (value: string) => formatDateTime(value, formatPolicy);
  const wait = (seconds: number) => formatSpan(seconds * 1000, formatPolicy);
  function behind(peer: SystemRegionPeer): string {
    if (!peer.reachable) return t("admin.region.unreachable");
    if (ownOnly) return peer.behind_seconds > 0 ? t("admin.region.waiting", { time: wait(peer.behind_seconds) }) : t("admin.region.upToDate");
    if (peer.behind_records === 0) return t("admin.region.upToDate");
    return t("admin.region.records", { records: formatNumber(peer.behind_records, formatPolicy), time: wait(peer.behind_seconds) });
  }
  return (
    <section className="grid gap-3" aria-labelledby="region-heading">
      <h2 id="region-heading" className="text-title font-semibold">
        {t("admin.region.heading")}
      </h2>
      <p className="text-sm text-muted-foreground">{t("admin.region.body")}</p>
      {peers.map((peer) => (
        <div key={peer.id} className="grid min-w-0 gap-2 rounded-control border border-border p-3 text-sm">
          <h3 className="break-all font-medium">{[peer.id, peer.region].filter(Boolean).join(" · ")}</h3>
          <dl className="grid gap-2 sm:grid-cols-2">
            <div>
              <dt className="font-medium text-muted-foreground">{t("admin.region.behind")}</dt>
              <dd>{behind(peer)}</dd>
            </div>
            <div>
              <dt className="font-medium text-muted-foreground">{t("admin.region.lastImport")}</dt>
              <dd>{peer.last_import_at ? when(peer.last_import_at) : t("admin.region.never")}</dd>
            </div>
          </dl>
          {peer.problem ? (
            <p className="text-status-warning">
              {peer.problem} {peer.problem_since ? t("admin.check.since", { time: when(peer.problem_since) }) : null}
            </p>
          ) : null}
          {peer.held.length > 0 ? (
            <div className="grid gap-1">
              <h4 className="font-medium text-status-warning">{t("admin.region.held")}</h4>
              <ul className="grid gap-1">
                {peer.held.map((organization) => (
                  <li key={organization.tenant_id}>
                    <span className="break-all font-mono text-xs">{organization.tenant_id}</span>
                    <span className="block">{organization.reason}</span>
                    {organization.since ? (
                      <span className="block text-muted-foreground">{t("admin.region.heldSince", { time: when(organization.since) })}</span>
                    ) : null}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ))}
    </section>
  );
}

/** The modules that this server admitted at its start. */
export function SystemExtensionList({ extensions }: { extensions: SystemExtension[] }) {
  const { t } = useTranslation();
  if (extensions.length === 0) return <p className="text-sm">{t("admin.extensions.none")}</p>;
  return (
    <div className="grid w-full min-w-0 gap-2">
      <ul className="grid gap-2">
        {extensions.map((extension) => (
          <li key={`${extension.kind} ${extension.name}`} className="grid min-w-0 gap-1 rounded-control border border-border p-3 text-sm">
            <h3 className="break-all font-medium">
              {extension.name} · {t(`admin.extensions.${extension.kind}`)}
            </h3>
            <dl className="grid gap-1">
              {[
                [t("admin.extensions.version"), extension.version],
                [t("admin.extensions.digest"), extension.digest],
                [t("admin.extensions.publisher"), extension.publisher],
                [t("admin.extensions.rights"), [...extension.rights, ...(extension.limits ?? [])].join("; ") || t("admin.extensions.noRights")],
              ].map(([label, value]) => (
                <div key={label}>
                  <dt className="font-medium text-muted-foreground">{label}</dt>
                  <dd className="break-all font-mono text-xs">{value}</dd>
                </div>
              ))}
            </dl>
          </li>
        ))}
      </ul>
      <p className="text-sm text-muted-foreground">{t("admin.extensions.refused")}</p>
    </div>
  );
}
