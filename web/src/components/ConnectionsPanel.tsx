// SPDX-License-Identifier: BUSL-1.1
import { useState } from "react";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime, type FormatPolicy } from "@/i18n/format";
import type { SystemConnection } from "@/lib/api-types.gen";
import type { MessageKey } from "@/i18n/messages";

const soonMs = 30 * 24 * 60 * 60 * 1000;

const names: Record<SystemConnection["name"], MessageKey> = {
  api: "admin.system.connections.api",
  agents: "admin.system.connections.agents",
  signer: "admin.system.connections.signer",
};

const protections: Record<SystemConnection["protection"], MessageKey> = {
  tls: "admin.system.connections.tls",
  mutual_tls: "admin.system.connections.mutualTls",
  local_socket: "admin.system.connections.localSocket",
  none: "admin.system.connections.none",
  off: "admin.system.connections.off",
};

/** The control plane's own connections: how each is protected and when its certificates end. */
export function ConnectionsPanel({ connections, formatPolicy }: { connections: SystemConnection[]; formatPolicy: FormatPolicy }) {
  const { t } = useTranslation();
  // The panel is read again on each visit; a month's margin does not move while it is open.
  const [now] = useState(() => Date.now());
  if (connections.length === 0) return null;
  const when = (value: string) => formatDateTime(value, formatPolicy);
  const endsSoon = (value?: string) => value !== undefined && new Date(value).getTime() - now < soonMs;
  return (
    <section aria-labelledby="connections-heading" className="grid gap-3">
      <h2 id="connections-heading" className="text-title font-semibold">
        {t("admin.system.connections.heading")}
      </h2>
      <dl className="grid gap-3 text-sm md:grid-cols-3">
        {connections.map((link) => {
          // The agent listener's own certificate lives a day and renews itself; its authority is what a person replaces.
          const renews = link.name === "agents" && link.protection === "mutual_tls";
          const soon = renews ? endsSoon(link.issuer_expires_at) : endsSoon(link.certificate_expires_at) || endsSoon(link.issuer_expires_at);
          return (
            <div key={link.name} className="rounded-control border border-border p-3">
              <dt className="font-medium">{t(names[link.name])}</dt>
              <dd className={link.protection === "none" ? "text-status-warning" : undefined}>{t(protections[link.protection])}</dd>
              {link.minimum_version ? (
                <dd className="text-muted-foreground">{t("admin.system.connections.minimum", { version: link.minimum_version })}</dd>
              ) : null}
              {link.certificate_source ? (
                <dd className="text-muted-foreground">
                  {t(link.certificate_source === "built_in" ? "admin.system.connections.builtIn" : "admin.system.connections.files")}
                </dd>
              ) : null}
              {link.issuer ? <dd className="wrap-anywhere text-muted-foreground">{t("admin.system.connections.issuer", { issuer: link.issuer })}</dd> : null}
              {link.certificate_expires_at ? (
                <dd className="text-muted-foreground">{t("admin.system.connections.ends", { date: when(link.certificate_expires_at) })}</dd>
              ) : link.protection === "tls" || link.protection === "mutual_tls" ? (
                <dd className="text-muted-foreground">{t("admin.system.connections.unknownEnd")}</dd>
              ) : null}
              {renews ? <dd className="text-muted-foreground">{t("admin.system.connections.auto")}</dd> : null}
              {link.issuer_expires_at ? (
                <dd className="text-muted-foreground">{t("admin.system.connections.issuerEnds", { date: when(link.issuer_expires_at) })}</dd>
              ) : null}
              {soon ? <dd className="font-medium text-status-warning">{t("admin.system.connections.soon")}</dd> : null}
            </div>
          );
        })}
      </dl>
    </section>
  );
}
