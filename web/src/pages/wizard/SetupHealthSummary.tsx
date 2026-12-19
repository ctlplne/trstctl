// SPDX-License-Identifier: BUSL-1.1

import { RenewalPolicy } from "@/pages/connectors/DestinationFields";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

export function SetupHealthSummary() {
  const { t } = useTranslation();
  const { user, preview } = useAuth();
  const scope = ["setup-health", user?.tenant_id, user?.subject];
  const opts = { enabled: Boolean(user?.tenant_id) && !preview, retry: false };
  const system = useApiQuery([...scope, "system"], () => api.platformSystem(), opts);
  const license = useApiQuery([...scope, "license"], () => api.editions(), opts);
  const setup = useApiQuery([...scope, "checklist"], () => api.tenantSetupChecklist(), opts);
  if (!opts.enabled) return null;

  const unknown = t("wizard.health.unknown");
  const checking = t("wizard.health.loading");
  const facts = setup.error ? null : setup.data;
  const missing = setup.loading ? checking : unknown;
  function dependency(name: string) {
    const value = system.data?.dependencies?.find((d) => d.name === name);
    if (system.loading) return checking;
    if (system.error || !value) return unknown;
    return value.ready ? t("capabilities.state.ready") : value.error || t("wizard.health.failed");
  }
  function selectedAuthority() {
    if (!facts) return missing;
    if (facts.setup_issuer_source === "deferred") return t("wizard.authority.deferred");
    if (facts.setup_issuer_source && facts.setup_issuer_id) {
      return t("wizard.authority.selection", { source: facts.setup_issuer_source, id: facts.setup_issuer_id });
    }
    return t("wizard.authority.choiceMissing");
  }
  const rows = [
    [t("wizard.health.signer"), dependency("signer")],
    [t("wizard.health.db"), dependency("db")],
    [t("wizard.health.nats"), dependency("nats")],
    [t("wizard.health.ca"), facts ? t(facts.ca_configured ? "wizard.health.configured" : "wizard.health.unconfigured") : missing],
    [t("wizard.authority.selectionLabel"), selectedAuthority()],
    [t("wizard.health.backup"), facts ? t(facts.key_backup_confirmed ? "wizard.health.confirmed" : "wizard.health.unconfirmed") : missing],
    [t("wizard.health.agents"), facts ? t(facts.agent_seen ? "wizard.health.observed" : "wizard.health.unseen") : missing],
    [t("wizard.health.license"), license.loading ? checking : (!license.error && license.data?.install_id) || t("wizard.health.readID")],
  ];
  const sources = [system, setup, license];
  return (
    <section aria-labelledby="setup-health-heading" className="grid gap-3">
      <h3 id="setup-health-heading" className="text-title font-semibold">
        {t("wizard.health.heading")}
      </h3>
      <dl className="grid gap-3 sm:grid-cols-2">
        {rows.map(([label, value]) => (
          <div className="rounded-control border border-border p-3" key={label}>
            <dt className="text-caption text-muted-foreground">{label}</dt>
            <dd className="mt-1 break-words text-sm font-medium">{value}</dd>
          </div>
        ))}
      </dl>
      <RenewalPolicy setup />
      {sources.map(
        ({ error }, index) =>
          error && (
            <p key={index} role="alert">
              {error}
            </p>
          ),
      )}
      <Button
        type="button"
        variant="outline"
        className="justify-self-start"
        disabled={sources.some((source) => source.fetching)}
        onClick={() => sources.forEach((source) => source.refetch())}
      >
        {t("wizard.health.refresh")}
      </Button>
    </section>
  );
}
