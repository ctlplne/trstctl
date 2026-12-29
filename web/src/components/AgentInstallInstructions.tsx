import { useState } from "react";
import { CopyAgentInstallCommand } from "@/components/CopyAgentInstallCommand";
import { HostRenewalGuide } from "@/components/HostRenewalGuide";
import { useTranslation } from "@/i18n/I18nProvider";
import type { AgentInstallPlan } from "@/lib/agentInstall";

// Matches the example reviewed by the host operator in deployment-connectors.md.
// No destination data, credentials or server-supplied commands belong in this file.
const nginxProfile = JSON.stringify(
  {
    allowed_roots: ["/etc/nginx/tls"],
    actions: [{ logical_name: "nginx", command: "/usr/sbin/nginx", pass_args: true, timeout_seconds: 15 }],
  },
  null,
  2,
);

export function AgentInstallInstructions({ plan, deploy = true }: { plan: AgentInstallPlan; deploy?: boolean }) {
  const { t } = useTranslation();
  const hostCommand = deploy && plan.hostCommand;
  const [trustStores, setTrustStores] = useState(false);
  const base = hostCommand || plan.command;
  const packaged = (!deploy && plan.packagedLook) || plan.packaged;
  const command = trustStores && plan.trustStoreOption ? `${base}${base.includes("\\\n") ? " \\\n  " : " "}${plan.trustStoreOption}` : base;
  return (
    <div className="grid min-w-0 gap-3 text-caption">
      {hostCommand && <HostRenewalGuide />}
      <div className="grid gap-1 break-words">
        <p className="font-medium">{t("agents.install.files")}</p>
        {plan.enrollmentTLS && <p>{t("agents.install.https")}</p>}
        <p>{t("agents.install.channel")}</p>
        <details>
          <summary className="cursor-pointer text-brand-accent">{t("agents.install.sources")}</summary>
          <p className="mt-1">{t("agents.install.copyPublic")}</p>
          {plan.enrollmentTLS && <p className="mt-1">{t("agents.install.httpsSources")}</p>}
          <p className="mt-1">{t("agents.install.channelSources")}</p>
        </details>
      </div>
      {hostCommand && (
        <div className="grid gap-2 rounded-control border border-border p-3">
          <p>{t("agents.install.hostProfile")}</p>
          <details>
            <summary className="cursor-pointer text-brand-accent">{t("agents.install.nginx")}</summary>
            <p className="my-2">{t("agents.install.nginxReview")}</p>
            <pre className="overflow-x-auto rounded-control bg-muted p-3" aria-label={t("agents.install.nginxLabel")}>
              <code>{nginxProfile}</code>
            </pre>
            <a
              className="mt-2 inline-block underline"
              download="trstctl-host.json"
              href={`data:application/json;charset=utf-8,${encodeURIComponent(nginxProfile)}`}
            >
              {t("agents.install.download")}
            </a>
          </details>
          <p className="text-muted-foreground">{t("agents.install.jobs")}</p>
        </div>
      )}
      {plan.trustStoreOption && (
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-0.5" checked={trustStores} onChange={(event) => setTrustStores(event.target.checked)} />
          <span>{t("agents.install.trustStores")}</span>
        </label>
      )}
      <pre className="whitespace-pre-wrap break-all rounded-control border border-border bg-muted p-3" aria-label={t("wizard.agent.commandLabel")}>
        <code>{command}</code>
      </pre>
      {plan.loopbackOnly && <p className="text-status-warning">{t("agents.install.loopbackOnly")}</p>}
      <CopyAgentInstallCommand key={command} command={command} />
      {packaged && (
        <details className="rounded-control border border-border p-3">
          <summary className="cursor-pointer text-brand-accent">{t("agents.install.packaged")}</summary>
          <p className="my-2">{t(hostCommand ? "agents.install.packagedHost" : "agents.install.packagedNetwork")}</p>
          <pre className="overflow-x-auto rounded-control bg-muted p-3" aria-label={t("agents.install.packagedSteps")}>
            <code>{packaged.steps}</code>
          </pre>
          <p className="my-2">{t("agents.install.packagedEnv")}</p>
          <pre className="whitespace-pre-wrap break-all rounded-control bg-muted p-3" aria-label={t("agents.install.packagedEnvLabel")}>
            <code>{packaged.env}</code>
          </pre>
        </details>
      )}
      <p className="text-muted-foreground">{t("agents.install.heartbeat")}</p>
    </div>
  );
}
