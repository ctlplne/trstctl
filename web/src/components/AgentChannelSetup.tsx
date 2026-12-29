import { useState } from "react";
import { useTranslation } from "@/i18n/I18nProvider";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { HostCommand } from "@/components/HostCommand";
import { HostRenewalGuide } from "@/components/HostRenewalGuide";

function localPort(value: string) {
  return /^[1-9][0-9]{3,4}$/.test(value) && Number(value) >= 1024 && Number(value) <= 65535;
}

// No identity, site URL, local path or credential enters the generated shell.
// Both ports must be nonprivileged decimal literals before interpolation.
function localPlan(channel: string, renewal: string, start: boolean) {
  if (!localPort(channel) || !localPort(renewal) || channel === renewal) return null;
  return [
    "(",
    "set -eu",
    "unset CDPATH",
    'root="${TRSTCTL_INSTALL_DIR:-$HOME/.local/share/trstctl}"',
    'case "$root" in /*) ;; *) exit 1;; esac',
    'cd -P -- "$root/evaluation"',
    "test -x ../bin/trstctl-eval",
    'test -z "${TRSTCTL_CONFIG_FILE:-}${TRSTCTL_AGENT_CHANNEL_ENABLED:-}${TRSTCTL_AGENT_CHANNEL_ADDR:-}"',
    'test -z "${TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS:-}${TRSTCTL_AGENT_CHANNEL_SERVER_NAME:-}${TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR:-}"',
    "export TRSTCTL_AGENT_CHANNEL_ENABLED=true",
    "export TRSTCTL_AGENT_CHANNEL_ADDR=127.0.0.1:" + channel,
    "export TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS=localhost:" + channel,
    "export TRSTCTL_AGENT_CHANNEL_SERVER_NAME=localhost",
    "export TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR=127.0.0.1:" + renewal,
    "../bin/trstctl --check-config",
    ...(start ? ["exec ../bin/trstctl-eval"] : []),
    ")",
  ].join("\n");
}

export function AgentChannelSetup() {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  return (
    <div className="grid min-w-0 gap-2">
      <Button type="button" variant="outline" className="justify-self-start" aria-expanded={open} onClick={() => setOpen(!open)}>
        {t("agents.local.setup")}
      </Button>
      {open && <LocalChannelPlan />}
    </div>
  );
}

function LocalChannelPlan() {
  const { t } = useTranslation();
  const [channel, setChannel] = useState("19443");
  const [renewal, setRenewal] = useState("19444");
  const [checked, setChecked] = useState(false);
  const check = localPlan(channel, renewal, false);
  const start = checked ? localPlan(channel, renewal, true) : null;

  return (
    <div className="grid min-w-0 gap-3 rounded-control border border-border p-3 text-sm">
      <p>{t("agents.local.scope")}</p>
      <p>{t("agents.local.other")}</p>
      <p>{t("agents.renewal.port")}</p>
      <HostRenewalGuide />
      <div className="grid gap-2 sm:grid-cols-2">
        <Field label={t("agents.local.port")}>
          {(control) => (
            <Input
              {...control}
              inputMode="numeric"
              value={channel}
              onChange={(event) => {
                setChecked(false);
                setChannel(event.target.value);
              }}
            />
          )}
        </Field>
        <Field label={t("agents.local.renewal")}>
          {(control) => (
            <Input
              {...control}
              inputMode="numeric"
              value={renewal}
              onChange={(event) => {
                setChecked(false);
                setRenewal(event.target.value);
              }}
            />
          )}
        </Field>
      </div>
      {!check ? (
        <p role="alert">{t("agents.local.invalid")}</p>
      ) : (
        <>
          <p>{t("agents.local.preflight")}</p>
          <HostCommand key={check} label={t("agents.local.check")} command={check} />
          <label className="flex items-start gap-2">
            <Checkbox checked={checked} onChange={(event) => setChecked(event.target.checked)} />
            {t("agents.local.confirm")}
          </label>
          {start && (
            <>
              <p>{t("agents.local.restart")}</p>
              <HostCommand key={start} label={t("agents.local.start")} command={start} />
              <p>{t("agents.local.verify")}</p>
            </>
          )}
        </>
      )}
    </div>
  );
}
