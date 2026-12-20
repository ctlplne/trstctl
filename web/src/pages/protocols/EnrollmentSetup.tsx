import { useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { ProtocolProfileSetup } from "./ProtocolProfileSetup";

type Method = "EST" | "CMP";

export function EnrollmentSetup({ method, onRecheck }: { method: Method | "workspace"; onRecheck?: () => void }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [open, setOpen] = useState(false);
  const tenant = user?.tenant_id ?? "";
  const id = "enroll-setup-" + method.toLowerCase();
  return (
    <div className="grid min-w-0 gap-3">
      <Button type="button" variant="outline" className="justify-self-start" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
        {method === "workspace" ? t("enrollmentGroup.review") : t("enrollSetup.review", { method })}
      </Button>
      <div id={id} hidden={!open}>
        {open && (
          <div className="grid min-w-0 gap-3 rounded-control border border-border p-4 text-sm *:min-w-0">
            {user && /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(tenant) ? (
              <ProtocolProfileSetup
                key={JSON.stringify([tenant, user.subject, method])}
                method={method}
                tenant={tenant}
                subject={user.subject}
                onRecheck={onRecheck}
              >
                {method === "workspace" ? <InstalledEnrollment tenant={tenant} /> : <HostSettings method={method} tenant={tenant} />}
              </ProtocolProfileSetup>
            ) : (
              <p role="alert">{t("enrollSetup.invalidTenant")}</p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

type Installer = "standalone" | "compose";

// Only the signed-in workspace ID (validated above) enters these examples.
// The console never runs a shell or receives an installation path or secrets.
function enrollmentCommand(kind: Installer, tenant: string, restart: boolean) {
  const setup = ["(", "set -eu", "unset CDPATH", 'root="${TRSTCTL_INSTALL_DIR:-$HOME/.local/share/trstctl}"', 'case "$root" in /*) ;; *) exit 1;; esac'];
  if (kind === "standalone") {
    return [
      ...setup,
      'cd -P -- "$root/evaluation"',
      "test -x ../bin/trstctl-eval",
      'test -z "${TRSTCTL_CONFIG_FILE:-}${TRSTCTL_PROTOCOLS_PROFILE:-}${TRSTCTL_PROTOCOLS_EVAL_TENANT_ID:-}${TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH:-}"',
      "export TRSTCTL_PROTOCOLS_PROFILE=eval",
      "export TRSTCTL_PROTOCOLS_EVAL_TENANT_ID=" + tenant,
      'export TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH="$PWD/spiffe/workload.sock"',
      "../bin/trstctl --check-config",
      ...(restart ? ["exec ../bin/trstctl-eval"] : []),
      ")",
    ].join("\n");
  }
  const overlay = [
    "services:",
    "  trstctl:",
    "    environment:",
    '      TRSTCTL_PROTOCOLS_PROFILE: "eval"',
    '      TRSTCTL_PROTOCOLS_EVAL_TENANT_ID: "' + tenant + '"',
    "TRSTCTL_EOF",
  ];
  return [
    ...setup,
    'cd -P -- "$root/compose"',
    "unset COMPOSE_PROJECT_NAME TRSTCTL_EVAL_DB_PASSWORD",
    "test -f compose.yaml",
    "test -f .env",
    "if docker compose version >/dev/null 2>&1; then set -- docker compose; else set -- docker-compose; fi",
    'set -- "$@" --env-file .env -f compose.yaml',
    'if [ -f compose.override.yaml ]; then set -- "$@" -f compose.override.yaml; fi',
    'test -n "$("$@" ps --status running -q trstctl)"',
    "\"$@\" -f - config --quiet <<'TRSTCTL_EOF'",
    ...overlay,
    ...(restart ? ["\"$@\" -f - up --no-build --pull never --no-deps --detach --wait --wait-timeout 300 trstctl <<'TRSTCTL_EOF'", ...overlay] : []),
    ")",
  ].join("\n");
}

function InstalledEnrollment({ tenant }: { tenant: string }) {
  const { t } = useTranslation();
  const [kind, setKind] = useState("");
  return (
    <>
      <p>{t("enrollmentGroup.host")}</p>
      <h3 className="text-body font-semibold">{t("installedEnrollment.heading")}</h3>
      <p className="break-words">{t("installedEnrollment.scope", { tenant })}</p>
      <Field label={t("installedEnrollment.installer")} description={t("installedEnrollment.location")}>
        {(control) => (
          <Select {...control} value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">{t("installedEnrollment.choose")}</option>
            <option value="standalone">{t("installedEnrollment.standalone")}</option>
            <option value="compose">{t("installedEnrollment.compose")}</option>
          </Select>
        )}
      </Field>
      {(kind === "standalone" || kind === "compose") && <InstalledSteps key={kind} kind={kind} tenant={tenant} />}
    </>
  );
}

function InstalledSteps({ kind, tenant }: { kind: Installer; tenant: string }) {
  const { t } = useTranslation();
  const [checked, setChecked] = useState(false);
  return (
    <>
      <p>{t(kind === "standalone" ? "installedEnrollment.private" : "installedEnrollment.overlay")}</p>
      <HostCommand command={enrollmentCommand(kind, tenant, false)} label={t("installedEnrollment.check")} />
      <label className="flex items-start gap-2">
        <Checkbox checked={checked} onChange={(e) => setChecked(e.target.checked)} />
        {t("installedEnrollment.confirm")}
      </label>
      {checked && (
        <>
          <p>{t(kind === "standalone" ? "installedEnrollment.stop" : "installedEnrollment.recreate")}</p>
          <HostCommand command={enrollmentCommand(kind, tenant, true)} label={t("installedEnrollment.restart")} />
          <p>{t("installedEnrollment.prove")}</p>
          <p>{t(kind === "standalone" ? "installedEnrollment.restore" : "installedEnrollment.restoreCompose")}</p>
        </>
      )}
    </>
  );
}

function HostCommand({ command, label }: { command: string; label: string }) {
  const { t } = useTranslation();
  const [result, setResult] = useState<"ok" | "failed" | null>(null);
  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setResult("ok");
    } catch {
      setResult("failed");
    }
  }
  return (
    <div className="grid min-w-0 justify-items-start gap-2">
      <Field className="w-full min-w-0" label={label}>
        {(control) => (
          <Textarea
            {...control}
            value={command}
            readOnly
            spellCheck={false}
            rows={Math.min(12, command.split("\n").length)}
            className="font-mono text-caption"
          />
        )}
      </Field>
      <Button variant="outline" type="button" onClick={() => void copy()}>
        {t("installedEnrollment.copy", { label })}
      </Button>
      {result && <p role="status">{t(result === "ok" ? "installedEnrollment.copied" : "credentialChip.copyFailed")}</p>}
    </div>
  );
}

function HostSettings({ method, tenant }: { method: Method; tenant: string }) {
  const { t } = useTranslation();
  const [issuer, setIssuer] = useState("");
  const cmp = method === "CMP";
  const canPrepare = !cmp || issuer === "external" || issuer === "local";
  // Render examples only. No trust material or private paths are requested.
  const lines = [
    "TRSTCTL_PROTOCOLS_" + method + "_ENABLED=true",
    "TRSTCTL_PROTOCOLS_" + method + "_TENANT_ID=" + tenant,
    ...(cmp ? ["TRSTCTL_PROTOCOLS_CMP_CLIENT_TRUST_ANCHOR_FILE=/REPLACE/client-roots.pem"] : []),
    ...(cmp && issuer === "external" ? ["TRSTCTL_PROTOCOLS_CMP_CLIENT_CRL_FILE=/REPLACE/issuer-crls.pem"] : []),
  ];
  return (
    <>
      <h3 className="text-body font-semibold">{t("enrollSetup.host", { method })}</h3>
      <p className="break-words">{t("enrollSetup.scope", { method, tenant })}</p>
      <p>{t("enrollSetup.profile", { method })}</p>
      {cmp && (
        <>
          <Field label={t("enrollSetup.protection")} description={t("enrollSetup.protectionHelp")}>
            {(control) => (
              <Select {...control} value={issuer} onChange={(e) => setIssuer(e.target.value)}>
                <option value="">{t("enrollSetup.choose")}</option>
                <option value="local">{t("enrollSetup.local")}</option>
                <option value="external">{t("enrollSetup.external")}</option>
              </Select>
            )}
          </Field>
          {canPrepare && (
            <>
              <p>{t("enrollSetup.roots")}</p>
              <p>{t(issuer === "external" ? "enrollSetup.crls" : "enrollSetup.ledger")}</p>
            </>
          )}
        </>
      )}
      {canPrepare && (
        <>
          <Field label={t("enrollSetup.settings", { method })}>
            {(control) => (
              <Textarea {...control} readOnly rows={lines.length + 1} spellCheck={false} className="font-mono text-caption" value={lines.join("\n")} />
            )}
          </Field>
          <h3 className="text-body font-semibold">{t("enrollSetup.validateTitle")}</h3>
          <p>{t("enrollSetup.validate")}</p>
          <p>{t("enrollSetup.restore")}</p>
          <h3 className="text-body font-semibold">{t("enrollSetup.proveTitle", { method })}</h3>
          <p>{t(cmp ? "enrollSetup.proveCMP" : "enrollSetup.proveEST")}</p>
          <p>{t("enrollSetup.compare")}</p>
        </>
      )}
    </>
  );
}
