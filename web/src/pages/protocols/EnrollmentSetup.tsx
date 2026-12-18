import { useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { ProtocolProfileSetup } from "./ProtocolProfileSetup";

type Method = "EST" | "CMP";

export function EnrollmentSetup({ method }: { method: Method }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [open, setOpen] = useState(false);
  const tenant = user?.tenant_id ?? "";
  const id = "enroll-setup-" + method.toLowerCase();
  return (
    <div className="grid min-w-0 gap-3">
      <Button type="button" variant="outline" className="justify-self-start" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
        {t("enrollSetup.review", { method })}
      </Button>
      <div id={id} hidden={!open}>
        {open && (
          <div className="grid min-w-0 gap-3 rounded-control border border-border p-4 text-sm *:min-w-0">
            {user && /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(tenant) ? (
              <ProtocolProfileSetup key={JSON.stringify([tenant, user.subject, method])} method={method} tenant={tenant} subject={user.subject}>
                <HostSettings method={method} tenant={tenant} />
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
