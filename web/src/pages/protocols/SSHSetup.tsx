import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { ProtocolProfileSetup } from "./ProtocolProfileSetup";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useAuth } from "@/auth/AuthProvider";
import { PageHeader } from "@/components/PageHeader";
import { useCan } from "@/components/rbac";
import { Button, buttonVariants } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type SSHStatus } from "@/lib/api";
import { useCapabilities } from "@/lib/capabilities";
import { useApiQuery } from "@/lib/query";
import { useProtocolOperation } from "@/lib/useProtocolOperation";

function verifiedAuthority(data: SSHStatus | null, tenant: string): data is SSHStatus {
  return (
    data?.served === true &&
    data.tenant_id === tenant &&
    typeof data.authority_key === "string" &&
    /^\S+\s+\S+/.test(data.authority_key) &&
    Number.isSafeInteger(data.krl_version) &&
    data.krl_version >= 0 &&
    Number.isSafeInteger(data.revoked_count) &&
    data.revoked_count >= 0
  );
}

export function SSHSetup() {
  const { user } = useAuth();
  const { t } = useTranslation();
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    title.current?.focus();
  }, []);
  const tenant = user?.tenant_id ?? "";
  return (
    <section aria-labelledby="protocols-heading" className="grid min-w-0 gap-6 *:min-w-0">
      <PageHeader
        title={t("nav.item.protocols")}
        titleId="protocols-heading"
        description={t("sshSetup.subtitle")}
        actions={
          <Link to="/protocols" className={buttonVariants({ variant: "secondary" })}>
            {t("sshSetup.back")}
          </Link>
        }
      />
      <section className="ui-panel grid min-w-0 gap-4 p-comfortable *:min-w-0" aria-labelledby="ssh-setup-heading">
        <h2 id="ssh-setup-heading" ref={title} tabIndex={-1} className="text-title font-semibold">
          {t("sshSetup.title")}
        </h2>
        {user && /^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(tenant) ? (
          <SetupChecks key={JSON.stringify([tenant, user.subject])} tenant={tenant} subject={user.subject} />
        ) : (
          <p role="alert">{t("sshSetup.tenantError")}</p>
        )}
      </section>
    </section>
  );
}

function SetupChecks({ tenant, subject }: { tenant: string; subject: string }) {
  const { t } = useTranslation();
  const catalog = useCapabilities();
  const authority = useProtocolOperation("getSSHStatus");
  const canReadSSH = useCan("certs:read");
  const canConfigure = useCan("issuers:write");
  const known = catalog.enabled && !catalog.error && !catalog.loading;
  const unavailable = authority.unavailable?.code === "dependency_not_configured";
  const checkAuthority = known && canReadSSH && authority.runnable;
  const ssh = useApiQuery(["ssh-setup", tenant, subject, "authority"], api.sshStatus, { enabled: checkAuthority, retry: false, gcTime: 0 });
  const setup = known && canReadSSH && authority.state !== "denied" && !checkAuthority && unavailable;
  function refresh() {
    catalog.refetch();
    if (checkAuthority) ssh.refetch();
  }
  function outcome() {
    if (catalog.loading) return <p role="status">{t("sshSetup.loading")}</p>;
    if (!known) return <p role="alert">{t("sshSetup.unknown")}</p>;
    if (authority.state === "denied" || !canReadSSH) return <p>{t("sshSetup.read")}</p>;
    if (checkAuthority) {
      if (ssh.fetching || ssh.loading) return <p role="status">{t("sshSetup.loading")}</p>;
      const value = ssh.data;
      if (ssh.error || !verifiedAuthority(value, tenant)) return <p role="alert">{t("sshSetup.authorityError")}</p>;
      return (
        <>
          <h3 className="text-body font-semibold">{t("sshSetup.authority")}</h3>
          <p>{t("sshSetup.version", { version: value.krl_version, count: value.revoked_count })}</p>
          <details>
            <summary>{t("sshSetup.evidence")}</summary>
            <pre className="mt-2 whitespace-pre-wrap break-all text-caption">{value.authority_key}</pre>
          </details>
          <p>{t("sshSetup.proof")}</p>
          {value.host_principals_configured === false && <p>{t("sshTrust.policy.noHosts")}</p>}
          {value.user_principals_configured === false && <p>{t("sshTrust.policy.noUsers")}</p>}
          {(value.host_principals_configured === false || value.user_principals_configured === false) &&
            (canConfigure ? <ServerSettings tenant={tenant} current={value} /> : <p>{t("sshSetup.admin")}</p>)}
          <Link to="/ssh" className={buttonVariants({ className: "justify-self-start" })}>
            {t("sshSetup.open")}
          </Link>
        </>
      );
    }
    if (!setup) return <p role="alert">{t("sshSetup.unknown")}</p>;
    return (
      <ProtocolProfileSetup tenant={tenant} subject={subject} method="SSH">
        <ServerSettings tenant={tenant} />
      </ProtocolProfileSetup>
    );
  }
  return (
    <>
      <p className="break-all text-caption text-muted-foreground">{t("sshSetup.workspace", { id: tenant })}</p>
      {outcome()}
      <p className="max-w-3xl text-body text-muted-foreground">{t("sshSetup.loginCaution")}</p>
      {!setup && (
        <Button type="button" className="justify-self-start" variant="secondary" disabled={ssh.fetching || catalog.loading} onClick={refresh}>
          {t("sshSetup.again")}
        </Button>
      )}
    </>
  );
}

function list(value: string) {
  return value ? value.split(",").map((name) => name.trim()) : [];
}

// The output must also be safe to paste into an environment file. Keep
// punctuation used by a shell or a service manager out of the rendered values.
function literals(value: string, host: boolean) {
  const names = list(value);
  if (names.length > 256 || new Set(names).size !== names.length) return false;
  return names.every((name) => {
    if (!name || name.length > 256) return false;
    if (!host) return /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/.test(name);
    if (name.includes(":")) {
      if (!/^[a-fA-F0-9:.]+$/.test(name)) return false;
      try {
        return Boolean(new URL("https://[" + name + "]").hostname);
      } catch {
        return false;
      }
    }
    return name.split(".").every((label) => /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label));
  });
}

function ServerSettings({ tenant, current }: { tenant: string; current?: SSHStatus }) {
  const { t } = useTranslation();
  const usersMissing = !current || current.user_principals_configured === false;
  const hostsMissing = !current || current.host_principals_configured === false;
  const schema = z
    .object({
      users: z
        .string()
        .trim()
        .refine((v) => literals(v, false), t("sshSetup.usersInvalid")),
      hosts: z
        .string()
        .trim()
        .refine((v) => literals(v, true), t("sshSetup.hostsInvalid")),
    })
    .refine((v) => (usersMissing && v.users) || (hostsMissing && v.hosts), { path: [usersMissing ? "users" : "hosts"], message: t("sshSetup.required") });
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { users: "", hosts: "" },
  });
  const [settings, setSettings] = useState("");
  const [copied, setCopied] = useState<boolean | null>(null);
  const attempt = useRef(0);
  const reset = () => {
    attempt.current++;
    setCopied(null);
    setSettings("");
  };
  function generate(data: z.infer<typeof schema>) {
    reset();
    setSettings(
      [
        ...(current ? [] : ["TRSTCTL_PROTOCOLS_SSH_ENABLED=true", "TRSTCTL_PROTOCOLS_SSH_TENANT_ID=" + tenant]),
        ...(usersMissing && data.users ? ["TRSTCTL_PROTOCOLS_SSH_USER_PRINCIPALS=" + list(data.users).join(",")] : []),
        ...(hostsMissing && data.hosts ? ["TRSTCTL_PROTOCOLS_SSH_HOST_PRINCIPALS=" + list(data.hosts).join(",")] : []),
      ].join("\n"),
    );
  }
  async function copy() {
    const current = ++attempt.current;
    setCopied(null);
    try {
      await navigator.clipboard.writeText(settings);
      if (current === attempt.current) setCopied(true);
    } catch {
      if (current === attempt.current) setCopied(false);
    }
  }
  return (
    <form
      className="grid min-w-0 gap-4 *:min-w-0"
      aria-labelledby="ssh-settings-heading"
      onSubmit={(event) => void handleSubmit(generate)(event)}
      onChange={reset}
    >
      <h3 id="ssh-settings-heading" className="text-body font-semibold">
        {t("sshSetup.local")}
      </h3>
      <p className="max-w-3xl text-body">{t(current ? "sshTrust.policy.update" : "sshSetup.localDetails")}</p>
      <div className="grid gap-4 sm:grid-cols-2">
        {usersMissing && (
          <Field label={t("sshSetup.users")} error={errors.users?.message}>
            {(control) => <Input {...control} {...register("users")} autoComplete="off" />}
          </Field>
        )}
        {hostsMissing && (
          <Field label={t("sshSetup.hosts")} error={errors.hosts?.message}>
            {(control) => <Input {...control} {...register("hosts")} autoComplete="off" />}
          </Field>
        )}
      </div>
      <p className="text-caption text-muted-foreground">{t("sshSetup.custom")}</p>
      <Button type="submit" className="justify-self-start">
        {t("sshSetup.generate")}
      </Button>
      {settings && (
        <section className="grid gap-3 *:min-w-0" aria-labelledby="ssh-review-heading">
          <h3 id="ssh-review-heading" className="text-body font-semibold">
            {t("sshSetup.review")}
          </h3>
          <p className="max-w-3xl">{t("sshSetup.apply")}</p>
          <pre className="whitespace-pre-wrap break-all rounded-control bg-muted p-3 text-caption">{settings}</pre>
          <Button type="button" variant="secondary" className="justify-self-start" onClick={() => void copy()}>
            {t("sshSetup.copy")}
          </Button>
          {copied !== null && <p role="status">{t(copied ? "sshSetup.copied" : "sshSetup.copyError")}</p>}
          <p className="max-w-3xl">{t("sshSetup.verify")}</p>
        </section>
      )}
    </form>
  );
}
