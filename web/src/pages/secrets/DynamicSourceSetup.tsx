import { useEffect, useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { DynamicSecretProviderCatalog } from "@/lib/api";
import { Snippet } from "./SecretsPageParts";

type SetupProps = {
  catalog: DynamicSecretProviderCatalog;
  refreshing: boolean;
  refresh: () => void;
  close: () => void;
  request: number;
  canSelect: boolean;
  select: (id: string) => void;
};

// Generate only a local example. No credentials, live file references or
// connection strings are read from the provider, submitted or persisted.
type ExampleKind = "postgresql" | "mysql" | "mongodb" | "redis" | "kubernetes";

function isExampleKind(value: string): value is ExampleKind {
  return value === "postgresql" || value === "mysql" || value === "mongodb" || value === "redis" || value === "kubernetes";
}

function supportsStoredRotation(kind: ExampleKind) {
  return kind === "postgresql" || kind === "mysql" || kind === "mongodb";
}

function connectionExample(kind: ExampleKind) {
  if (kind === "kubernetes") {
    return {
      endpoint: "https://REPLACE_HOST:6443",
      namespace: "trstctl-credential-leases",
      kubernetes_audience: "REPLACE_AUDIENCE",
      kubernetes_tls_ca_ref: "file:/REPLACE/kubernetes-api-ca.pem",
      bearer_token_ref: "file:/REPLACE/kubernetes-issuer-token",
      role_bindings: { reader: "Role/lease-reader" },
    };
  }
  if (kind === "redis") {
    return {
      addr: "REPLACE_HOST:6379",
      password_ref: "file:/REPLACE/redis-password",
      redis_tls_ca_ref: "file:/REPLACE/root.crt",
      redis_tls_server_name: "REPLACE_HOST",
      redis_acl_roles: { reader: { key_prefixes: ["REPLACE_PREFIX:"], commands: ["get"] } },
    };
  }
  const files = { postgresql: "postgres-dsn", mysql: "mysql-dsn", mongodb: "mongodb-uri" };
  return {
    admin_dsn_ref: "file:/REPLACE/" + files[kind],
    tls_ca_ref: "file:/REPLACE/root.crt",
    database: "REPLACE_DATABASE",
    ...(kind === "mysql" ? { addr: "REPLACE_HOST:3306", account_host: "REPLACE-CLIENT-IP" } : {}),
    ...(kind === "postgresql" ? { schema: "REPLACE_SCHEMA" } : {}),
  };
}

function sourceExample(kind: ExampleKind, tenantID: string, id: string, allowRotation: boolean, activate: boolean) {
  return JSON.stringify(
    {
      ...(activate ? { secrets: { enable_api: true } } : {}),
      secret_integrations: {
        dynamic_providers: [
          {
            tenant_id: tenantID,
            id,
            type: kind,
            ...connectionExample(kind),
            allowed_roles: ["reader"],
            max_ttl: kind === "kubernetes" ? "30m" : "15m",
            ...(supportsStoredRotation(kind) && allowRotation ? { allow_static_rotation: true } : {}),
          },
        ],
      },
    },
    null,
    2,
  );
}

function StoredRotation({ source }: { source: DynamicSecretProviderCatalog["configured_providers"][number] }) {
  const { t } = useTranslation();
  const roles = source.static_rotation_roles;
  const known =
    Array.isArray(roles) &&
    new Set(roles).size === roles.length &&
    roles.every((role) => typeof role === "string" && role.trim() && source.allowed_roles.includes(role));
  return (
    <section aria-labelledby="source-stored-rotation" className="space-y-2 border-s-2 border-border ps-3">
      <h4 className="font-semibold" id="source-stored-rotation">
        {t("secrets.source.rotation.heading")}
      </h4>
      {!known ? (
        <p>{t("secrets.source.rotation.unknown")}</p>
      ) : roles.length === 0 ? (
        <p>{t("secrets.source.rotation.off")}</p>
      ) : (
        <>
          <p>{t("secrets.source.rotation.allowed")}</p>
          <ul className="list-disc ps-5 break-all">
            {roles.map((role) => (
              <li key={role}>{role}</li>
            ))}
          </ul>
          <p>{t("secrets.source.rotation.review", { id: source.id })}</p>
          <p>{t("secrets.source.rotation.old")}</p>
        </>
      )}
    </section>
  );
}

function SourceExample({ kind, tenantID, id, activate = false }: { kind: ExampleKind; tenantID: string; id: string; activate?: boolean }) {
  const { t } = useTranslation();
  const [allowRotation, setAllowRotation] = useState(false);
  const label = {
    postgresql: t("secrets.source.example"),
    mysql: t("secrets.source.mysqlExample"),
    mongodb: t("secrets.source.mongoExample"),
    redis: t("secrets.source.redisExample"),
    kubernetes: t("secrets.source.kubernetesExample"),
  }[kind];
  const example = sourceExample(kind, tenantID, id, allowRotation, activate);
  // A pasted command must contain only inert names. Never put an endpoint,
  // private path or credential on the clipboard.
  const command =
    validSourceID(tenantID) && validSourceID(id)
      ? [
          "trstctl prepare-source",
          "--tenant",
          tenantID,
          "--type",
          kind,
          "--id",
          id,
          ...(activate ? ["--enable-api"] : []),
          ...(supportsStoredRotation(kind) && allowRotation ? ["--allow-static-rotation"] : []),
        ].join(" ")
      : "";
  return (
    <>
      {kind === "mysql" && (
        <div className="space-y-2">
          <p>{t("secrets.source.mysql")}</p>
          <p>{t("secrets.source.mysqlAccess")}</p>
        </div>
      )}
      {kind === "postgresql" && <p>{t("secrets.source.postgres")}</p>}
      {kind === "mongodb" && <p>{t("secrets.source.mongo")}</p>}
      {kind === "redis" && <p>{t("secrets.source.redis")}</p>}
      {kind === "kubernetes" && (
        <div className="space-y-2">
          <p>{t("secrets.source.kubernetesRole")}</p>
          <p>{t("secrets.source.kubernetesFiles")}</p>
          <p>{t("secrets.source.kubernetesNetwork")}</p>
          <p>{t("secrets.source.kubernetesVerify")}</p>
        </div>
      )}
      {supportsStoredRotation(kind) && (
        <>
          <label className="flex items-center gap-2 font-medium">
            <Checkbox aria-describedby="source-static-risk" checked={allowRotation} onChange={(e) => setAllowRotation(e.target.checked)} />
            {t("secrets.source.rotation.include")}
          </label>
          <p id="source-static-risk" className="text-muted-foreground">
            {t("secrets.source.rotation.includeHelp")}
          </p>
        </>
      )}
      {command && (
        <div className="min-w-0 space-y-2">
          <Snippet key={command} title={t("secrets.source.guided")} text={command} />
          <p>{t("secrets.source.guidedHelp")}</p>
          <p className="font-medium">{t("secrets.source.manual")}</p>
        </div>
      )}
      <Field label={label}>
        {(control) => (
          <Textarea
            {...control}
            readOnly
            spellCheck={false}
            rows={Math.min(22, example.split("\n").length)}
            className="font-mono text-caption"
            value={example}
          />
        )}
      </Field>
    </>
  );
}

function SourceValidation() {
  const { t } = useTranslation();
  return (
    <div className="space-y-2">
      <h3 className="font-semibold">{t("secrets.source.validate")}</h3>
      <p>{t("secrets.source.combine")}</p>
      <p>{t("secrets.source.apply")}</p>
      <pre className="whitespace-pre-wrap break-all rounded-control bg-muted p-2 text-caption">
        <code>{"TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config"}</code>
      </pre>
      <p>{t("secrets.source.restart")}</p>
    </div>
  );
}

const validSourceID = (id: string) => /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$/.test(id);

export function SourceActivation({ request }: { request: number }) {
  const { user } = useAuth();
  const { t } = useTranslation();
  const [id, setID] = useState("");
  const [kind, setKind] = useState<ExampleKind>("postgresql");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, [request]);
  return (
    <section aria-labelledby="source-activation" className="min-w-0 space-y-4 text-sm">
      <h2 ref={heading} id="source-activation" className="scroll-mt-24 text-title font-semibold" tabIndex={-1}>
        {t("secrets.source.activate")}
      </h2>
      <p>{t("secrets.source.activationHelp")}</p>
      <pre className="whitespace-pre-wrap break-all rounded-control bg-muted p-2 text-caption">
        <code>{JSON.stringify({ secrets: { enable_api: true } }, null, 2)}</code>
      </pre>
      {user?.tenant_id && (
        <div className="min-w-0 space-y-2">
          <h3 className="font-semibold">{t("secrets.source.activationDatabase")}</h3>
          <p>{t("secrets.source.activationScope", { tenant: user.tenant_id })}</p>
          <Field label={t("secrets.source.kind")}>
            {(field) => (
              <Select
                {...field}
                value={kind}
                onChange={(event) => {
                  const value = event.target.value;
                  if (isExampleKind(value)) setKind(value);
                }}
              >
                <option value="postgresql">{t("secrets.source.pgName")}</option>
                <option value="mysql">{t("secrets.source.mysqlName")}</option>
                <option value="mongodb">{t("secrets.source.mongoName")}</option>
                <option value="redis">{t("secrets.source.redisName")}</option>
                <option value="kubernetes">{t("secrets.source.kubernetesName")}</option>
              </Select>
            )}
          </Field>
          <Field label={t("secrets.source.id")} description={t("secrets.source.exampleHelp")}>
            {(field) => <Input {...field} autoComplete="off" spellCheck={false} value={id} onChange={(event) => setID(event.target.value)} />}
          </Field>
          {validSourceID(id) && (
            <SourceExample key={JSON.stringify([user.tenant_id, user.subject, request, kind, id])} kind={kind} tenantID={user.tenant_id} id={id} activate />
          )}
        </div>
      )}
      <SourceValidation />
    </section>
  );
}

// Use the running server's contract. An older or extended provider may
// require different settings, in which case keep the field list visible.
function exampleKind(recipe: DynamicSecretProviderCatalog["supported_providers"][number] | undefined): ExampleKind | undefined {
  if (!recipe) return;
  const kind = recipe.type;
  if (!isExampleKind(kind)) return;
  if (kind === "kubernetes") {
    // A changed field type could turn a file reference into inline data.
    const expected = new Map<string, [string, boolean]>([
      ["tenant_id", ["tenant", true]],
      ["id", ["identifier", true]],
      ["allowed_roles", ["role_allowlist", true]],
      ["max_ttl", ["duration", false]],
      ["endpoint", ["value", true]],
      ["namespace", ["value", true]],
      ["kubernetes_audience", ["value", true]],
      ["kubernetes_tls_ca_ref", ["credential_reference", false]],
      ["bearer_token_ref", ["credential_reference", true]],
      ["role_bindings", ["role_binding", true]],
    ]);
    if (new Set(recipe.requirements.map((field) => field.key)).size !== recipe.requirements.length) return;
    for (const field of recipe.requirements) {
      const shape = expected.get(field.key);
      if (!shape) {
        if (field.required) return;
        continue;
      }
      if (field.kind !== shape[0] || field.required !== shape[1]) return;
      expected.delete(field.key);
    }
    return expected.size === 0 ? kind : undefined;
  }
  const keys = Object.keys(connectionExample(kind));
  if (supportsStoredRotation(kind)) keys.push("allow_static_rotation");
  const known = new Set([...keys, "tenant_id", "id", "allowed_roles", "max_ttl"]);
  // PostgreSQL can also advertise a single generic credential reference.
  if (kind === "postgresql" && recipe.requirements.some((r) => r.key === "credential_ref" && r.kind === "credential_reference")) {
    known.add("credential_ref");
  }
  if (recipe.requirements.some((r) => r.required && !known.has(r.key))) return;
  if (kind === "postgresql") return kind;
  if (keys.every((key) => recipe.requirements.some((r) => r.key === key && (!key.endsWith("_ref") || r.kind === "credential_reference")))) return kind;
}

export function DynamicSourceSetup({ catalog, refreshing, refresh, close, request, canSelect, select }: SetupProps) {
  const { user } = useAuth();
  const { t } = useTranslation();
  const [kind, setKind] = useState("");
  const [id, setID] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, [request]);
  const recipe = catalog.supported_providers.find((p) => p.type === kind);
  const current = catalog.configured_providers.find((p) => p.id === id);
  const usable = current?.ready && current.allowed_roles.length > 0 && current.maximum_ttl_seconds > 0;
  const staticConfig = catalog.configuration_mode === "startup_static" && catalog.configuration_changes_require_restart;
  const template = exampleKind(recipe);
  const example =
    template && user?.tenant_id && !current && staticConfig && validSourceID(id) ? (
      <SourceExample key={JSON.stringify([user.tenant_id, user.subject, request, template, id])} kind={template} tenantID={user.tenant_id} id={id} />
    ) : null;

  return (
    <section aria-labelledby="source-setup-heading" className="my-4 min-w-0 space-y-4 rounded-control border border-border p-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="source-setup-heading" className="scroll-mt-24 text-title font-semibold" tabIndex={-1} ref={heading}>
          {t("secrets.source.title")}
        </h2>
        <Button type="button" variant="outline" size="sm" onClick={close}>
          {t("secrets.source.close")}
        </Button>
      </div>
      <p>{t("secrets.source.intro")}</p>
      <div className="grid min-w-0 gap-4 md:grid-cols-2">
        <Field label={t("secrets.source.kind")}>
          {(field) => (
            <Select {...field} value={kind} onChange={(event) => setKind(event.target.value)}>
              <option value="">{t("secrets.source.choose")}</option>
              {catalog.supported_providers.map((p) => (
                <option key={p.type} value={p.type}>
                  {p.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("secrets.source.id")} description={t("secrets.source.idHelp")}>
          {(field) => <Input {...field} autoComplete="off" spellCheck={false} value={id} onChange={(event) => setID(event.target.value)} />}
        </Field>
      </div>
      {recipe && (
        <>
          <p>{recipe.purpose}</p>
          {!current && (
            <div className="min-w-0 space-y-2">
              <h3 className="font-semibold">{t("secrets.source.prepare")}</h3>
              <p className="break-words">{t("secrets.source.scope", { kind: recipe.type, tenant: user?.tenant_id ?? "—" })}</p>
              {recipe.authority && <p>{recipe.authority}</p>}
              {example}
              {template && staticConfig && !example && user?.tenant_id && <p>{t("secrets.source.exampleHelp")}</p>}
              <details key={kind} open={!template}>
                <summary className="mb-2 cursor-pointer font-medium text-primary">{t("secrets.source.fields")}</summary>
                <RequirementList provider={recipe} />
              </details>
            </div>
          )}
          {staticConfig && !current && <SourceValidation />}
          <div className="space-y-2">
            <h3 className="font-semibold">{current ? t("secrets.source.current") : t("secrets.source.confirm")}</h3>
            <div role="status">
              {refreshing
                ? t("secrets.source.updating")
                : !id
                  ? t("secrets.source.enter")
                  : !current
                    ? t("secrets.source.absent")
                    : current.type !== kind
                      ? t("secrets.source.conflict")
                      : !usable
                        ? t("secrets.source.unavailable")
                        : t("secrets.source.loaded", { id: current.id })}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" disabled={refreshing} onClick={refresh}>
                {t("secrets.source.refresh")}
              </Button>
              {current &&
                current.type === kind &&
                usable &&
                !refreshing &&
                (canSelect ? (
                  <Button type="button" onClick={() => select(current.id)}>
                    {t("secrets.source.use")}
                  </Button>
                ) : (
                  <p>{t("secrets.source.finish")}</p>
                ))}
            </div>
            <p className="text-muted-foreground">{t("secrets.source.proof")}</p>
            {current && current.type === kind && template && supportsStoredRotation(template) && usable && !refreshing && <StoredRotation source={current} />}
          </div>
        </>
      )}
    </section>
  );
}

export function RequirementList({
  provider,
  requiredOnly = false,
}: {
  provider: DynamicSecretProviderCatalog["supported_providers"][number] | null | undefined;
  requiredOnly?: boolean;
}) {
  const { t } = useTranslation();
  const requirements = provider?.requirements.filter((requirement) => !requiredOnly || requirement.required) ?? [];
  if (requirements.length === 0) return <p className="text-sm text-muted-foreground">{t("secrets.dynamic.chooseProviderHelp")}</p>;
  return (
    <ul className="space-y-3">
      {requirements.map((requirement) => (
        <li key={requirement.key} className="border-s-2 border-border ps-3 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{requirement.label}</span>
            <span className="rounded-control border border-border bg-muted/50 px-1.5 py-0.5 text-caption text-muted-foreground">
              {requirement.required ? t("secrets.dynamic.requiredLabel") : t("secrets.dynamic.optionalLabel")}
            </span>
            {requirement.kind === "credential_reference" ? (
              <span className="rounded-control border border-border bg-muted/50 px-1.5 py-0.5 text-caption text-muted-foreground">
                {t("secrets.dynamic.referenceOnly")}
              </span>
            ) : null}
          </div>
          <p className="mt-1 text-muted-foreground">{requirement.description}</p>
          <code className="mt-1 block break-all font-mono text-caption text-foreground">{requirement.key}</code>
        </li>
      ))}
    </ul>
  );
}
