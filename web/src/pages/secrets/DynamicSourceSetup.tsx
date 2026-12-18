import { useEffect, useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { DynamicSecretProviderCatalog } from "@/lib/api";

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
function postgresExample(tenantID: string, id: string) {
  return JSON.stringify(
    {
      secret_integrations: {
        dynamic_providers: [
          {
            tenant_id: tenantID,
            id,
            type: "postgresql",
            admin_dsn_ref: "file:/REPLACE/postgres-dsn",
            tls_ca_ref: "file:/REPLACE/root.crt",
            database: "REPLACE_DATABASE",
            schema: "REPLACE_SCHEMA",
            allowed_roles: ["reader"],
            max_ttl: "15m",
          },
        ],
      },
    },
    null,
    2,
  );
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
  const example =
    recipe?.type === "postgresql" && user?.tenant_id && !current && staticConfig && /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$/.test(id)
      ? postgresExample(user.tenant_id, id)
      : null;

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
              {recipe.type === "postgresql" && !current && <p>{t("secrets.source.postgres")}</p>}
              {example && (
                <Field label={t("secrets.source.example")}>
                  {(control) => <Textarea {...control} readOnly spellCheck={false} rows={14} className="font-mono text-caption" value={example} />}
                </Field>
              )}
              {recipe.type === "postgresql" && !current && staticConfig && !example && user?.tenant_id && <p>{t("secrets.source.exampleHelp")}</p>}
              <details open={kind !== "postgresql"}>
                <summary className="mb-2 cursor-pointer font-medium text-primary">{t("secrets.source.fields")}</summary>
                <RequirementList provider={recipe} />
              </details>
            </div>
          )}
          {staticConfig && !current && (
            <div className="space-y-2">
              <h3 className="font-semibold">{t("secrets.source.validate")}</h3>
              <p>{t("secrets.source.apply")}</p>
              <p>{t("secrets.source.restart")}</p>
            </div>
          )}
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
