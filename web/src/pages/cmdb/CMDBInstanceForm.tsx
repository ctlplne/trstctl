// SPDX-License-Identifier: BUSL-1.1

import { useMemo, useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { StepShell } from "@/components/wizard/StepShell";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { useApiQuery } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { cmdbSyncApi, type CmdbSyncField, type CmdbSyncInstance, type CmdbSyncSettings } from "@/lib/cmdbSyncApi";

const certificateColumns = [
  "name",
  "fingerprint",
  "fingerprint_algorithm",
  "serial_number",
  "subject_common_name",
  "subject_distinguished_name",
  "issuer_distinguished_name",
  "valid_from",
  "valid_to",
  "signature_algorithm",
  "key_size",
  "state",
  "discovery_source",
];
const valueNames = [...certificateColumns, "deployment_location"];
const words = (text: string) => Array.from(new Set(text.split(/[\s,]+/).filter(Boolean)));
const tableName = /^[a-z][a-z0-9_]{0,79}$/;
// Unicode mode keeps valid pairs together; Cs catches only unpaired UTF-16 halves.
const invalidCredentialCharacters = /[\p{Cc}\p{Cs}]/u;
export const invalidCredentialText = (value: string) => invalidCredentialCharacters.test(value);

function defaultFields(protectedColumns: string[]): CmdbSyncField[] {
  const customer = new Set(protectedColumns);
  return Array.from(new Set([...certificateColumns, ...customer]), (column) =>
    customer.has(column) ? { column, ownership: "customer" as const } : { column, value: column, ownership: "trstctl" as const },
  );
}

function initialFields(fields?: CmdbSyncField[]) {
  const customer = fields?.filter((field) => field.ownership === "customer").map((field) => field.column) ?? [];
  const equivalent = (values: CmdbSyncField[]) =>
    values
      .map((field) => `${field.column}:${field.value ?? ""}:${field.ownership}`)
      .sort()
      .join("|");
  return { custom: customer.join(", "), mapping: fields && equivalent(fields) !== equivalent(defaultFields(customer)) ? JSON.stringify(fields, null, 2) : "" };
}

export function CMDBInstanceForm({
  instance,
  onSaved,
  onCancel,
}: {
  instance?: CmdbSyncInstance;
  onSaved: (value: CmdbSyncInstance) => void;
  onCancel?: () => void;
}) {
  const { t } = useTranslation();
  const [step, setStep] = useState(0);
  const mayReadOwners = useCan("owners:read");
  const [failure, setFailure] = useState<string | null>(null);
  const [credentialEntryError, setCredentialEntryError] = useState(false);
  const original = instance?.settings;
  const schema = useMemo(
    () =>
      z
        .object({
          name: z.string().trim().min(1).max(100),
          url: z.string().trim().url(),
          source: z.string().trim().min(1).max(100),
          auth: z.enum(["basic", "api_key", "bearer"]),
          username: z.string().trim(),
          credential: z.string(),
          api: z.enum(["cmdb_instance", "table"]),
          class: z.string().regex(tableName),
          mode: z.enum(["update", "link"]),
          relation: z.string().trim(),
          suffixes: z.string().trim(),
          ownerIDs: z.string().trim(),
          issuer: z.string().trim(),
          imported: z.boolean(),
          custom: z.string().trim(),
          mapping: z.string().trim(),
          ca: z.string().trim(),
          networks: z.string().trim(),
          minutes: z.string().refine((value) => /^\d+$/.test(value) && +value >= 5 && +value <= 1440, t("cmdbSync.form.minutesError")),
          rate: z.string().refine((value) => /^\d+$/.test(value) && +value >= 1 && +value <= 600, t("cmdbSync.form.rateError")),
        })
        .superRefine((value, ctx) => {
          const issue = (field: keyof typeof value, key: MessageKey) => ctx.addIssue({ code: "custom", path: [field], message: t(key) });
          try {
            const url = new URL(value.url);
            if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash)
              issue("url", "cmdbSync.form.urlError");
          } catch {
            issue("url", "cmdbSync.form.urlError");
          }
          if (value.auth === "basic" && (!value.username || value.username.includes(":"))) issue("username", "cmdbSync.form.userError");
          const changed =
            !original ||
            value.url.replace(/\/$/, "") !== original.url.replace(/\/$/, "") ||
            value.auth !== original.auth ||
            value.username !== (original.username ?? "") ||
            value.ca !== (original.ca_pem ?? "").trim() ||
            words(value.networks).join(",") !== (original.private_egress_cidrs ?? []).join(",");
          if (changed && !value.credential) issue("credential", "cmdbSync.form.credentialRequired");
          if (invalidCredentialText(value.credential)) issue("credential", "cmdbSync.form.credentialError");
          if (value.api === "cmdb_instance" && !value.class.startsWith("cmdb_")) issue("class", "cmdbSync.form.classError");
          if (value.relation && (!/^[0-9a-f]{32}$/.test(value.relation) || value.mode !== "link" || value.api !== "cmdb_instance"))
            issue("relation", "cmdbSync.form.relationError");
          if (words(value.ownerIDs).some((id) => !z.uuid().safeParse(id).success)) issue("ownerIDs", "cmdbSync.form.ownerError");
          if (words(value.custom).some((column) => !tableName.test(column) || column.startsWith("sys_") || column === "correlation_id"))
            issue("custom", "cmdbSync.form.mappingError");
          if (value.mapping) {
            try {
              const fields = JSON.parse(value.mapping) as CmdbSyncField[];
              if (
                !Array.isArray(fields) ||
                fields.length === 0 ||
                fields.length > 60 ||
                new Set(fields.map((field) => field.column)).size !== fields.length ||
                !fields.some((field) => field.ownership === "trstctl") ||
                fields.some(
                  (field) =>
                    !field ||
                    !tableName.test(field.column) ||
                    field.column.startsWith("sys_") ||
                    field.column === "correlation_id" ||
                    !["trstctl", "customer", "nobody"].includes(field.ownership) ||
                    (field.ownership === "trstctl" && !valueNames.includes(field.value ?? "")),
                )
              )
                issue("mapping", "cmdbSync.form.mappingError");
            } catch {
              issue("mapping", "cmdbSync.form.mappingError");
            }
          }
        }),
    [original, t],
  );
  type Values = z.infer<typeof schema>;
  const {
    register,
    control,
    trigger,
    handleSubmit,
    resetField,
    setValue,
    formState: { errors, isSubmitting },
  } = useForm<Values>({
    resolver: zodResolver(schema),
    mode: "onTouched",
    defaultValues: {
      name: original?.name ?? "",
      url: original?.url ?? "",
      source: original?.source ?? "trstctl",
      auth: original?.auth ?? "basic",
      username: original?.username ?? "",
      credential: "",
      api: original?.api ?? "cmdb_instance",
      class: original?.class ?? "cmdb_ci_certificate",
      mode: original?.mode ?? "update",
      relation: original?.relation_type ?? "",
      suffixes: original?.scope?.name_suffixes?.join(", ") ?? "",
      ownerIDs: original?.scope?.owner_ids?.join(", ") ?? "",
      issuer: original?.scope?.issuer_contains ?? "",
      imported: original?.scope?.include_imported ?? false,
      ...initialFields(original?.fields),
      ca: original?.ca_pem ?? "",
      networks: original?.private_egress_cidrs?.join(", ") ?? "",
      minutes: String(original?.check_minutes ?? 60),
      rate: String(original?.max_writes_per_minute ?? 60),
    },
  });
  const values = useWatch({ control });
  const textField = (name: keyof Values, label: MessageKey, type = "text", description?: MessageKey) => {
    const field = register(name);
    const rejectInsertion = (text: string, event: { preventDefault(): void }) => {
      if (name === "credential" && invalidCredentialText(text)) {
        event.preventDefault();
        setCredentialEntryError(true);
      }
    };
    return (
      <Field
        label={t(label)}
        description={description ? t(description) : undefined}
        error={name === "credential" && credentialEntryError ? t("cmdbSync.form.credentialError") : errors[name]?.message}
      >
        {(props) => (
          <Input
            {...props}
            {...field}
            type={type}
            autoComplete={type === "password" ? "off" : undefined}
            onPaste={(event) => rejectInsertion(event.clipboardData.getData("text"), event)}
            onDrop={(event) => rejectInsertion(event.dataTransfer.getData("text"), event)}
            onChange={(event) => {
              if (name === "credential" && !invalidCredentialText(event.target.value)) setCredentialEntryError(false);
              void field.onChange(event);
            }}
          />
        )}
      </Field>
    );
  };
  const submit = handleSubmit(async (valid) => {
    setFailure(null);
    const fields = valid.mapping ? (JSON.parse(valid.mapping) as CmdbSyncField[]) : defaultFields(words(valid.custom));
    const body: CmdbSyncSettings & { credential?: string } = {
      name: valid.name,
      url: valid.url.replace(/\/$/, ""),
      source: valid.source,
      auth: valid.auth,
      username: valid.username,
      api: valid.api,
      class: valid.class,
      mode: valid.mode,
      relation_type: valid.relation || undefined,
      scope: { include_imported: valid.imported, owner_ids: words(valid.ownerIDs), issuer_contains: valid.issuer, name_suffixes: words(valid.suffixes) },
      fields,
      ca_pem: valid.ca || undefined,
      private_egress_cidrs: words(valid.networks),
      check_minutes: +valid.minutes,
      max_writes_per_minute: +valid.rate,
      ...(valid.credential ? { credential: valid.credential } : {}),
    };
    try {
      const saved = instance ? await cmdbSyncApi.update(instance.id, body) : await cmdbSyncApi.create({ ...body, credential: valid.credential });
      resetField("credential");
      onSaved(saved);
    } catch (error) {
      setFailure(error instanceof Error ? error.message : String(error));
    }
  });
  const next = async () => {
    if (step === 0 && credentialEntryError) return;
    const keys: (keyof Values)[] =
      step === 0
        ? ["name", "url", "source", "auth", "username", "credential", "ca", "networks"]
        : ["class", "api", "mode", "relation", "suffixes", "ownerIDs", "issuer", "imported", "custom", "mapping", "minutes", "rate"];
    if (await trigger(keys)) setStep(step + 1);
  };
  return (
    <form
      aria-label={instance ? t("cmdbSync.form.edit") : t("cmdbSync.add")}
      onSubmit={(event) => {
        event.preventDefault();
        if (step === 2) void submit(event);
        else void next();
      }}
      className="grid gap-3"
    >
      <StepShell
        currentIndex={step}
        steps={[
          { id: "connection", label: t("cmdbSync.form.connection"), description: t("cmdbSync.form.connectionWhy") },
          { id: "records", label: t("cmdbSync.form.records"), description: t("cmdbSync.form.recordsWhy") },
          { id: "review", label: t("cmdbSync.form.review"), description: t("cmdbSync.review") },
        ]}
        onNext={step < 2 ? () => void next() : undefined}
        onPrevious={step > 0 ? () => setStep(step - 1) : undefined}
      >
        <div className="grid max-w-2xl gap-3">
          {step === 0 ? (
            <>
              {textField("name", "cmdbSync.name")}
              {textField("url", "cmdbSync.address", "url")}
              {textField("source", "cmdbSync.source")}
              <Field label={t("cmdbSync.form.auth")}>
                {(props) => (
                  <Select {...props} {...register("auth")}>
                    <option value="basic">{t("cmdbSync.form.basic")}</option>
                    <option value="api_key">{t("cmdbSync.form.apiKey")}</option>
                    <option value="bearer">{t("cmdbSync.form.bearer")}</option>
                  </Select>
                )}
              </Field>
              {textField("username", "cmdbSync.user")}
              {textField(
                "credential",
                values.auth === "api_key" ? "cmdbSync.form.apiKey" : values.auth === "bearer" ? "cmdbSync.form.bearer" : "cmdbSync.password",
                "password",
                instance ? "cmdbSync.form.credentialEdit" : "cmdbSync.form.credentialHelp",
              )}
              {textField("networks", "cmdbSync.networks")}
              <Field label={t("cmdbSync.authority")} error={errors.ca?.message}>
                {(props) => <Textarea {...props} {...register("ca")} rows={4} />}
              </Field>
            </>
          ) : null}
          {step === 1 ? (
            <>
              <Field label={t("cmdbSync.form.api")} error={errors.api?.message}>
                {(props) => (
                  <Select {...props} {...register("api")}>
                    <option value="cmdb_instance">{t("cmdbSync.form.instanceAPI")}</option>
                    <option value="table">{t("cmdbSync.form.tableAPI")}</option>
                  </Select>
                )}
              </Field>
              {textField("class", "cmdbSync.form.class")}
              <Field label={t("cmdbSync.mode")}>
                {(props) => (
                  <Select {...props} {...register("mode")}>
                    <option value="update">{t("cmdbSync.mode.update")}</option>
                    <option value="link">{t("cmdbSync.mode.link")}</option>
                  </Select>
                )}
              </Field>
              {textField("relation", "cmdbSync.form.relation", "text", "cmdbSync.form.relationHelp")}
              {textField("suffixes", "cmdbSync.suffixes")}
              {textField("issuer", "cmdbSync.form.issuer")}
              {textField("ownerIDs", "cmdbSync.form.owners")}
              {mayReadOwners ? (
                <OwnerChoices add={(id) => setValue("ownerIDs", [...words(values.ownerIDs ?? ""), id].join(", "), { shouldValidate: true })} />
              ) : null}
              <Field label={t("cmdbSync.form.imported")}>{(props) => <Input {...props} {...register("imported")} type="checkbox" />}</Field>
              {textField("custom", "cmdbSync.custom", "text", "cmdbSync.form.customHelp")}
              <Field label={t("cmdbSync.form.mapping")} error={errors.mapping?.message} description={t("cmdbSync.form.mappingHelp")}>
                {(props) => <Textarea {...props} {...register("mapping")} rows={7} />}
              </Field>
              {textField("minutes", "cmdbSync.form.minutes", "number")}
              {textField("rate", "cmdbSync.form.rate", "number")}
            </>
          ) : null}
          {step === 2 ? (
            <>
              <dl className="grid gap-2 text-sm">
                <dt>{t("cmdbSync.name")}</dt>
                <dd>{values.name}</dd>
                <dt>{t("cmdbSync.address")}</dt>
                <dd className="break-all">{values.url}</dd>
                <dt>{t("cmdbSync.form.auth")}</dt>
                <dd>{values.auth}</dd>
                <dt>{t("cmdbSync.user")}</dt>
                <dd>{values.username}</dd>
                <dt>{t("cmdbSync.form.api")}</dt>
                <dd>{values.api}</dd>
                <dt>{t("cmdbSync.form.class")}</dt>
                <dd>{values.class}</dd>
              </dl>
              <details>
                <summary>{t("cmdbSync.form.exact")}</summary>
                <pre className="max-w-full overflow-auto whitespace-pre-wrap text-caption">
                  {JSON.stringify(
                    {
                      source: values.source,
                      mode: values.mode,
                      relation_type: values.relation,
                      scope: {
                        include_imported: values.imported,
                        owner_ids: words(values.ownerIDs ?? ""),
                        issuer_contains: values.issuer,
                        name_suffixes: words(values.suffixes ?? ""),
                      },
                      fields: values.mapping ? JSON.parse(values.mapping) : defaultFields(words(values.custom ?? "")),
                      check_minutes: values.minutes,
                      max_writes_per_minute: values.rate,
                      ca_pem: values.ca,
                      private_egress_cidrs: words(values.networks ?? ""),
                    },
                    null,
                    2,
                  )}
                </pre>
              </details>
              <p className="text-sm">{t("cmdbSync.form.noWrite")}</p>
              <Button type="submit" loading={isSubmitting}>
                {instance ? t("cmdbSync.form.save") : t("cmdbSync.addDo")}
              </Button>
            </>
          ) : null}
        </div>
      </StepShell>
      {failure ? <ErrorState title={t("cmdbSync.failed")}>{failure}</ErrorState> : null}
      {onCancel ? (
        <Button type="button" variant="outline" onClick={onCancel}>
          {t("cmdbSync.form.cancel")}
        </Button>
      ) : null}
    </form>
  );
}

function OwnerChoices({ add }: { add: (id: string) => void }) {
  const { t } = useTranslation();
  const [cursor, setCursor] = useState("");
  const choices = useApiQuery(["cmdb-sync-owner-choices", cursor], () => cmdbSyncApi.ownerChoices(cursor), { retry: false });
  return (
    <div className="grid gap-2">
      <Field label={t("cmdbSync.form.ownerChoice")} error={choices.error}>
        {(props) => (
          <Select
            {...props}
            value=""
            onChange={(event) => {
              if (event.target.value) add(event.target.value);
            }}
          >
            <option value="">{t("cmdbSync.form.ownerChoose")}</option>
            {choices.data?.items.map((owner) => (
              <option key={owner.id} value={owner.id}>
                {owner.name}
              </option>
            ))}
          </Select>
        )}
      </Field>
      {choices.data?.next_cursor ? (
        <Button type="button" variant="outline" onClick={() => setCursor(choices.data?.next_cursor ?? "")}>
          {t("cmdbSync.more")}
        </Button>
      ) : null}
    </div>
  );
}
