import { useLayoutEffect, useRef, useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useAuth } from "@/auth/AuthProvider";
import { Dialog } from "@/components/Dialog";
import { useToast } from "@/components/ToastProvider";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Owner } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useQueryClient } from "@/lib/query";

const ownerKinds = ["user", "team", "workload", "service", "vendor"] as const;

type Props = {
  owner?: Owner;
  kind: Owner["kind"];
  close: () => void;
  review: (id: string) => void;
};

export function OwnerEditor({ owner, kind, close, review }: Props) {
  const { t } = useTranslation();
  const { toast } = useToast();
  const { user } = useAuth();
  const client = useQueryClient();
  const [reviewer] = useState(() => user && { tenant_id: user.tenant_id, subject: user.subject });
  const sameReviewer = !!reviewer && user?.tenant_id === reviewer.tenant_id && user?.subject === reviewer.subject;
  const active = useRef(false);
  useLayoutEffect(() => {
    active.current = sameReviewer;
    if (!sameReviewer) close();
    return () => {
      active.current = false;
    };
  }, [close, sameReviewer]);
  const [unconfirmed, setUnconfirmed] = useState<Owner | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const retry = useRef<{ body: string; key: string } | null>(null);
  const submitting = useRef(false);
  const schema = z
    .object({
      kind: z.enum(ownerKinds),
      name: z.string().trim().min(1, t("owners.form.nameRequired")),
      email: z.string().trim().email(t("owners.form.emailInvalid")).or(z.literal("")),
      application_id: z.string().trim(),
      environment: z.string().trim(),
      service: z.string().trim(),
      business_unit: z.string().trim(),
      escalation: z.string(),
      attest: z.boolean(),
    })
    .superRefine((fields, ctx) => {
      if (!fields.attest || owner) return;
      if (!fields.application_id) ctx.addIssue({ code: "custom", path: ["application_id"], message: t("owners.form.applicationRequired") });
      if (!fields.environment) ctx.addIssue({ code: "custom", path: ["environment"], message: t("owners.form.environmentRequired") });
    });
  type Values = z.infer<typeof schema>;
  const {
    register,
    control,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: {
      name: owner?.name ?? "",
      kind,
      email: owner?.email ?? "",
      application_id: owner?.application_id ?? "",
      service: owner?.service ?? "",
      business_unit: owner?.business_unit ?? "",
      environment: owner?.environment ?? "",
      escalation: owner?.escalation_chain?.join("\n") ?? "",
      attest: !owner,
    },
  });
  const attest = useWatch({ control, name: "attest" });

  function remember(saved: Owner) {
    client.setQueryData<Owner[]>(["owners"], (current) =>
      current?.some((item) => item.id === saved.id) ? current.map((item) => (item.id === saved.id ? saved : item)) : [...(current ?? []), saved],
    );
    void client.invalidateQueries({ queryKey: ["owners"] });
    void client.invalidateQueries({ queryKey: ["ownership-attribution"] });
    void client.invalidateQueries({ queryKey: ["unowned-identities"] });
  }

  async function submit(values: Values) {
    if (!active.current || !reviewer || submitting.current || unconfirmed) return;
    submitting.current = true;
    setFailure(null);
    const input = {
      edit_revision: owner?.edit_revision,
      name: values.name,
      kind: values.kind,
      email: values.email || undefined,
      application_id: values.application_id || undefined,
      service: values.service || undefined,
      business_unit: values.business_unit || undefined,
      environment: values.environment || undefined,
      escalation_chain: values.escalation
        .split("\n")
        .map((line) => line.trim())
        .filter(Boolean),
    };
    const body = JSON.stringify(input);
    if (retry.current?.body !== body) retry.current = { body, key: newIdempotencyKey() };
    try {
      const saved = owner ? await api.updateOwner(owner.id, input, retry.current.key, reviewer) : await api.createOwner(input, retry.current.key, reviewer);
      if (!active.current) return;
      if (!saved.id || saved.tenant_id !== reviewer.tenant_id || (owner && saved.id !== owner.id)) throw new Error(t("owners.form.noReceipt"));
      let current = saved;
      if (!owner && values.attest) {
        // Creation is already durable. A missing second receipt must never
        // turn this dialog back into a create action.
        try {
          if (!saved.ownership_complete) throw new Error(t("owners.readiness.incomplete"));
          const verified = await api.attestOwner(saved.id, newIdempotencyKey(), reviewer);
          if (!active.current) return;
          if (verified.id !== saved.id || verified.tenant_id !== reviewer.tenant_id || !verified.ownership_attested || !verified.ownership_current)
            throw new Error(t("owners.readiness.attestFailed"));
          current = verified;
        } catch {
          if (!active.current) return;
          remember(saved);
          setUnconfirmed(saved);
          return;
        }
      }
      remember(current);
      toast({ kind: "success", title: owner ? t("parity.ownerUpdated_07b92f") : t("owners.readiness.created"), description: current.name });
      close();
    } catch (err) {
      if (active.current) setFailure(err instanceof Error ? err.message : t("owners.form.noReceipt"));
    } finally {
      submitting.current = false;
    }
  }
  return (
    <Dialog
      open
      onClose={() => {
        if (!isSubmitting) close();
      }}
      titleId="owner-edit-title"
      panelAnimation="none"
      panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(92vw,30rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
    >
      {unconfirmed ? (
        <div className="grid gap-4">
          <div role="alert" className="grid gap-2">
            <h2 id="owner-edit-title" className="text-title font-semibold">
              {t("owners.form.partial")}
            </h2>
            <p className="text-body break-words">{t("owners.form.reviewHint", { name: unconfirmed.name, id: unconfirmed.id })}</p>
          </div>
          <Button
            type="button"
            ref={(button) => {
              button?.focus();
            }}
            onClick={() => review(unconfirmed.id)}
          >
            {t("owners.form.review")}
          </Button>
        </div>
      ) : (
        <form className="grid gap-4" noValidate onSubmit={(event) => void handleSubmit(submit)(event)}>
          <h2 id="owner-edit-title" className="text-title font-semibold">
            {owner ? t("owners.readiness.editTitle", { name: owner.name }) : t("owners.readiness.add")}
          </h2>
          {!owner && <p className="text-sm text-muted-foreground">{t("owners.design.assignHelp")}</p>}
          <fieldset disabled={isSubmitting} className="grid min-w-0 gap-4">
            <Field controlId="owner-edit-name" label={t("source.name.dcd1d5223f")} required error={errors.name?.message}>
              {(field) => <Input {...field} {...register("name")} required />}
            </Field>
            <Field controlId="owner-edit-kind" label={t("source.owner.kind.eb9923cec7")}>
              {(field) => (
                <Select {...field} {...register("kind")}>
                  {ownerKinds.map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field controlId="owner-edit-email" label={t("parity.emailOptional_5c10b5")} error={errors.email?.message}>
              {(field) => <Input {...field} type="email" {...register("email")} />}
            </Field>
            {!owner && (
              <div className="rounded-control border border-border bg-muted/30 p-3 text-sm">
                <label className="flex items-start gap-3 font-medium" htmlFor="owner-edit-attest">
                  <input id="owner-edit-attest" className="mt-1 size-4" type="checkbox" aria-describedby="owner-edit-attest-help" {...register("attest")} />
                  <span>{t("owners.readiness.attestOnCreate")}</span>
                </label>
                <p id="owner-edit-attest-help" className="mt-1 pl-7 text-muted-foreground">
                  {attest ? t("owners.readiness.attestOnCreateHelp") : t("owners.form.deferred")}
                </p>
              </div>
            )}
            <Field
              controlId="owner-edit-application"
              label={t("owners.readiness.applicationID")}
              required={attest}
              error={attest ? errors.application_id?.message : undefined}
            >
              {(field) => <Input {...field} {...register("application_id")} required={attest} placeholder={t("owners.readiness.applicationPlaceholder")} />}
            </Field>
            <Field
              controlId="owner-edit-environment"
              label={t("owners.readiness.environment")}
              required={attest}
              error={attest ? errors.environment?.message : undefined}
            >
              {(field) => <Input {...field} {...register("environment")} required={attest} placeholder={t("owners.readiness.environmentPlaceholder")} />}
            </Field>
            <Field controlId="owner-edit-service" label={t("owners.readiness.service")}>
              {(field) => <Input {...field} {...register("service")} />}
            </Field>
            <Field controlId="owner-edit-business-unit" label={t("owners.readiness.businessUnit")}>
              {(field) => <Input {...field} {...register("business_unit")} />}
            </Field>
            <Field controlId="owner-edit-escalation" label={t("owners.readiness.escalation")}>
              {(field) => <Textarea {...field} {...register("escalation")} className="min-h-24 font-mono text-sm" />}
            </Field>
          </fieldset>
          {failure && (
            <p role="alert" className="text-body font-medium text-risk-critical">
              {failure}
            </p>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            <Button type="button" variant="ghost" onClick={close} disabled={isSubmitting}>
              {t("source.cancel.19766ed6cc")}
            </Button>
            <Button type="submit" disabled={isSubmitting}>
              {owner ? t("parity.saveOwner_b67638") : t("owners.readiness.create")}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}
