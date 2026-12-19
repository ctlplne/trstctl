import { useRef, useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { api, type Me, type Owner } from "@/lib/api";
import { ApiError, newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";
import { OwnerExpiryCheck } from "./OwnerExpiryCheck";

type Props = { user: Me; directory: ReadonlyMap<string, Owner>; canEdit: boolean };
type Coverage = Awaited<ReturnType<typeof api.expiryCoverage>>;
export function ExpiryCoverage({ user, directory, canEdit }: Props) {
  const { t } = useTranslation();
  const { tenant_id, subject } = user;
  const check = useApiQuery(["expiry-coverage", tenant_id, subject], ({ signal }) => api.expiryCoverage({ signal }), { retry: false, gcTime: 0 });
  const saved = check.data;
  const id = saved?.responder_id;
  const current = id ? directory.get(id) : undefined;
  const valid = saved && typeof id === "string" && typeof saved.revision === "string" && (!id || !!saved.revision) && !check.error;
  return (
    <section aria-label={t("owners.cover.title")} className="grid gap-2 rounded-panel border border-border p-4 text-sm">
      <h2 className="font-semibold">{t("owners.cover.title")}</h2>
      <p className="text-muted-foreground">{t("owners.cover.help")}</p>
      {check.fetching ? (
        <p role="status">{t("owners.expiry.pending")}</p>
      ) : !valid ? (
        <>
          <p role="alert">{t("owners.cover.unknown")}</p>
          <Button type="button" variant="outline" className="w-fit" onClick={check.refetch}>
            {t("owners.cover.refresh")}
          </Button>
        </>
      ) : (
        <>
          <p role="status">{current ? t("owners.cover.current", { name: current.name }) : id ? t("owners.cover.missing") : t("owners.cover.empty")}</p>
          {canEdit && hasPermission(user, "notifications:write") && (
            <Review key={saved.revision} user={user} directory={directory} saved={saved} refresh={check.refetch} />
          )}
        </>
      )}
    </section>
  );
}

function Review({ user, directory, saved, refresh }: { user: Me; directory: ReadonlyMap<string, Owner>; saved: Coverage; refresh: () => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [failure, setFailure] = useState<string>();
  const retry = useRef<{ id: string; key: string } | null>(null);
  const schema = z.object({ id: z.string().trim().min(1, t("owners.cover.choose")) });
  const {
    register,
    control,
    handleSubmit,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<{ id: string }>({ resolver: zodResolver(schema), defaultValues: { id: "" } });
  const id = useWatch({ control, name: "id" });
  const candidates = Array.from(directory.values()).filter(
    (o) => o.tenant_id === user.tenant_id && o.kind === "user" && o.ownership_current && o.email?.trim() && o.escalation_chain?.length,
  );
  const selected = candidates.find((o) => o.id === id);
  const clear = id === "clear" && !!saved.responder_id;
  const save = async ({ id: choice }: { id: string }) => {
    if (choice !== id || (!clear && !selected) || choice === saved.responder_id || isSubmitting) return;
    setFailure(undefined);
    if (retry.current?.id !== choice) retry.current = { id: choice, key: newIdempotencyKey() };
    try {
      const result = await api.changeExpiryCoverage(
        { action: clear ? "clear" : "assign", responder_id: clear ? "" : choice, previous_revision: saved.revision },
        retry.current.key,
        { tenant_id: user.tenant_id, subject: user.subject },
      );
      if (result?.responder_id !== (clear ? "" : choice) || !result.revision) {
        setFailure(t("owners.cover.uncertain"));
        return;
      }
      reset();
      setOpen(false);
      refresh();
    } catch (e) {
      setFailure(e instanceof ApiError ? e.message : t("owners.cover.uncertain"));
    }
  };
  if (!open)
    return (
      <Button type="button" className="w-fit" variant="outline" onClick={() => setOpen(true)}>
        {t("owners.cover.review")}
      </Button>
    );
  return (
    <form onSubmit={(event) => void handleSubmit(save)(event)}>
      <fieldset disabled={isSubmitting} className="grid min-w-0 gap-3">
        <Field controlId="expiry-coverage" label={t("owners.cover.person")} error={errors.id?.message} required>
          {(field) => (
            <Select {...field} {...register("id", { onChange: () => setFailure(undefined) })} required>
              <option value="">{t("owners.cover.choose")}</option>
              {candidates.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name} · {o.email}
                </option>
              ))}
              {saved.responder_id && <option value="clear">{t("owners.cover.clear")}</option>}
            </Select>
          )}
        </Field>
        <p className="text-muted-foreground">{t("owners.cover.pair")}</p>
        {selected && <OwnerExpiryCheck key={selected.id} owner={selected} />}
        {clear && <p className="text-risk-critical">{t("owners.cover.warning")}</p>}
        {failure && (
          <p role="alert" className="text-risk-critical">
            {failure}
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={!clear && (!selected || selected.id === saved.responder_id)}>
            {t(clear ? "owners.cover.clear" : "owners.cover.save")}
          </Button>
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              reset();
              setFailure(undefined);
              setOpen(false);
            }}
          >
            {t("source.cancel.19766ed6cc")}
          </Button>
          <Button type="button" variant="outline" onClick={refresh}>
            {t("owners.cover.refresh")}
          </Button>
        </div>
      </fieldset>
    </form>
  );
}
