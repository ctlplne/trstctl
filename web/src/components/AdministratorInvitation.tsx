import { useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { translateNow as t } from "@/i18n/I18nProvider";
import { csrfHeaders, newIdempotencyKey } from "@/lib/apiTransport";
import { invitationRole, invitationRoles, invitationSummary, roleDescription, roleLabel } from "@/lib/localInvitation";

const formSchema = z.object({
  username: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9._@-]{3,64}$/, t("auth.setup.usernameInvalid")),
  role: invitationRole,
});

export function AdministratorInvitation() {
  const [open, setOpen] = useState(false);
  const [issued, setIssued] = useState<{ summary: string; link: string } | null>(null);
  const [error, setError] = useState("");
  const {
    register,
    handleSubmit,
    control,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    defaultValues: { username: "", role: "viewer" },
  });
  const selected = useWatch({ control, name: "role" });
  const [command, setCommand] = useState(newIdempotencyKey);
  const issue = handleSubmit(async ({ username, role }) => {
    if (isSubmitting || issued) return;
    setError("");
    try {
      const response = await fetch("/auth/local/invitations", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        headers: { "Content-Type": "application/json", "Idempotency-Key": command, ...csrfHeaders("POST") },
        body: JSON.stringify({ username, role }),
      });
      if (!response.ok) {
        setError(t(response.status === 401 ? "auth.invite.fresh" : response.status === 409 ? "auth.invite.nameTaken" : "auth.invite.issueFailed"));
        return;
      }
      const grant = await response.json();
      if (grant.role !== role || grant.username !== username || !grant.invitation_id || !grant.code) {
        setError(t("auth.invite.mismatch"));
        return;
      }
      const url = new URL("/setup", window.location.origin);
      url.hash = new URLSearchParams({ invite: grant.invitation_id, code: grant.code, user: username }).toString();
      setIssued({ summary: invitationSummary(username, role), link: url.href });
    } catch {
      setError(t("auth.invite.retry"));
    }
  });
  function changed() {
    setCommand(newIdempotencyKey());
    setError("");
  }
  function close() {
    setOpen(false);
    setIssued(null);
    reset();
    changed();
  }
  if (!open)
    return (
      <Button type="button" variant="outline" onClick={() => setOpen(true)}>
        {t("auth.invite.title")}
      </Button>
    );
  return (
    <form onSubmit={issue} className="grid gap-3 rounded-md border p-4" noValidate>
      {issued ? (
        <>
          <p role="status" className="text-body font-medium">
            {issued.summary}
          </p>
          <Field label={t("auth.invite.privateLink")} description={t("auth.invite.share")}>
            {(control) => <Input {...control} value={issued.link} readOnly onFocus={(event) => event.target.select()} />}
          </Field>
        </>
      ) : (
        <>
          <Field label={t("auth.invite.account")} description={t("auth.setup.usernameHelp")} error={errors.username?.message} required>
            {(control) => (
              <Input
                {...control}
                {...register("username", { onChange: changed })}
                required
                minLength={3}
                maxLength={64}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                disabled={isSubmitting}
              />
            )}
          </Field>
          <Field label={t("auth.invite.role")} description={roleDescription(selected)} error={errors.role?.message} required>
            {(control) => (
              <Select {...control} {...register("role", { onChange: changed })} required disabled={isSubmitting}>
                {invitationRoles.map((role) => (
                  <option key={role} value={role}>
                    {roleLabel(role)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <p className="text-sm text-muted-foreground">{t("auth.invite.laterRolesEmail")}</p>
        </>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="flex flex-wrap gap-2">
        {!issued && (
          <Button type="submit" loading={isSubmitting}>
            {t("auth.invite.create")}
          </Button>
        )}
        <Button type="button" variant="outline" disabled={isSubmitting} onClick={close}>
          {t("auth.invite.close")}
        </Button>
      </div>
    </form>
  );
}
