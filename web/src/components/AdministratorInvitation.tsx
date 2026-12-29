import { useEffect, useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { ReauthenticationNotice } from "@/components/ReauthenticationNotice";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { SecretValue } from "@/components/SecretValue";
import { translateNow as t } from "@/i18n/I18nProvider";
import { api, type Role } from "@/lib/api";
import { apiErrorMessage, csrfHeaders, newIdempotencyKey } from "@/lib/apiTransport";
import { invitationRoles, invitationSummary, roleDescription, roleLabel } from "@/lib/localInvitation";

const formSchema = z.object({
  username: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9._@-]{3,64}$/, t("auth.setup.usernameInvalid")),
  role: z.string().min(1),
  email: z
    .string()
    .trim()
    .max(320)
    .refine((value) => value === "" || z.email().safeParse(value).success, t("auth.invite.emailInvalid")),
  reason: z.string().trim().max(500),
});

/** The invitation form. Alone it shows a button that opens it; given `open` it is opened and closed by its owner,
 * who learns through `onIssued` that a link is on the screen that is shown only once. */
export function AdministratorInvitation({ open: controlledOpen, onClose, onIssued }: { open?: boolean; onClose?: () => void; onIssued?: () => void }) {
  const [ownOpen, setOpen] = useState(false);
  const controlled = controlledOpen !== undefined;
  const open = controlled ? controlledOpen : ownOpen;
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
    defaultValues: { username: "", role: "viewer", email: "", reason: "" },
  });
  const selected = useWatch({ control, name: "role" });
  // The workspace's own roles. Without them the built-in ones still work.
  const [ownRoles, setOwnRoles] = useState<Role[]>([]);
  useEffect(() => {
    if (!open) return;
    let current = true;
    api.accessRoles().then(
      (list) => current && setOwnRoles(list.items.filter((role) => role.custom)),
      () => current && setOwnRoles([]),
    );
    return () => {
      current = false;
    };
  }, [open]);
  // The server asks for a sign-in within the last 15 minutes. The person signs in
  // in another window, so what they typed here stays.
  const [needsSignIn, setNeedsSignIn] = useState(false);
  const [command, setCommand] = useState(newIdempotencyKey);
  const issue = handleSubmit(async ({ username, role, email, reason }) => {
    if (isSubmitting || issued) return;
    setError("");
    setNeedsSignIn(false);
    try {
      const response = await fetch("/auth/local/invitations", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        headers: { "Content-Type": "application/json", "Idempotency-Key": command, ...csrfHeaders("POST") },
        body: JSON.stringify({ username, role, ...(email ? { email } : {}), ...(reason ? { reason } : {}) }),
      });
      if (!response.ok) {
        if (response.status === 401) setNeedsSignIn(true);
        else {
          // A role that decides or administers can wait for a second person; the server says so.
          const body = await response.text?.();
          if (body?.includes("dual control") || body?.includes("say why")) setError(apiErrorMessage(response.status, body));
          else setError(t(response.status === 409 ? "auth.invite.nameTaken" : "auth.invite.issueFailed"));
        }
        return;
      }
      const grant = await response.json();
      if (grant.role !== role || grant.username !== username || (grant.email ?? "") !== email || !grant.invitation_id || !grant.code) {
        setError(t("auth.invite.mismatch"));
        return;
      }
      const url = new URL("/setup", window.location.origin);
      url.hash = new URLSearchParams({
        invite: grant.invitation_id,
        code: grant.code,
        user: username,
        ...(email ? { email } : {}),
        ...(grant.organization ? { org: grant.organization } : {}),
      }).toString();
      setIssued({ summary: invitationSummary(username, role), link: url.href });
      onIssued?.();
    } catch {
      setError(t("auth.invite.retry"));
    }
  });
  function changed() {
    setCommand(newIdempotencyKey());
    setError("");
    setNeedsSignIn(false);
  }
  function close() {
    setOpen(false);
    onClose?.();
    setIssued(null);
    reset();
    changed();
  }
  if (!open && controlled) return null;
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
            {() => <SecretValue value={issued.link} label={t("auth.invite.privateLink")} />}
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
          <Field
            label={t("auth.invite.role")}
            description={roleDescription({ ...ownRoles.find((role) => role.name === selected), role: selected })}
            error={errors.role?.message}
            required
          >
            {(control) => (
              <Select {...control} {...register("role", { onChange: changed })} required disabled={isSubmitting}>
                <optgroup label={t("auth.invite.builtInRoles")}>
                  {invitationRoles.map((role) => (
                    <option key={role} value={role}>
                      {roleLabel(role)}
                    </option>
                  ))}
                </optgroup>
                {ownRoles.length > 0 && (
                  <optgroup label={t("auth.invite.ownRoles")}>
                    {ownRoles.map((role) => (
                      <option key={role.name} value={role.name}>
                        {role.name}
                      </option>
                    ))}
                  </optgroup>
                )}
              </Select>
            )}
          </Field>
          <Field label={t("auth.invite.email")} description={t("auth.invite.emailHelp")} error={errors.email?.message}>
            {(control) => (
              <Input {...control} {...register("email", { onChange: changed })} type="email" maxLength={320} autoComplete="off" disabled={isSubmitting} />
            )}
          </Field>
          <Field label={t("governance.role.reason")}>
            {(control) => <Input {...control} {...register("reason", { onChange: changed })} maxLength={500} disabled={isSubmitting} />}
          </Field>
        </>
      )}
      {error && <p role="alert">{error}</p>}
      {needsSignIn && <ReauthenticationNotice maxAgeSeconds={900} onSignedIn={() => void issue()} />}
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
