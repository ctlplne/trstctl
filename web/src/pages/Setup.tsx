import { useEffect, useState } from "react";
import { withOrganization } from "@/lib/organizationSignIn";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Link } from "react-router-dom";
import { Eyebrow } from "@/components/typography";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { BrandMark } from "@/components/BrandMark";
import { ErrorState } from "@/components/StatePrimitives";
import { invitationOffer, invitationSummary, roleDescription, type InvitationOffer } from "@/lib/localInvitation";
import { bootstrapApi } from "@/lib/bootstrapApi";
import { translateNow } from "@/i18n/I18nProvider";

/** codeFromFragment reads the one-time setup code from the URL fragment
 * (#code=...). A fragment is never sent to the server, so the code does not
 * reach access logs or a Referer header; it is only ever POSTed in the body. */
export function codeFromFragment(hash: string): string {
  const fragment = hash.startsWith("#") ? hash.slice(1) : hash;
  for (const part of fragment.split("&")) {
    const [key, ...rest] = part.split("=");
    if (key === "code") {
      try {
        return decodeURIComponent(rest.join("="));
      } catch {
        return "";
      }
    }
  }
  return "";
}

/** resetFromFragment reads a passphrase-reset link's fragment
 * (#reset=CODE&user=NAME), issued on the host by
 * `trstctl admin local-signin reset`. Like the setup code it stays in the
 * fragment, so it never reaches a server log or a Referer header. */
export function resetFromFragment(hash: string): { code: string; user: string } {
  const fragment = hash.startsWith("#") ? hash.slice(1) : hash;
  const out = { code: "", user: "" };
  for (const part of fragment.split("&")) {
    const [key, ...rest] = part.split("=");
    if (key !== "reset" && key !== "user") continue;
    try {
      const value = decodeURIComponent(rest.join("="));
      if (key === "reset") out.code = value;
      else out.user = value;
    } catch {
      /* an unreadable value is treated as absent */
    }
  }
  return out;
}

/** newIdempotencyKey is random and works on a plain-HTTP origin, where
 * crypto.randomUUID is unavailable (it needs a secure context). */
function newIdempotencyKey(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return "claim-" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const USERNAME = /^[A-Za-z0-9._@-]{3,64}$/;

/** Setup is the "Claim this install" screen: the first administrator proves
 * control of the server with the setup link and chooses a passphrase. Nothing
 * secret is kept in browser storage, the URL or the query string. */
export function Setup() {
  const [resetLink] = useState(() => resetFromFragment(window.location.hash));
  const [invitation] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get("invite"));
  const [contactEmail] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get("email"));
  // A link that a provider made names the organization of the new administrator.
  const [organization] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get("org") ?? "");
  const isInvite = invitation !== null;
  const [assigned, setAssigned] = useState<InvitationOffer | null>(null);
  const [previewError, setPreviewError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const inviteAdmin = assigned?.role === "admin";
  const isReset = !isInvite && resetLink.code !== "";
  const mode = isInvite ? "invite" : isReset ? "reset" : "claim";
  const screen = {
    invite: {
      titleKey: inviteAdmin ? "auth.invite.acceptTitle" : "auth.invite.newTitle",
      body: inviteAdmin ? "auth.invite.acceptBody" : "auth.invite.newBody",
      action: inviteAdmin ? "auth.invite.accept" : "auth.invite.newAction",
      url: "/auth/local/invitations/accept",
    },
    reset: { titleKey: "auth.setup.resetTitle", body: "auth.setup.resetBody", action: "auth.setup.resetAction", url: "/auth/local/reset" },
    claim: { titleKey: "auth.setup.title", body: "auth.setup.body", action: "auth.setup.action", url: "/setup/claim" },
  } as const;
  const [initialCode] = useState(() => (isReset ? resetLink.code : codeFromFragment(window.location.hash)));
  // After a failed submit the code field is shown, so the person can retype or
  // correct it: the fragment is already gone from the address bar.
  const [codeFailed, setCodeFailed] = useState(false);
  // One Idempotency-Key per opened form, so a retry after a lost response is
  // recognized by the server instead of repeating the claim.
  const [idempotencyKey] = useState(newIdempotencyKey);

  useEffect(() => {
    // Take the code out of the address bar and the history entry as soon as it
    // is in memory.
    if (window.location.hash) window.history.replaceState(null, "", window.location.pathname);
  }, []);

  // A URL carries the invitation reference only. Always ask the issuing
  // installation which role it granted before requesting a passphrase.
  useEffect(() => {
    if (invitation === null) return;
    const controller = new AbortController();
    async function preview() {
      try {
        const response = await fetch("/auth/local/invitations/preview", {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          referrerPolicy: "no-referrer",
          signal: controller.signal,
          headers: { "Content-Type": "application/json", "Idempotency-Key": newIdempotencyKey() },
          body: JSON.stringify({
            invitation_id: invitation,
            username: resetLink.user,
            code: initialCode,
            ...(contactEmail ? { email: contactEmail } : {}),
            ...(organization ? { organization } : {}),
          }),
        });
        if (controller.signal.aborted) return;
        if (!response.ok) {
          setPreviewError(
            translateNow(response.status === 401 ? "auth.invite.rejected" : response.status === 429 ? "auth.setup.rateLimited" : "auth.setup.unavailable"),
          );
          return;
        }
        const parsed = invitationOffer.safeParse(await response.json());
        if (controller.signal.aborted) return;
        if (parsed.success) setAssigned(parsed.data);
        else setPreviewError(translateNow("auth.invite.rejected"));
      } catch {
        if (!controller.signal.aborted) setPreviewError(translateNow("auth.setup.unavailable"));
      }
    }
    void preview();
    return () => controller.abort();
  }, [invitation, initialCode, resetLink.user, contactEmail, organization, attempt]);

  const schema = z
    .object({
      code: z.string().trim().min(1, translateNow("auth.setup.codeRequired")),
      username: z.string().trim().regex(USERNAME, translateNow("auth.setup.usernameInvalid")),
      // Passphrase whitespace belongs to the credential; never trim it.
      passphrase: z.string().refine((value) => Array.from(value).length >= 12, translateNow("auth.setup.passphraseShort")),
      confirm: z.string(),
      email: z.union([z.literal(""), z.string().trim().email(translateNow("auth.setup.emailInvalid"))]),
    })
    .refine((values) => values.passphrase === values.confirm, { message: translateNow("auth.setup.confirmMismatch"), path: ["confirm"] })
    .refine((values) => values.passphrase.toLowerCase() !== values.username.toLowerCase(), {
      message: translateNow("auth.setup.passphraseIsName"),
      path: ["passphrase"],
    });
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { code: initialCode, username: resetLink.user, passphrase: "", confirm: "", email: "" },
  });
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [alreadyDone, setAlreadyDone] = useState(false);
  const [resetDone, setResetDone] = useState(false);

  const submit = handleSubmit(async (values) => {
    setSubmitError(null);
    let claimed = false;
    let lastStatus = 0;
    let finished = false;
    try {
      const response = await fetch(screen[mode].url, {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        headers: { "Content-Type": "application/json", Accept: "application/json", "Idempotency-Key": idempotencyKey },
        body: JSON.stringify({
          ...(isInvite ? { invitation_id: invitation, ...(contactEmail ? { email: contactEmail } : {}), ...(organization ? { organization } : {}) } : {}),
          code: values.code,
          username: values.username,
          passphrase: values.passphrase,
          ...(mode === "claim" && values.email ? { email: values.email } : {}),
        }),
      });
      lastStatus = response.status;
      if (response.ok && (isReset || isInvite)) {
        setResetDone(true);
        finished = true;
        return;
      }
      if (response.ok) {
        const body = (await response.json().catch(() => null)) as { status?: string } | null;
        if (body?.status === "already_set_up") {
          setAlreadyDone(true);
          finished = true;
          return;
        }
        await bootstrapApi.me();
        claimed = true;
      } else if (response.status === 422) {
        const problem = (await response.json().catch(() => null)) as { detail?: string } | null;
        setSubmitError(problem?.detail ?? translateNow("auth.setup.unavailable"));
      } else {
        setSubmitError(
          translateNow(
            response.status === 401
              ? isInvite
                ? "auth.invite.rejected"
                : "auth.setup.rejected"
              : response.status === 429
                ? "auth.setup.rateLimited"
                : response.status === 409
                  ? "auth.setup.nameTaken"
                  : "auth.setup.unavailable",
          ),
        );
      }
    } catch {
      setSubmitError(translateNow("auth.setup.unavailable"));
    } finally {
      // Drop the secrets from the form state whatever happened. The code field is
      // shown again after a failure; a code the server did not accept is cleared,
      // one that failed for another reason is kept so a retry needs no retyping.
      const keepCode = !claimed && !finished && lastStatus !== 401 && (isInvite || lastStatus !== 0) ? values.code : "";
      if (isInvite && lastStatus === 401) {
        setAssigned(null);
        setPreviewError(translateNow("auth.invite.rejected"));
      }
      if (!claimed && !finished) setCodeFailed(true);
      reset({ code: keepCode, username: values.username, passphrase: "", confirm: "", email: values.email });
      values.code = "";
      values.passphrase = "";
      values.confirm = "";
    }
    // Reload so every session-bound provider boots from the new session, and
    // land in the setup wizard.
    if (claimed) window.location.assign("/wizard");
  });

  return (
    <main className="flex min-h-screen items-center justify-center bg-muted/30 p-6">
      <div className="w-full max-w-sm space-y-6">
        <div className="flex flex-col items-center gap-3 text-center">
          <BrandMark size="md" />
          <div>
            <Eyebrow as="p">{translateNow("auth.login.eyebrow")}</Eyebrow>
            <h1 className="text-heading font-semibold tracking-tight">{translateNow(screen[mode].titleKey)}</h1>
          </div>
        </div>
        <Card className="border-border/90 shadow-elevation1">
          <CardContent>
            {resetDone ? (
              <div className="space-y-4" role="status">
                <p className="text-body">{translateNow(isInvite ? (inviteAdmin ? "auth.invite.done" : "auth.invite.newDone") : "auth.setup.resetDone")}</p>
                <Link to={withOrganization("/login", organization)} className={`${buttonVariants()} min-h-11 w-full`}>
                  {translateNow("auth.setup.toSignIn")}
                </Link>
              </div>
            ) : isInvite && !assigned ? (
              previewError ? (
                <div className="space-y-4">
                  <p role="alert" className="text-body">
                    {previewError}
                  </p>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => {
                      setPreviewError("");
                      setAttempt((n) => n + 1);
                    }}
                  >
                    {translateNow("auth.invite.checkAgain")}
                  </Button>
                </div>
              ) : (
                <p role="status" className="text-body">
                  {translateNow("auth.invite.checking")}
                </p>
              )
            ) : alreadyDone ? (
              <div className="space-y-4" role="status">
                <p className="text-body">{translateNow("auth.setup.alreadyDone")}</p>
                <Link to={withOrganization("/login", organization)} className={`${buttonVariants()} min-h-11 w-full`}>
                  {translateNow("auth.setup.toSignIn")}
                </Link>
              </div>
            ) : (
              <form className="space-y-4" onSubmit={submit} noValidate>
                {assigned && (
                  <div className="space-y-1 rounded-md border p-3">
                    <p className="text-body font-medium">{invitationSummary(resetLink.user, assigned.role)}</p>
                    <p className="text-caption text-muted-foreground">{roleDescription(assigned)}</p>
                    {assigned.email && (
                      <p className="text-caption text-muted-foreground">{translateNow("auth.invite.emailOffer", { email: assigned.email })}</p>
                    )}
                  </div>
                )}
                <p className="text-body text-muted-foreground">{translateNow(screen[mode].body)}</p>
                <fieldset disabled={isSubmitting} className="space-y-4">
                  {!isInvite && (!initialCode || codeFailed) && (
                    <Field label={translateNow("auth.setup.code")} description={translateNow("auth.setup.codeHelp")} error={errors.code?.message} required>
                      {(control) => <Input {...control} {...register("code")} autoComplete="off" autoCapitalize="characters" spellCheck={false} />}
                    </Field>
                  )}
                  <Field
                    label={translateNow(isInvite && !inviteAdmin ? "auth.invite.account" : "auth.setup.username")}
                    description={translateNow("auth.setup.usernameHelp")}
                    error={errors.username?.message}
                    required
                  >
                    {(control) => (
                      <Input {...control} {...register("username")} readOnly={isInvite} autoComplete="username" autoCapitalize="none" spellCheck={false} />
                    )}
                  </Field>
                  {mode === "claim" && (
                    <Field label={translateNow("auth.setup.email")} description={translateNow("auth.setup.emailHelp")} error={errors.email?.message}>
                      {(control) => <Input {...control} {...register("email")} type="email" autoComplete="email" autoCapitalize="none" spellCheck={false} />}
                    </Field>
                  )}
                  <Field
                    label={translateNow("auth.setup.passphrase")}
                    description={translateNow("auth.setup.passphraseHelp")}
                    error={errors.passphrase?.message}
                    required
                  >
                    {(control) => <Input {...control} {...register("passphrase")} type="password" autoComplete="new-password" />}
                  </Field>
                  <Field label={translateNow("auth.setup.confirm")} error={errors.confirm?.message} required>
                    {(control) => <Input {...control} {...register("confirm")} type="password" autoComplete="new-password" />}
                  </Field>
                  {submitError && <ErrorState title={translateNow("auth.setup.failed")}>{submitError}</ErrorState>}
                  <Button type="submit" className="min-h-11 w-full" loading={isSubmitting}>
                    {translateNow(screen[mode].action)}
                  </Button>
                </fieldset>
              </form>
            )}
          </CardContent>
        </Card>
      </div>
    </main>
  );
}

export default Setup;
