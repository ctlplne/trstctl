import { useState } from "react";
import { organizationFromLocation } from "@/lib/organizationSignIn";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { ErrorState } from "@/components/StatePrimitives";
import type { Me } from "@/lib/api";
import { confirmLocalSession, localReauthenticationHeaders } from "@/auth/localReauthentication";
import { organizationStoppedDetail } from "@/auth/organizationStopped";
import { translateNow } from "@/i18n/I18nProvider";
import { returnPath } from "./returnPath";

/** LocalLoginForm signs in with the user name and passphrase kept in this
 * control plane (POST /auth/local/login). The server answers every failure of a
 * person the same way, so this form does too; a stopped organization it names. */
export default function LocalLoginForm({ returnTo, secondary = false, prior }: { returnTo?: string; secondary?: boolean; prior?: Me }) {
  const schema = z.object({
    username: z.string().trim().min(1, translateNow("auth.local.usernameRequired")),
    // Passphrase whitespace belongs to the credential; never trim it.
    passphrase: z.string().min(1, translateNow("auth.local.passphraseRequired")),
  });
  const {
    register,
    handleSubmit,
    resetField,
    formState: { errors, isSubmitting },
  } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { username: prior?.subject ?? "", passphrase: "" },
  });
  const [submitError, setSubmitError] = useState<string | null>(null);
  const submit = handleSubmit(async (values) => {
    setSubmitError(null);
    let authenticated = false;
    try {
      const response = await fetch("/auth/local/login", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        headers: { "Content-Type": "application/json", Accept: "application/json", ...localReauthenticationHeaders(prior) },
        body: JSON.stringify({
          username: prior?.subject ?? values.username,
          passphrase: values.passphrase,
          ...(organizationFromLocation() ? { organization: organizationFromLocation() } : {}),
        }),
      });
      if (!response.ok) {
        setSubmitError(
          (await organizationStoppedDetail(response)) ??
            translateNow(response.status === 401 ? "auth.local.rejected" : response.status === 429 ? "auth.local.rateLimited" : "auth.local.unavailable"),
        );
        return;
      }
      // HTTP success alone is not evidence of a session: read /auth/me first.
      authenticated = await confirmLocalSession(prior);
      if (!authenticated) setSubmitError(translateNow("auth.login.reauthMismatch"));
    } catch {
      setSubmitError(translateNow("auth.local.unavailable"));
    } finally {
      resetField("passphrase", { defaultValue: "" });
      values.passphrase = "";
    }
    // Reload to bootstrap all session-bound state from the verified session.
    if (authenticated) window.location.assign(returnPath(returnTo));
  });
  return (
    <form className="mt-4 space-y-4" onSubmit={submit} noValidate>
      <fieldset disabled={isSubmitting} className="space-y-4">
        <Field label={translateNow("auth.local.username")} error={errors.username?.message} required>
          {(control) => <Input {...control} {...register("username")} readOnly={!!prior} autoComplete="username" autoCapitalize="none" spellCheck={false} />}
        </Field>
        <Field label={translateNow("auth.local.passphrase")} error={errors.passphrase?.message} required>
          {(control) => <Input {...control} {...register("passphrase")} type="password" autoComplete="current-password" />}
        </Field>
        {submitError && <ErrorState title={translateNow("auth.local.failed")}>{submitError}</ErrorState>}
        <Button type="submit" variant={secondary ? "outline" : "default"} className="min-h-11 w-full" loading={isSubmitting}>
          {translateNow("auth.local.action")}
        </Button>
      </fieldset>
    </form>
  );
}
