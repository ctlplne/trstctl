// SPDX-License-Identifier: BUSL-1.1
import { useLayoutEffect, useRef, useState, type RefObject } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useAuth } from "@/auth/AuthProvider";
import { Dialog } from "@/components/Dialog";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import type { Me } from "@/lib/api";
import type { LocalPassphraseChange, LocalPassphraseChanged } from "@/lib/api-types.gen";
import { ApiError, UnauthorizedError, newIdempotencyKey, req } from "@/lib/apiTransport";

type Props = { onClose: () => void; returnFocusRef: RefObject<HTMLButtonElement | null> };
function identity(user: Me) {
  return JSON.stringify([user.tenant_id, user.subject, user.local_reauthentication, [...(user.roles ?? [])].sort(), [...(user.permissions ?? [])].sort()]);
}
export function LocalPassphraseDialog(props: Props) {
  const { user, preview } = useAuth();
  const readable = useCan("capabilities:read");
  if (!user?.local_reauthentication || !user.subject || !user.tenant_id || !hasPermission(user, "capabilities:read") || preview || !readable) return null;
  return <ChangeForm key={JSON.stringify([identity(user), user.signed_in_at])} actor={user} {...props} />;
}
const privateRequest = { credentials: "same-origin", mode: "same-origin", cache: "no-store", referrerPolicy: "no-referrer", redirect: "error" } as const;

function ChangeForm({ actor, onClose, returnFocusRef }: Props & { actor: Me }) {
  const { t } = useTranslation();
  const [outcome, setOutcome] = useState<"fresh" | "rejected" | "limited" | "unknown" | "changed" | null>(null);
  const active = useRef<AbortController | null>(null);
  useLayoutEffect(() => {
    active.current = new AbortController();
    return () => {
      active.current?.abort();
      active.current = null;
    };
  }, []);
  // Whitespace belongs to the credential, including leading and trailing spaces.
  const schema = z
    .object({
      current: z.string().min(1, t("auth.local.passphraseRequired")),
      next: z
        .string()
        .refine((v) => !!v.trim() && Array.from(v).length >= 12, t("auth.setup.passphraseShort"))
        .refine((v) => v.toLowerCase() !== actor.subject.toLowerCase(), t("auth.setup.passphraseIsName"))
        .refine((v) => new TextEncoder().encode(v).length <= 512, t("auth.change.tooLong")),
      confirm: z.string(),
    })
    .refine((v) => v.current !== v.next, { message: t("auth.change.same"), path: ["next"] })
    .refine((v) => v.next === v.confirm, { message: t("auth.setup.confirmMismatch"), path: ["confirm"] });
  const {
    register,
    handleSubmit,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { current: "", next: "", confirm: "" },
  });
  const pending = useRef(false);
  const [waiting, setWaiting] = useState(false);
  async function submit(values: z.infer<typeof schema>) {
    const mount = active.current?.signal;
    if (!mount || mount.aborted || pending.current) return;
    const signal = AbortSignal.any([mount, AbortSignal.timeout(30_000)]);
    pending.current = true;
    setWaiting(true);
    setOutcome(null);
    let submitted = false;
    let accepted = false;
    try {
      // A second tab can sign in as someone else. Verify the same local
      // session before sending either passphrase, then bind the write to it.
      const before = await req<Me>("/auth/me", { ...privateRequest, signal });
      signal.throwIfAborted();
      if (identity(before) !== identity(actor) || before.signed_in_at !== actor.signed_in_at || !Number.isFinite(Date.parse(before.signed_in_at ?? ""))) {
        setOutcome("fresh");
        return;
      }
      submitted = true;
      const response = req<LocalPassphraseChanged>("/api/v1/auth/local/passphrase", {
        ...privateRequest,
        method: "POST",
        signal,
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": newIdempotencyKey(),
          "X-Tenant-ID": actor.tenant_id,
          "X-Trstctl-Expected-Subject": encodeURIComponent(actor.subject),
        },
        body: JSON.stringify({ current_passphrase: values.current, new_passphrase: values.next } satisfies LocalPassphraseChange),
      });
      values.current = values.next = values.confirm = "";
      reset();
      const result = await response;
      signal.throwIfAborted();
      if (result?.changed !== true) {
        setOutcome("unknown");
        return;
      }
      accepted = true;
      const after = await req<Me>("/auth/me", { ...privateRequest, signal });
      signal.throwIfAborted();
      // The server issues a fresh session at whole-second resolution.
      setOutcome(identity(after) === identity(actor) && Date.parse(after.signed_in_at ?? "") >= Date.parse(before.signed_in_at ?? "") ? "changed" : "unknown");
    } catch (error) {
      if (mount.aborted) return;
      const status = error instanceof ApiError ? error.status : error instanceof UnauthorizedError ? 401 : 0;
      if (accepted) setOutcome("unknown");
      else if (!submitted || status === 401 || status === 409) setOutcome("fresh");
      else if (status === 429) setOutcome("limited");
      else if (status === 403 || status === 422) setOutcome("rejected");
      else setOutcome("unknown");
    } finally {
      values.current = values.next = values.confirm = "";
      pending.current = false;
      if (!mount.aborted) {
        reset();
        setWaiting(false);
      }
    }
  }
  function close() {
    if (isSubmitting || pending.current) return;
    reset();
    onClose();
    // Refresh the shell’s sign-in timestamp and all session-scoped reads.
    if (outcome === "changed") window.location.reload();
  }
  return (
    <Dialog open onClose={close} returnFocusRef={returnFocusRef} titleId="local-change-title" descriptionId="local-change-help" closeOnBackdropClick={false}>
      <h2 id="local-change-title" className="text-title font-semibold">
        {t("auth.change.heading")}
      </h2>
      <p id="local-change-help">{t("auth.change.help", { username: actor.subject })}</p>
      {outcome === "changed" ? (
        <p role="status">{t("auth.change.success")}</p>
      ) : outcome === "fresh" || outcome === "unknown" ? (
        <>
          <p role="alert">{t(outcome === "fresh" ? "auth.change.fresh" : "auth.change.unknown")}</p>
          <a className="underline" href="/login?reauth=1">
            {t("auth.reauth.action")}
          </a>
        </>
      ) : (
        <form method="post" autoComplete="on" noValidate onSubmit={(event) => void handleSubmit(submit)(event)} className="grid gap-3">
          <input type="hidden" disabled autoComplete="username" value={actor.subject} readOnly />
          <fieldset className="grid gap-3" disabled={waiting || isSubmitting}>
            <Field label={t("auth.change.current")} error={errors.current?.message} required>
              {(control) => <Input {...control} {...register("current")} type="password" autoComplete="current-password" />}
            </Field>
            <Field label={t("auth.change.next")} description={t("auth.setup.passphraseHelp")} error={errors.next?.message} required>
              {(control) => <Input {...control} {...register("next")} type="password" autoComplete="new-password" />}
            </Field>
            <Field label={t("auth.change.confirm")} error={errors.confirm?.message} required>
              {(control) => <Input {...control} {...register("confirm")} type="password" autoComplete="new-password" />}
            </Field>
            {(outcome === "limited" || outcome === "rejected") && (
              <p role="alert">{t(outcome === "limited" ? "auth.local.rateLimited" : "auth.change.rejected")}</p>
            )}
            <Button type="submit" disabled={waiting || isSubmitting}>
              {t("auth.change.submit")}
            </Button>
          </fieldset>
        </form>
      )}
      <Button type="button" variant="outline" disabled={waiting || isSubmitting} onClick={close}>
        {t(outcome === "changed" || outcome === "unknown" || outcome === "fresh" ? "auth.change.close" : "source.cancel.19766ed6cc")}
      </Button>
    </Dialog>
  );
}
