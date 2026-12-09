import { useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { translateNow as t } from "@/i18n/I18nProvider";
import { csrfHeaders, newIdempotencyKey } from "@/lib/apiTransport";

export function AdministratorInvitation() {
  const [open, setOpen] = useState(false);
  const [username, setUsername] = useState("");
  const [link, setLink] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const command = useRef("");

  async function issue(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    setError("");
    setBusy(true);
    try {
      command.current ||= newIdempotencyKey();
      const response = await fetch("/auth/local/invitations", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        headers: { "Content-Type": "application/json", "Idempotency-Key": command.current, ...csrfHeaders("POST") },
        body: JSON.stringify({ username }),
      });
      if (!response.ok) {
        setError(t(response.status === 401 ? "auth.invite.fresh" : "auth.invite.issueFailed"));
        return;
      }
      const grant = (await response.json()) as { invitation_id: string; code: string; username: string };
      const url = new URL("/setup", window.location.origin);
      url.hash = new URLSearchParams({ invite: grant.invitation_id, code: grant.code, user: grant.username }).toString();
      setLink(url.href);
    } catch {
      setError(t("auth.invite.retry"));
    } finally {
      setBusy(false);
    }
  }
  function close() {
    setOpen(false);
    setLink("");
    setUsername("");
    setError("");
    command.current = "";
  }
  if (!open)
    return (
      <Button type="button" variant="outline" onClick={() => setOpen(true)}>
        {t("auth.invite.title")}
      </Button>
    );
  return (
    <form onSubmit={issue} className="grid gap-3 rounded-md border p-4">
      {link ? (
        <Field label={t("auth.invite.privateLink")} description={t("auth.invite.share")}>
          {(control) => <Input {...control} value={link} readOnly onFocus={(event) => event.target.select()} />}
        </Field>
      ) : (
        <Field label={t("auth.invite.account")} required>
          {(control) => (
            <Input
              {...control}
              required
              minLength={3}
              maxLength={64}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              value={username}
              disabled={busy}
              onChange={(event) => {
                setUsername(event.target.value);
                command.current = "";
              }}
            />
          )}
        </Field>
      )}
      {error && <p role="alert">{error}</p>}
      <div className="flex flex-wrap gap-2">
        {!link && (
          <Button type="submit" loading={busy}>
            {t("auth.invite.create")}
          </Button>
        )}
        <Button type="button" variant="outline" disabled={busy} onClick={close}>
          {t("auth.invite.close")}
        </Button>
      </div>
    </form>
  );
}
