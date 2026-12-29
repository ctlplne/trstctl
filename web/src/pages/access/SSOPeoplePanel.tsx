/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The people table scrolls sideways and must accept keyboard focus. */
import { useCallback, useEffect, useRef, useState } from "react";
import { Loader2 } from "lucide-react";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { formatDateTime, type FormatPolicy } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { SSOPerson } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { endSSOPersonSessions, listSSOPeople } from "@/lib/ssoPeopleApi";
import { useRetryKey } from "@/lib/useRetryKey";

type Action = { kind: "end-sessions" | "remove-access"; person: SSOPerson };

const answerLabels: Record<string, string> = {
  yes: "signin.leave.answer.yes",
  refused: "signin.leave.answer.refused",
  expired: "signin.leave.answer.expired",
  silent: "signin.leave.answer.silent",
  not_possible: "signin.leave.answer.notPossible",
};

const methodLabels: Record<string, string> = {
  oidc: "admin.access.sso.method.oidc",
  saml: "admin.access.sso.method.saml",
  ldap: "admin.access.sso.method.ldap",
  kerberos: "admin.access.sso.method.windows",
  ntlm: "admin.access.sso.method.windows",
};

/** People who signed in through an identity provider or a directory. They have
 * no member record, so they are listed here from their last sign-in. */
export function SSOPeoplePanel({ canManage, formatPolicy, onChanged }: { canManage: boolean; formatPolicy: FormatPolicy; onChanged: () => void }) {
  const { t } = useTranslation();
  const [people, setPeople] = useState<SSOPerson[]>([]);
  const [cursor, setCursor] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [action, setAction] = useState<Action | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const key = useRetryKey();
  const trigger = useRef<HTMLButtonElement | null>(null);

  const load = useCallback(
    async (after?: string) => {
      setLoading(true);
      setError(null);
      try {
        const page = await listSSOPeople({ limit: 50, cursor: after });
        setPeople((current) => (after ? [...current, ...page.items] : page.items));
        setCursor(page.next_cursor ?? "");
      } catch (err) {
        setError(apiProblemMessage(err, t("admin.access.sso.loadFailed")));
      } finally {
        setLoading(false);
      }
    },
    [t],
  );
  useEffect(() => {
    void load();
  }, [load]);

  function close() {
    setAction(null);
    setReason("");
    setFormError(null);
  }

  async function confirm() {
    if (!action) return;
    setBusy(true);
    setFormError(null);
    const subject = action.person.subject;
    try {
      if (action.kind === "end-sessions") {
        await endSSOPersonSessions(subject, key.keyFor({ subject, kind: action.kind }));
        setNotice(t("admin.access.sso.sessionsEnded", { person: action.person.display_name || subject }));
      } else {
        const request = { reason: reason.trim() };
        await api.offboardMember(subject, request, key.keyFor({ subject, request }));
        setNotice(t("admin.access.sso.accessRemoved", { person: action.person.display_name || subject }));
      }
      key.finish();
      close();
      await load();
      onChanged();
    } catch (err) {
      setFormError(apiProblemMessage(err, t("admin.access.sso.actionFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="sso-people-heading" className="mt-6 grid gap-3">
      <h3 id="sso-people-heading" className="text-body font-semibold">
        {t("admin.access.sso.title")}
      </h3>
      <p className="text-sm text-muted-foreground">{t("admin.access.sso.body")}</p>
      {notice ? (
        <p role="status" className="text-sm">
          {notice}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="text-sm text-status-danger">
          {error}
        </p>
      ) : null}
      {!loading && !error && people.length === 0 ? <p className="text-sm text-muted-foreground">{t("admin.access.sso.none")}</p> : null}
      {people.length > 0 ? (
        <div
          role="region"
          aria-label={t("admin.access.sso.region")}
          tabIndex={0}
          className="max-w-full overflow-x-auto rounded-panel border border-border focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring"
        >
          <table className="ui-table min-w-176">
            <thead>
              <tr>
                <th scope="col">{t("admin.access.sso.person")}</th>
                <th scope="col">{t("admin.access.sso.signsInWith")}</th>
                <th scope="col">{t("admin.access.sso.roles")}</th>
                <th scope="col">{t("admin.access.sso.lastSignIn")}</th>
                <th scope="col">{t("admin.access.sso.session")}</th>
                <th scope="col">{t("admin.access.sso.providerAsked")}</th>
                <th scope="col">{t("admin.access.memberActions")}</th>
              </tr>
            </thead>
            <tbody>
              {people.map((person) => (
                <tr key={person.subject} className="align-top">
                  <td>
                    <span className="font-medium">{person.display_name || person.email || person.subject}</span>
                    {person.display_name || person.email ? (
                      <span className="mt-1 block break-all font-mono text-xs text-muted-foreground">{person.subject}</span>
                    ) : null}
                    {person.display_name && person.email ? <span className="mt-1 block break-all text-xs text-muted-foreground">{person.email}</span> : null}
                  </td>
                  <td>{t((methodLabels[person.method] ?? "admin.access.sso.method.other") as "admin.access.sso.method.other")}</td>
                  <td className="font-mono text-xs">
                    {person.access_removed ? t("admin.access.sso.removed") : person.roles.join(", ") || "—"}
                    <span className="mt-1 block font-sans text-muted-foreground">
                      {t(person.roles_from === "member_record" ? "admin.access.sso.fromMember" : "admin.access.sso.fromGroup")}
                    </span>
                  </td>
                  <td>{formatDateTime(person.last_signed_in_at, formatPolicy)}</td>
                  <td>{t(person.has_open_session ? "admin.access.sso.sessionOpen" : "admin.access.sso.sessionNone")}</td>
                  <td>
                    {person.provider_asked_at && person.provider_answer ? (
                      <>
                        {t((answerLabels[person.provider_answer] ?? "signin.leave.answer.silent") as "signin.leave.answer.silent")}
                        <span className="mt-1 block text-xs text-muted-foreground">{formatDateTime(person.provider_asked_at, formatPolicy)}</span>
                      </>
                    ) : (
                      t("admin.access.sso.notAsked")
                    )}
                  </td>
                  <td>
                    {canManage ? (
                      <div className="flex flex-wrap gap-2">
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={!person.has_open_session}
                          aria-label={t("admin.access.sso.endSessionsFor", { person: person.display_name || person.subject })}
                          onClick={(event) => {
                            trigger.current = event.currentTarget;
                            setAction({ kind: "end-sessions", person });
                          }}
                        >
                          {t("admin.access.sso.endSessions")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={person.access_removed}
                          aria-label={t("admin.access.sso.removeAccessFor", { person: person.display_name || person.subject })}
                          onClick={(event) => {
                            trigger.current = event.currentTarget;
                            setAction({ kind: "remove-access", person });
                          }}
                        >
                          {t("admin.access.sso.removeAccess")}
                        </Button>
                      </div>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {loading ? (
        <p role="status" className="text-sm">
          {t("admin.access.sso.loading")}
        </p>
      ) : null}
      {cursor ? (
        <div>
          <Button type="button" size="sm" variant="outline" disabled={loading} onClick={() => void load(cursor)}>
            {t("admin.access.sso.more")}
          </Button>
        </div>
      ) : null}
      {action ? (
        <Dialog
          open
          onClose={close}
          titleId="sso-action-heading"
          descriptionId="sso-action-description"
          returnFocusRef={trigger}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 id="sso-action-heading" className="text-title font-semibold">
              {t(action.kind === "end-sessions" ? "admin.access.sso.endTitle" : "admin.access.sso.removeTitle", {
                person: action.person.display_name || action.person.subject,
              })}
            </h2>
            <p id="sso-action-description" className="mt-1 text-sm text-muted-foreground">
              {t(action.kind === "end-sessions" ? "admin.access.sso.endBody" : "admin.access.sso.removeBody")}
            </p>
          </header>
          <div className="grid gap-3 p-5">
            {formError ? (
              <p role="alert" className="text-sm text-destructive">
                {formError}
              </p>
            ) : null}
            {action.kind === "remove-access" ? (
              <label className="grid gap-1 text-sm font-medium">
                {t("admin.access.sso.reason")}
                <Input value={reason} maxLength={2048} onChange={(event) => setReason(event.target.value)} />
              </label>
            ) : null}
            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="ghost" onClick={close}>
                {t("admin.access.sso.cancel")}
              </Button>
              <Button type="button" disabled={busy} onClick={() => void confirm()}>
                {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
                {t(action.kind === "end-sessions" ? "admin.access.sso.endSessions" : "admin.access.sso.removeAccess")}
              </Button>
            </div>
          </div>
        </Dialog>
      ) : null}
    </section>
  );
}
