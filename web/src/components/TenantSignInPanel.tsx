// SPDX-License-Identifier: BUSL-1.1
import { useState, type FormEvent } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Button, buttonVariants } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import type { TenantSignIn } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { mutate, newIdempotencyKey, req } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";

const endpoint = "/api/v1/tenant/sign-in";

type Mapping = { group: string; role: string };
type Recorded = NonNullable<TenantSignIn["live"]>;

const formOf = (settings: Recorded | undefined) => ({
  issuer: settings?.issuer ?? "",
  clientID: settings?.client_id ?? "",
  secretRef: settings?.client_secret_ref ?? "",
  groupsClaim: settings?.groups_claim ?? "",
  mappings: (settings?.groups ?? []).map((row) => ({ group: row.group, role: row.roles[0] ?? "admin" })),
});

/** The organization's own identity provider: a draft, one test sign-in, then on. */
export function TenantSignInPanel({ roles }: { roles: string[] }) {
  const { user, preview } = useAuth();
  const { t } = useTranslation();
  if (preview || !user?.tenant_id || !user.subject) return null;
  return (
    <section aria-labelledby="tenant-signin-heading" className="grid gap-2 rounded-control border border-border p-3 text-sm">
      <h3 id="tenant-signin-heading" className="text-body font-semibold">
        {t("signin.own.heading")}
      </h3>
      {hasPermission(user, "provider-permissions:write") ? (
        <Settings key={JSON.stringify([user.tenant_id, user.subject])} actor={{ tenant_id: user.tenant_id, subject: user.subject }} roles={roles} />
      ) : (
        <p className="text-muted-foreground">{t("signin.own.adminOnly")}</p>
      )}
    </section>
  );
}

function Settings({ actor, roles }: { actor: { tenant_id: string; subject: string }; roles: string[] }) {
  const { t } = useTranslation();
  const [scope] = useState(() => newIdempotencyKey());
  const query = useApiQuery(["tenant-sign-in", scope], ({ signal }) => req<TenantSignIn>(endpoint, { signal, cache: "no-store" }), { retry: false });
  const data = query.data;
  if (query.loading && !data) return <p role="status">{t("signin.own.loading")}</p>;
  if (!data) {
    return (
      <div role="alert" className="grid justify-items-start gap-2">
        <p>{query.error ?? t("signin.own.loadFailed")}</p>
        <Button type="button" size="sm" variant="outline" onClick={query.refetch}>
          {t("signin.own.retry")}
        </Button>
      </div>
    );
  }
  // Where nobody records a sign-in while the product runs, the server's settings decide.
  if (!data.recordable) return <p className="text-muted-foreground">{t("signin.own.settingsOnly")}</p>;
  return <Loaded data={data} actor={actor} roles={roles} reread={query.refetch} />;
}

function Loaded({ data, actor, roles, reread }: { data: TenantSignIn; actor: { tenant_id: string; subject: string }; roles: string[]; reread: () => void }) {
  const { t } = useTranslation();
  const initial = formOf(data.draft ?? data.live);
  const [issuer, setIssuer] = useState(initial.issuer);
  const [clientID, setClientID] = useState(initial.clientID);
  const [secretRef, setSecretRef] = useState(initial.secretRef);
  const [groupsClaim, setGroupsClaim] = useState(initial.groupsClaim);
  const [mappings, setMappings] = useState<Mapping[]>(initial.mappings.length > 0 ? initial.mappings : [{ group: "", role: "admin" }]);
  const [confirmingOff, setConfirmingOff] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const complete = mappings.filter((row) => row.group.trim() && row.role);
  const canSave = issuer.trim() !== "" && clientID.trim() !== "" && complete.length > 0 && complete.length === mappings.length;
  const origin = window.location.origin;

  async function change(method: string, path: string, body: unknown, done: string) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await mutate(method, path, body, newIdempotencyKey(), actor);
      setNotice(done);
      setConfirmingOff(false);
      reread();
    } catch (failure) {
      setError(apiProblemMessage(failure, t("signin.own.failed")));
    } finally {
      setBusy(false);
    }
  }

  function save(event: FormEvent) {
    event.preventDefault();
    if (!canSave) return;
    void change(
      "PUT",
      endpoint,
      {
        issuer: issuer.trim(),
        client_id: clientID.trim(),
        ...(secretRef.trim() ? { client_secret_ref: secretRef.trim() } : {}),
        ...(groupsClaim.trim() ? { groups_claim: groupsClaim.trim() } : {}),
        groups: complete.map((row) => ({ group: row.group.trim(), roles: [row.role] })),
      },
      t("signin.own.saved"),
    );
  }

  const setRow = (index: number, row: Partial<Mapping>) => setMappings((rows) => rows.map((value, at) => (at === index ? { ...value, ...row } : value)));
  const offered = [...new Set([...roles, "admin", ...mappings.map((row) => row.role)])].filter(Boolean);

  return (
    <div className="grid gap-3">
      <p className="text-muted-foreground">{t("signin.own.intro")}</p>
      {data.fixed_mappings.length > 0 ? <p className="text-muted-foreground">{t("signin.own.fixed")}</p> : null}
      <p className="wrap-anywhere">
        {data.live
          ? data.live.kind === "group"
            ? t("signin.own.liveGroup", { address: origin + data.sign_in_path })
            : t("signin.own.live", { issuer: data.live.issuer ?? "", address: origin + data.sign_in_path })
          : t("signin.own.off")}
      </p>
      {data.draft ? (
        <div className="grid justify-items-start gap-2 rounded-control border border-border p-2">
          <p className="wrap-anywhere">{t(data.tested ? "signin.own.draftTested" : "signin.own.draftUntested", { issuer: data.draft.issuer ?? "" })}</p>
          <div className="flex flex-wrap gap-2">
            <a className={buttonVariants({ variant: "outline", size: "sm" })} href={data.test_path} target="_blank" rel="noreferrer">
              {t("signin.own.test")}
            </a>
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={reread}>
              {t("signin.own.check")}
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={busy || !data.tested}
              aria-describedby={data.tested ? undefined : "tenant-signin-switch-why"}
              onClick={() => void change("POST", `${endpoint}/switch-on`, undefined, t("signin.own.switchedOn"))}
            >
              {t("signin.own.switchOn")}
            </Button>
          </div>
          <p className="text-caption text-muted-foreground">{t("signin.own.testHelp")}</p>
          {data.tested ? null : (
            <p id="tenant-signin-switch-why" className="text-caption text-muted-foreground">
              {t("signin.own.switchOnNeeds")}
            </p>
          )}
        </div>
      ) : null}

      <form className="grid gap-2 sm:grid-cols-2" onSubmit={save}>
        <Field label={t("signin.own.issuer")} description={t("signin.own.issuerHelp")}>
          {(control) => <Input {...control} type="url" value={issuer} onChange={(event) => setIssuer(event.target.value)} />}
        </Field>
        <Field label={t("signin.own.clientID")}>
          {(control) => <Input {...control} value={clientID} autoComplete="off" onChange={(event) => setClientID(event.target.value)} />}
        </Field>
        <Field label={t("signin.own.secretRef")} description={t("signin.own.secretRefHelp")}>
          {(control) => <Input {...control} value={secretRef} autoComplete="off" onChange={(event) => setSecretRef(event.target.value)} />}
        </Field>
        <Field label={t("signin.own.groupsClaim")} description={t("signin.own.groupsClaimHelp")}>
          {(control) => <Input {...control} value={groupsClaim} onChange={(event) => setGroupsClaim(event.target.value)} />}
        </Field>
        <fieldset className="grid gap-2 rounded-control border border-border p-2 sm:col-span-2">
          <legend className="px-1 font-medium">{t("signin.own.mappings")}</legend>
          <p className="text-caption text-muted-foreground">{t("signin.own.mappingsHelp")}</p>
          {mappings.map((row, index) => (
            <div key={index} className="flex flex-wrap items-end gap-2">
              <Field label={t("signin.own.group", { index: String(index + 1) })}>
                {(control) => <Input {...control} value={row.group} onChange={(event) => setRow(index, { group: event.target.value })} />}
              </Field>
              <Field label={t("signin.own.role", { index: String(index + 1) })}>
                {(control) => (
                  <Select {...control} value={row.role} onChange={(event) => setRow(index, { role: event.target.value })}>
                    {offered.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              {mappings.length > 1 ? (
                <Button type="button" size="sm" variant="ghost" onClick={() => setMappings((rows) => rows.filter((_, at) => at !== index))}>
                  {t("signin.own.removeGroup", { index: String(index + 1) })}
                </Button>
              ) : null}
            </div>
          ))}
          <div>
            <Button type="button" size="sm" variant="outline" onClick={() => setMappings((rows) => [...rows, { group: "", role: "admin" }])}>
              {t("signin.own.addGroup")}
            </Button>
          </div>
        </fieldset>
        <div className="grid justify-items-start gap-1 sm:col-span-2">
          <Button type="submit" disabled={busy || !canSave} aria-describedby={canSave ? undefined : "tenant-signin-save-why"}>
            {t("signin.own.save")}
          </Button>
          {canSave ? null : (
            <p id="tenant-signin-save-why" className="text-caption text-muted-foreground">
              {t("signin.own.saveNeeds")}
            </p>
          )}
        </div>
      </form>

      {data.live ? (
        confirmingOff ? (
          <div role="group" aria-label={t("signin.own.switchOff")} className="grid justify-items-start gap-2 rounded-control border border-destructive/40 p-2">
            <p>{t("signin.own.switchOffConfirm")}</p>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                size="sm"
                variant="destructive"
                disabled={busy}
                onClick={() => void change("DELETE", endpoint, undefined, t("signin.own.switchedOff"))}
              >
                {t("signin.own.switchOffNow")}
              </Button>
              <Button type="button" size="sm" variant="ghost" onClick={() => setConfirmingOff(false)}>
                {t("signin.own.keep")}
              </Button>
            </div>
          </div>
        ) : (
          <div>
            <Button type="button" size="sm" variant="outline" onClick={() => setConfirmingOff(true)}>
              {t("signin.own.switchOff")}
            </Button>
          </div>
        )
      ) : null}
      {notice ? <p role="status">{notice}</p> : null}
      {error ? (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}
