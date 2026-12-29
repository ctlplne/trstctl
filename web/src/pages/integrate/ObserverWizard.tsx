import { useEffect, useRef, useState } from "react";
import { StepShell } from "@/components/wizard/StepShell";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Eyebrow } from "@/components/typography";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { Observer } from "@/lib/api-types.gen";
import { registerObserver, updateObserver } from "@/lib/observersApi";
import { useApiQuery } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";

const secretPrefix = "secret://";

/** An events address must be https and carry no credentials. The server checks it again. */
export function eventsAddressProblem(value: string): "scheme" | "credentials" | "invalid" | null {
  const trimmed = value.trim();
  if (trimmed === "") return null;
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "https:") return "scheme";
    if (url.username || url.password) return "credentials";
    return null;
  } catch {
    return "invalid";
  }
}

/** Register or change an observer in three steps. The signing secret is chosen
 * from the tenant's secrets, never typed. */
export function ObserverWizard({ observer, onDone, onCancel }: { observer: Observer | null; onDone: (saved: Observer) => void; onCancel: () => void }) {
  const { t } = useTranslation();
  const [step, setStep] = useState(0);
  const [name, setName] = useState(observer?.name ?? "");
  const [enabled, setEnabled] = useState(observer?.enabled ?? true);
  const [eventsURL, setEventsURL] = useState(observer?.events_url ?? "");
  const [credentialRef, setCredentialRef] = useState(observer?.credential_ref ?? "");
  const [search, setSearch] = useState("");
  const [debounced, setDebounced] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submitting = useRef(false);
  const retry = useRetryKey();

  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(search.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [search]);
  const secrets = useApiQuery(["observer-signing-secrets", debounced], () => api.secretPage({ limit: 100, query: debounced || undefined }), { retry: false });
  const names = (secrets.data?.items ?? []).map((item) => item.name);
  const current = credentialRef.startsWith(secretPrefix) ? credentialRef.slice(secretPrefix.length) : "";
  const options = current && !names.includes(current) ? [current, ...names] : names;

  const addressProblem = eventsAddressProblem(eventsURL);
  const addressMessage =
    addressProblem === "scheme"
      ? t("integrate.observers.wizard.addressScheme")
      : addressProblem === "credentials"
        ? t("integrate.observers.wizard.addressCredentials")
        : addressProblem === "invalid"
          ? t("integrate.observers.wizard.addressInvalid")
          : undefined;
  const nameMissing = name.trim() === "";
  const nextDisabled = step === 0 ? nameMissing : Boolean(addressProblem);

  async function save() {
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError(null);
    try {
      const request = {
        name: name.trim(),
        enabled,
        ...(eventsURL.trim() ? { events_url: eventsURL.trim() } : {}),
        ...(credentialRef ? { credential_ref: credentialRef } : {}),
      };
      const saved = observer
        ? await updateObserver(observer.id, { ...request, edit_revision: observer.edit_revision }, retry.keyFor([observer.id, request]))
        : await registerObserver(request, retry.keyFor(["new", request]));
      retry.finish();
      onDone(saved);
    } catch (failure) {
      setError(apiProblemMessage(failure, t("integrate.observers.wizard.saveFailed")));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-3">
      <StepShell
        progressLabel={observer ? t("integrate.observers.wizard.editLabel") : t("integrate.observers.wizard.newLabel")}
        currentIndex={step}
        steps={[
          { id: "name", label: t("integrate.observers.wizard.nameStep"), description: t("integrate.observers.wizard.nameStepHelp") },
          { id: "events", label: t("integrate.observers.wizard.eventsStep"), description: t("integrate.observers.wizard.eventsStepHelp") },
          { id: "review", label: t("integrate.observers.wizard.reviewStep"), description: t("integrate.observers.wizard.reviewStepHelp") },
        ]}
        nextDisabled={nextDisabled}
        nextHint={step === 0 ? t("integrate.observers.wizard.nameMissing") : undefined}
        onPrevious={() => setStep((value) => Math.max(0, value - 1))}
        onNext={step === 2 ? undefined : () => setStep((value) => value + 1)}
      >
        {step === 0 ? (
          <div className="grid gap-3">
            <Field label={t("integrate.observers.wizard.name")} description={t("integrate.observers.wizard.nameHelp")} required>
              {(control) => <Input {...control} value={name} autoComplete="off" maxLength={200} onChange={(event) => setName(event.target.value)} />}
            </Field>
            <label className="inline-flex items-center gap-2 text-sm font-medium">
              <Checkbox checked={enabled} onChange={(event) => setEnabled(event.target.checked)} />
              {t("integrate.observers.wizard.enabled")}
            </label>
            <p className="text-caption text-muted-foreground">{t("integrate.observers.wizard.enabledHelp")}</p>
          </div>
        ) : null}
        {step === 1 ? (
          <div className="grid gap-3">
            <Field label={t("integrate.observers.wizard.eventsURL")} description={t("integrate.observers.wizard.eventsURLHelp")} error={addressMessage}>
              {(control) => (
                <Input
                  {...control}
                  type="url"
                  value={eventsURL}
                  autoComplete="off"
                  placeholder={t("integrate.observers.wizard.eventsExample")}
                  onChange={(event) => setEventsURL(event.target.value)}
                />
              )}
            </Field>
            <Field label={t("integrate.observers.wizard.secretSearch")} description={t("integrate.observers.wizard.secretSearchHelp")}>
              {(control) => <Input {...control} value={search} autoComplete="off" onChange={(event) => setSearch(event.target.value)} />}
            </Field>
            <Field label={t("integrate.observers.wizard.secret")} description={t("integrate.observers.wizard.secretHelp")}>
              {(control) => (
                <Select
                  {...control}
                  value={current}
                  disabled={secrets.loading}
                  onChange={(event) => setCredentialRef(event.target.value ? `${secretPrefix}${event.target.value}` : "")}
                >
                  <option value="">{t("integrate.observers.wizard.unsigned")}</option>
                  {options.map((secretName) => (
                    <option key={secretName} value={secretName}>
                      {secretName}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            {secrets.error ? <p className="text-caption text-muted-foreground">{t("integrate.observers.wizard.secretsUnavailable")}</p> : null}
            {secrets.data?.next_cursor ? <p className="text-caption text-muted-foreground">{t("integrate.observers.wizard.secretsMore")}</p> : null}
          </div>
        ) : null}
        {step === 2 ? (
          <div className="grid gap-3">
            <dl className="grid gap-3 text-sm sm:grid-cols-2">
              <div>
                <Eyebrow as="dt">{t("integrate.observers.wizard.name")}</Eyebrow>
                <dd>{name.trim()}</dd>
              </div>
              <div>
                <Eyebrow as="dt">{t("integrate.observers.wizard.status")}</Eyebrow>
                <dd>{enabled ? t("integrate.observers.enabled") : t("integrate.observers.disabled")}</dd>
              </div>
              <div>
                <Eyebrow as="dt">{t("integrate.observers.wizard.eventsURL")}</Eyebrow>
                <dd className="break-all font-mono text-xs">{eventsURL.trim() || t("integrate.observers.wizard.noEvents")}</dd>
              </div>
              <div>
                <Eyebrow as="dt">{t("integrate.observers.wizard.secret")}</Eyebrow>
                <dd className="break-all font-mono text-xs">{credentialRef || t("integrate.observers.wizard.unsigned")}</dd>
              </div>
            </dl>
            <p className="text-sm text-muted-foreground">
              {!eventsURL.trim()
                ? t("integrate.observers.wizard.effectReportOnly")
                : credentialRef
                  ? t("integrate.observers.wizard.effectSigned")
                  : t("integrate.observers.wizard.effectUnsigned")}
            </p>
            {observer ? <p className="text-sm text-muted-foreground">{t("integrate.observers.wizard.replaces")}</p> : null}
            {error ? <ErrorState title={t("integrate.observers.wizard.refused")}>{error}</ErrorState> : null}
            <div>
              <Button type="button" loading={busy} disabled={busy} onClick={() => void save()}>
                {observer ? t("integrate.observers.wizard.saveChanges") : t("integrate.observers.wizard.register")}
              </Button>
            </div>
          </div>
        ) : null}
      </StepShell>
      <div>
        <Button type="button" variant="ghost" onClick={onCancel} disabled={busy}>
          {t("integrate.observers.wizard.cancel")}
        </Button>
      </div>
    </div>
  );
}
