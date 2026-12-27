import { useState } from "react";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { CodeSigningKeyCreateRequest, CodeSigningKeyStatus } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { createCodeSigningKey, exchangeCodeSigningKey } from "@/lib/heldActionsApi";
import { useApiQuery } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";

type Algorithm = NonNullable<CodeSigningKeyCreateRequest["algorithm"]>;
const algorithms: Algorithm[] = ["ecdsa-p256", "rsa-2048", "rsa-3072", "rsa-4096"];

/** Makes a key in the signer. Pressing the button again after a second person approved
 * repeats the same command. */
export function CodeSigningKeyCreateForm({ canWrite, onDone }: { canWrite: boolean; onDone: () => void }) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [algorithm, setAlgorithm] = useState<Algorithm>("ecdsa-p256");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [made, setMade] = useState<string | null>(null);
  const retry = useRetryKey();

  async function create() {
    const body = { key_id: name.trim(), algorithm };
    setBusy(true);
    setError(null);
    setMade(null);
    try {
      const key = await createCodeSigningKey(body, retry.keyFor(body));
      retry.finish();
      setMade(key.key_id);
      setName("");
      onDone();
    } catch (failure) {
      setError(apiProblemMessage(failure, t("codesign.keys.createFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-end gap-3">
        <Field label={t("codesign.keys.createName")} description={t("codesign.keys.createNameHelp")}>
          {(control) => (
            <Input {...control} value={name} maxLength={64} autoComplete="off" disabled={!canWrite} onChange={(event) => setName(event.target.value)} />
          )}
        </Field>
        <Field label={t("codesign.keys.algorithm")}>
          {(control) => (
            <Select {...control} value={algorithm} disabled={!canWrite} onChange={(event) => setAlgorithm(event.target.value as Algorithm)}>
              {algorithms.map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Button type="button" disabled={!canWrite || busy || name.trim() === ""} loading={busy} onClick={() => void create()}>
          {t("codesign.keys.create")}
        </Button>
      </div>
      {error ? <ErrorState title={t("codesign.keys.createFailed")}>{error}</ErrorState> : null}
      {made ? <p role="status">{t("codesign.keys.created", { key: made })}</p> : null}
    </div>
  );
}

/** Exchanges one key for a new one in one step: the new key, its certificate, and the old
 * key closed for signing. */
export function CodeSigningKeyExchangeForm({ item, onCancel, onDone }: { item: CodeSigningKeyStatus; onCancel: () => void; onDone: () => void }) {
  const { t } = useTranslation();
  const authorities = useApiQuery(["ca-authorities", "code-signing-issue"], ({ signal }) => api.caAuthorities({ signal }));
  const [newKey, setNewKey] = useState("");
  const [reason, setReason] = useState("");
  const [caId, setCaId] = useState("");
  const [profile, setProfile] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const retry = useRetryKey();
  const active = (authorities.data?.items ?? []).filter((authority) => authority.status === "active");
  const needsCertificate = Boolean(item.certificate_subject);

  async function exchange() {
    const body = {
      new_key_id: newKey.trim(),
      reason: reason.trim(),
      ...(caId ? { ca_id: caId, profile_name: profile.trim() } : {}),
    };
    setBusy(true);
    setError(null);
    try {
      await exchangeCodeSigningKey(item.key_id, body, retry.keyFor({ key: item.key_id, ...body }));
      retry.finish();
      onDone();
    } catch (failure) {
      setError(apiProblemMessage(failure, t("codesign.keys.exchangeFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-w-64 gap-2">
      <p className="text-caption text-muted-foreground">{t("codesign.keys.exchangeHelp")}</p>
      <Field label={t("codesign.keys.newName")}>
        {(control) => <Input {...control} value={newKey} maxLength={64} autoComplete="off" onChange={(event) => setNewKey(event.target.value)} />}
      </Field>
      <Field label={t("codesign.keys.exchangeReason")}>
        {(control) => <Input {...control} value={reason} maxLength={500} autoComplete="off" onChange={(event) => setReason(event.target.value)} />}
      </Field>
      <Field label={t("codesign.issue.ca")}>
        {(control) => (
          <Select {...control} value={caId} onChange={(event) => setCaId(event.target.value)}>
            <option value="">{t("codesign.issue.choose")}</option>
            {active.map((authority) => (
              <option key={authority.id} value={authority.id}>
                {authority.common_name}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <Field label={t("codesign.issue.profile")}>
        {(control) => <Input {...control} value={profile} autoComplete="off" onChange={(event) => setProfile(event.target.value)} />}
      </Field>
      {error ? <ErrorState title={t("codesign.keys.exchangeFailed")}>{error}</ErrorState> : null}
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          size="sm"
          disabled={busy || newKey.trim() === "" || reason.trim() === "" || (needsCertificate && caId === "") || (caId !== "" && profile.trim() === "")}
          loading={busy}
          onClick={() => void exchange()}
        >
          {t("codesign.keys.exchangeConfirm")}
        </Button>
        <Button type="button" size="sm" variant="outline" onClick={onCancel}>
          {t("codesign.keys.cancel")}
        </Button>
      </div>
    </div>
  );
}
