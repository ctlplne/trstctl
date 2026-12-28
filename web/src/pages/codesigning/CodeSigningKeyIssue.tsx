import { useState } from "react";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { CodeSigningKeyCertificate } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { issueCodeSigningKeyCertificate } from "@/lib/heldActionsApi";
import { invalidateAppQueryKeys, useApiQuery } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";

/** Gets the certificate of a managed key from one of the tenant's CAs in one step: the key signs
 * a request, the CA issues it under the profile and the certificate is attached to the key.
 * Pressing the button again after a second person approved repeats the same command. */
export function CodeSigningKeyIssueForm() {
  const { t } = useTranslation();
  const canIssue = useCan("keys:write");
  const authorities = useApiQuery(["ca-authorities", "code-signing-issue"], ({ signal }) => api.caAuthorities({ signal }));
  const [keyId, setKeyId] = useState("");
  const [caId, setCaId] = useState("");
  const [profile, setProfile] = useState("");
  const [commonName, setCommonName] = useState("");
  const [days, setDays] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CodeSigningKeyCertificate | null>(null);
  const key = useRetryKey();
  const active = (authorities.data?.items ?? []).filter((authority) => authority.status === "active");

  async function issue() {
    const body = {
      ca_id: caId,
      profile_name: profile.trim(),
      ...(commonName.trim() ? { common_name: commonName.trim() } : {}),
      ...(days.trim() ? { ttl_seconds: Math.round(Number(days) * 86400) } : {}),
    };
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await issueCodeSigningKeyCertificate(keyId.trim(), body, key.keyFor({ keyId: keyId.trim(), ...body })));
      key.finish();
      invalidateAppQueryKeys([["code-signing", "keys"]]);
    } catch (err) {
      setError(apiProblemMessage(err, t("codesign.issue.failed")));
    } finally {
      setBusy(false);
    }
  }

  const daysValid = days.trim() === "" || (Number.isFinite(Number(days)) && Number(days) > 0);
  // A button that is off says what it waits for.
  const missing = [
    keyId.trim() === "" && t("codesign.csr.keyId"),
    caId === "" && t("codesign.issue.ca"),
    profile.trim() === "" && t("codesign.issue.profile"),
    !daysValid && t("codesign.issue.days"),
  ].filter((field): field is string => typeof field === "string");
  return (
    <div className="grid gap-3">
      <p className="text-sm text-muted-foreground">{t("codesign.issue.explain")}</p>
      {!canIssue ? <p className="text-sm text-muted-foreground">{t("codesign.csr.needsPermission")}</p> : null}
      <div className="flex flex-wrap items-end gap-3">
        <Field label={t("codesign.csr.keyId")} description={t("codesign.csr.keyIdHelp")}>
          {(control) => <Input {...control} value={keyId} autoComplete="off" disabled={!canIssue} onChange={(event) => setKeyId(event.target.value)} />}
        </Field>
        <Field label={t("codesign.issue.ca")} description={t("codesign.issue.caHelp")}>
          {(control) => (
            <Select {...control} value={caId} disabled={!canIssue} onChange={(event) => setCaId(event.target.value)}>
              <option value="">{t("codesign.issue.choose")}</option>
              {active.map((authority) => (
                <option key={authority.id} value={authority.id}>
                  {authority.common_name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("codesign.issue.profile")} description={t("codesign.issue.profileHelp")}>
          {(control) => <Input {...control} value={profile} autoComplete="off" disabled={!canIssue} onChange={(event) => setProfile(event.target.value)} />}
        </Field>
        <Field label={t("codesign.issue.commonName")} description={t("codesign.issue.commonNameHelp")}>
          {(control) => (
            <Input
              {...control}
              value={commonName}
              maxLength={64}
              autoComplete="off"
              disabled={!canIssue}
              onChange={(event) => setCommonName(event.target.value)}
            />
          )}
        </Field>
        <Field label={t("codesign.issue.days")} description={t("codesign.issue.daysHelp")}>
          {(control) => (
            <Input {...control} value={days} inputMode="numeric" autoComplete="off" disabled={!canIssue} onChange={(event) => setDays(event.target.value)} />
          )}
        </Field>
        <Button
          type="button"
          disabled={!canIssue || busy || keyId.trim() === "" || caId === "" || profile.trim() === "" || !daysValid}
          loading={busy}
          onClick={() => void issue()}
        >
          {t("codesign.issue.start")}
        </Button>
      </div>
      {canIssue && missing.length > 0 ? <p className="text-sm text-muted-foreground">{t("codesign.issue.missing", { fields: missing.join(", ") })}</p> : null}
      {error ? <ErrorState title={t("codesign.issue.failed")}>{error}</ErrorState> : null}
      {result ? <p role="status">{t("codesign.issue.done", { keyId: result.key_id, fingerprint: result.leaf_fingerprint })}</p> : null}
    </div>
  );
}
