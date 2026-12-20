// SPDX-License-Identifier: BUSL-1.1
import { useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { useRuntimeOperationExecution } from "@/lib/capabilities";
import { newIdempotencyKey } from "@/lib/apiTransport";
import {
  listQuarantines,
  readSignedOverride,
  releaseQuarantine,
  sameHold,
  verifiedList,
  type AuthorityHold,
  type QuarantineList,
  type SignedOverride,
} from "@/lib/quarantines";
import { Button } from "@/components/ui/button";

export function AuthorityQuarantines() {
  const { user } = useAuth();
  const read = useRuntimeOperationExecution("listReconcileQuarantines");
  const write = useRuntimeOperationExecution("releaseReconcileQuarantine");
  if (!user?.tenant_id || !user.subject || !read.enforced || !read.runnable) return null;
  const canRelease = write.enforced && write.runnable;
  return <HoldReview key={JSON.stringify([user.tenant_id, user.subject, canRelease])} tenant={user.tenant_id} subject={user.subject} canRelease={canRelease} />;
}

function HoldReview({ tenant, subject, canRelease }: { tenant: string; subject: string; canRelease: boolean }) {
  const { t } = useTranslation();
  const [data, setData] = useState<QuarantineList | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [proposal, setProposal] = useState<{ input: SignedOverride; key: string } | null>(null);
  const [draft, setDraft] = useState("");
  const [index, setIndex] = useState(0);
  const hold = data?.quarantines[index];
  const allowed = Boolean(hold && data?.override_configured && canRelease);

  function reset() {
    setError(null);
    setProposal(null);
    setDraft("");
    setSuccess(null);
  }
  async function check() {
    if (busy) return;
    reset();
    setIndex(0);
    setBusy(true);
    setData(null);
    try {
      setData(verifiedList(await listQuarantines(), tenant));
    } catch {
      setError(t("quarantine.unverified"));
    } finally {
      setBusy(false);
    }
  }
  function review(record: AuthorityHold) {
    if (busy || !allowed) return;
    const input = readSignedOverride(draft, record);
    if (!input) {
      setError(t("quarantine.badOverride"));
      return;
    }
    setError(null);
    setProposal({ input, key: newIdempotencyKey() });
    setDraft("");
  }
  async function release() {
    if (busy || !proposal || !allowed || !hold || !sameHold(hold, proposal.input)) return;
    setBusy(true);
    setError(null);
    try {
      const receipt = await releaseQuarantine(proposal.input, proposal.key, { tenant_id: tenant, subject });
      setProposal(null);
      setData(null);
      setIndex(0);
      if (receipt.released !== true || receipt.record.open !== false || receipt.record.state !== "consistent" || !sameHold(receipt.record, hold))
        throw new Error("Unexpected release receipt");
      const latest = verifiedList(await listQuarantines(), tenant);
      setData(latest);
      if (latest.quarantines.some((record) => record.authority_id === hold.authority_id)) throw new Error("Authority still quarantined");
      setSuccess(t("quarantine.released", { authority: hold.authority_id, witness: hold.witness_id }));
    } catch {
      setError(t("quarantine.notVerified"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="ui-panel grid gap-3 p-comfortable" aria-labelledby="quarantine-heading">
      <h2 id="quarantine-heading" className="text-title font-semibold">
        {t("quarantine.title")}
      </h2>
      <p className="text-sm">{t("quarantine.why")}</p>
      <div>
        <Button type="button" variant="outline" disabled={busy} onClick={() => void check()}>
          {t("quarantine.check")}
        </Button>
      </div>
      {busy ? <p role="status">{t("quarantine.checking")}</p> : null}
      {error ? (
        <p role="alert" className="text-status-danger">
          {error}
        </p>
      ) : null}
      {success ? (
        <p role="status" className="break-all">
          {success}
        </p>
      ) : null}
      {data && !data.quarantines.length ? <p>{t("quarantine.none")}</p> : null}
      {data && !data.override_configured ? <p className="text-sm">{t("quarantine.noKey")}</p> : null}
      {hold && data ? (
        <>
          {data.quarantines.length > 1 ? (
            <Field label={t("quarantine.select")}>
              {(control) => (
                <Select
                  {...control}
                  disabled={busy}
                  value={index}
                  onChange={(e) => {
                    reset();
                    setIndex(Number(e.target.value));
                  }}
                >
                  {data.quarantines.map((item, i) => (
                    <option key={JSON.stringify([item.authority_id, item.witness_id])} value={i}>
                      {item.authority_id}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          ) : null}
          <dl className="grid gap-2 break-all text-sm">
            <dt>{t("quarantine.workspace")}</dt>
            <dd>{hold.tenant_id}</dd>
            <dt>{t("quarantine.authority")}</dt>
            <dd>{hold.authority_id}</dd>
            <dt>{t("quarantine.witness")}</dt>
            <dd>{hold.witness_id}</dd>
            {hold.reason ? (
              <>
                <dt>{t("quarantine.reason")}</dt>
                <dd>{hold.reason}</dd>
              </>
            ) : null}
            {hold.witness_authorities?.length ? (
              <>
                <dt>{t("quarantine.compared")}</dt>
                <dd>{hold.witness_authorities.join(", ")}</dd>
              </>
            ) : null}
          </dl>
          {!canRelease && data.override_configured ? <p>{t("quarantine.readOnly")}</p> : null}
          {allowed && !proposal ? (
            <div className="grid gap-2">
              <p className="text-sm">{t("quarantine.instructions")}</p>
              <Field label={t("quarantine.signed")}>
                {(control) => (
                  <Textarea
                    {...control}
                    rows={4}
                    maxLength={65536}
                    spellCheck={false}
                    autoComplete="off"
                    value={draft}
                    onChange={(e) => {
                      setError(null);
                      setDraft(e.target.value);
                    }}
                  />
                )}
              </Field>
              <div>
                <Button type="button" variant="outline" disabled={busy || !draft.trim()} onClick={() => review(hold)}>
                  {t("quarantine.preview")}
                </Button>
              </div>
            </div>
          ) : null}
          {allowed && proposal ? (
            <div className="grid gap-2 break-all rounded-control border border-border p-3">
              <p>
                {t("quarantine.summary", {
                  operator: proposal.input.operator_id,
                  key: proposal.input.key_id,
                  reason: proposal.input.release_reason_text,
                  ref: proposal.input.justification_ref,
                })}
              </p>
              <p>{t("quarantine.impact")}</p>
              <div className="flex flex-wrap gap-2">
                <Button type="button" variant="outline" disabled={busy} onClick={reset}>
                  {t("source.cancel.19766ed6cc")}
                </Button>
                <Button type="button" variant="destructive" disabled={busy} onClick={() => void release()}>
                  {t("quarantine.confirm")}
                </Button>
              </div>
            </div>
          ) : null}
        </>
      ) : null}
    </section>
  );
}
