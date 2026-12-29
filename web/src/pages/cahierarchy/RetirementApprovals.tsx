// SPDX-License-Identifier: BUSL-1.1
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type CARetirementApproval, type CARetirementStatement } from "@/lib/api";

interface Props {
  keyID: string;
  epoch: number;
  reviewer: { tenant_id: string; subject: string };
  approvals: CARetirementApproval[];
  editing: boolean;
  busy: boolean;
  writable: boolean;
  change: (approvals: CARetirementApproval[], editing: boolean) => void;
}

// Only expose the exact bytes the service returned. A valid digest on the
// statement for a different operator or key does not authorize this action.
async function verified(statement: CARetirementStatement, { reviewer, keyID, epoch }: Props, operator: string, expiry: number) {
  if (statement.key_class !== "ca-signing-key" || typeof statement.statement !== "string" || statement.statement.length > 65536) return false;
  const raw = atob(statement.statement);
  if (btoa(raw) !== statement.statement) return false;
  const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  const digest = Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
  if (digest !== statement.statement_sha256) return false;
  const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  return (
    Object.keys(data).length === 7 &&
    data.domain === "trstctl/vdec/gated-destruction/approval/v1" &&
    data.tenant_id === reviewer.tenant_id &&
    data.stable_key_id === keyID &&
    data.final_epoch === epoch &&
    data.key_class === statement.key_class &&
    data.operator === operator &&
    data.not_after === expiry &&
    expiry > Math.floor(Date.now() / 1000)
  );
}

function validSignature(value: string) {
  if (!value || value.length > 16384 || !/^[a-zA-Z0-9+/]+={0,2}$/.test(value)) return false;
  try {
    return btoa(atob(value)) === value;
  } catch {
    return false;
  }
}

export function RetirementApprovals(props: Props) {
  const { t } = useTranslation();
  const { keyID, epoch, reviewer, approvals, editing, busy, writable, change } = props;
  const [operator, setOperator] = useState("");
  const [expiry, setExpiry] = useState("");
  const [statement, setStatement] = useState<CARetirementStatement | null>(null);
  const [signature, setSignature] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  const name = operator.trim();
  const until = Number(expiry);
  const valid = !!name && Number.isSafeInteger(until) && until > 0 && !approvals.some((item) => item.operator === name);
  useEffect(() => {
    if (!statement) return;
    const timer = window.setInterval(() => {
      if (until <= Math.floor(Date.now() / 1000)) {
        setStatement(null);
        setSignature("");
        setError(true);
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [statement, until]);
  function reset() {
    setError(false);
    setStatement(null);
    setSignature("");
  }
  function finish(next: CARetirementApproval[]) {
    reset();
    setOperator("");
    setExpiry("");
    change(next, false);
  }
  async function getStatement() {
    if (loading || busy || !valid) return;
    if (until <= Math.floor(Date.now() / 1000)) {
      setError(true);
      return;
    }
    reset();
    setLoading(true);
    try {
      const returned = await api.caRetirementStatement(keyID, { final_epoch: epoch, operator: name, not_after: until }, reviewer);
      if (await verified(returned, props, name, until)) setStatement(returned);
      else setError(true);
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }
  function attach() {
    if (!writable || !valid || !statement || !validSignature(signature) || until <= Math.floor(Date.now() / 1000)) {
      setError(true);
      return;
    }
    finish([...approvals, { operator: name, not_after: until, signature }]);
  }

  return (
    <section aria-label={t("retirementVotes.title")} className="grid gap-2 rounded-control border border-border p-3 text-sm">
      <h4 className="font-semibold">{t("retirementVotes.title")}</h4>
      <p>{t("retirementVotes.context")}</p>
      <p className="break-all">{t("retirementVotes.scope", { tenant: reviewer.tenant_id, key: keyID, epoch: String(epoch) })}</p>
      {approvals.map((item) => (
        <div key={item.operator} className="flex flex-wrap items-center gap-2">
          <span className="break-all">{t("retirementVotes.attached", { operator: item.operator, expiry: String(item.not_after) })}</span>
          <Button type="button" variant="outline" disabled={busy || editing} onClick={() => finish(approvals.filter((v) => v.operator !== item.operator))}>
            {t("retirementVotes.remove", { operator: item.operator })}
          </Button>
        </div>
      ))}
      {!editing ? (
        <div>
          <Button type="button" variant="outline" disabled={busy} onClick={() => change(approvals, true)}>
            {t("retirementVotes.prepare")}
          </Button>
        </div>
      ) : (
        <>
          <Field label={t("retirementVotes.operator")}>
            {(control) => (
              <Input
                {...control}
                maxLength={256}
                disabled={loading || busy}
                value={operator}
                onChange={(e) => {
                  reset();
                  setOperator(e.target.value);
                }}
              />
            )}
          </Field>
          <Field label={t("retirementVotes.expiry")}>
            {(control) => (
              <Input
                {...control}
                type="number"
                min={1}
                disabled={loading || busy}
                value={expiry}
                onChange={(e) => {
                  reset();
                  setExpiry(e.target.value);
                }}
              />
            )}
          </Field>
          <p>{t("retirementVotes.eligibility")}</p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" disabled={loading || busy || !valid} onClick={() => void getStatement()}>
              {t("retirementVotes.fetch")}
            </Button>
            <Button type="button" variant="outline" disabled={loading || busy} onClick={() => finish(approvals)}>
              {t("source.cancel.19766ed6cc")}
            </Button>
          </div>
          {error ? <p role="alert">{t("retirementVotes.error")}</p> : null}
          {statement && valid ? (
            <>
              <p className="break-all">{t("retirementVotes.digest", { digest: statement.statement_sha256 })}</p>
              <a
                className="font-medium text-brand-accent underline"
                download="ca-retirement-statement.json"
                href={"data:application/octet-stream;base64," + statement.statement}
              >
                {t("retirementVotes.download")}
              </a>
              {writable ? (
                <>
                  <Field label={t("retirementVotes.signature")}>
                    {(control) => (
                      <Textarea
                        {...control}
                        rows={2}
                        maxLength={16384}
                        value={signature}
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(e) => {
                          setError(false);
                          setSignature(e.target.value.trim());
                        }}
                      />
                    )}
                  </Field>
                  <div>
                    <Button type="button" variant="outline" disabled={busy || !validSignature(signature)} onClick={attach}>
                      {t("retirementVotes.attach")}
                    </Button>
                  </div>
                </>
              ) : null}
            </>
          ) : null}
        </>
      )}
    </section>
  );
}
