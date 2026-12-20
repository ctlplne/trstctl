import { SourceRouteSummary } from "./SourceRouteSummary";
import { useEffect, useRef, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, ApiError, type Me } from "@/lib/api";
import type { SwitchingImportRowList, SwitchingWave } from "@/lib/api-types.gen";
import { hasPermission } from "@/lib/access";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";

export function HandoffReceipt({
  wave,
  observedRows,
  user,
  showResume,
  onUpdated,
}: {
  wave: SwitchingWave;
  observedRows: SwitchingImportRowList["items"];
  user: Me;
  showResume: boolean;
  onUpdated: (wave: SwitchingWave) => void;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [approval, setApproval] = useState(false);
  const resumeKey = useRef("");
  const request = useRef<AbortController | null>(null);
  const attempt = useRef<{ reason: string; key: string } | null>(null);
  useEffect(() => () => request.current?.abort(), []);
  const schema = z.object({
    reason: z
      .string()
      .trim()
      .min(1, t("certHandoff.reasonError"))
      .refine((v) => new TextEncoder().encode(v).length <= 200, t("certHandoff.reasonError")),
  });
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<z.infer<typeof schema>>({ resolver: zodResolver(schema) });
  async function rollback({ reason }: z.infer<typeof schema>) {
    if (request.current) return;
    const ctrl = new AbortController();
    request.current = ctrl;
    if (attempt.current?.reason !== reason) attempt.current = { reason, key: newIdempotencyKey() };
    setBusy(true);
    setError("");
    try {
      const result = await api.rollbackSwitchingWave(wave.id, { reason }, attempt.current.key, user, ctrl.signal);
      if (!ctrl.signal.aborted) {
        setOpen(false);
        onUpdated(result);
      }
    } catch (e) {
      if (!ctrl.signal.aborted) setError(apiProblemMessage(e, t("certHandoff.err")));
    } finally {
      request.current = null;
      if (!ctrl.signal.aborted) setBusy(false);
    }
  }
  async function resume() {
    if (request.current) return;
    const ctrl = new AbortController();
    request.current = ctrl;
    if (!resumeKey.current) resumeKey.current = newIdempotencyKey();
    setBusy(true);
    setError("");
    setApproval(false);
    try {
      const result = await api.resumeSwitchingWave(wave.id, { preview_digest: wave.preview_digest }, resumeKey.current, user, ctrl.signal);
      if (!ctrl.signal.aborted) onUpdated(result);
    } catch (failure) {
      if (!ctrl.signal.aborted) {
        if (failure instanceof ApiError && failure.status === 403) {
          try {
            const p = JSON.parse(failure.body);
            setApproval(p.code === "identity_approval_required" && p.approval_status === "pending");
          } catch {
            /* An upstream proxy may return plain text. */
          }
        }
        setError(apiProblemMessage(failure, t("certHandoff.err")));
      }
    } finally {
      request.current = null;
      if (!ctrl.signal.aborted) setBusy(false);
    }
  }
  return (
    <article className="grid gap-2 border-t border-border py-2">
      <h5 className="font-semibold">{wave.name}</h5>
      <p>
        {t(
          wave.status === "rolled_back"
            ? "certHandoff.paused"
            : wave.preparing || wave.rows.every((r) => !r.identity_status || r.identity_status === "requested")
              ? "certHandoff.waitingIssue"
              : "certHandoff.live",
        )}
      </p>
      {wave.status === "rolled_back" && (
        <>
          <p>
            {typeof wave.withdrawn === "number" && Number.isSafeInteger(wave.withdrawn) && wave.withdrawn >= 0
              ? t("certHandoff.withdrawn", { count: wave.withdrawn })
              : t("certHandoff.withdrawnUnknown")}
          </p>
          <p>{t("certHandoff.operatorRecovery")}</p>
        </>
      )}
      {wave.rollback_reason && <p>{wave.rollback_reason}</p>}
      {wave.issuer && (
        <p>
          {t("certHandoff.issuer")} · {wave.issuer.name || wave.issuer.id}
        </p>
      )}
      {showResume && wave.can_resume && user.subject === wave.created_by && hasPermission(user, "certs:issue") && hasPermission(user, "connectors:write") && (
        <div className="grid gap-2">
          <p>
            {t("certHandoff.prevDigest")} <code className="break-all">{wave.preview_digest}</code>
          </p>
          <Button type="button" disabled={busy} onClick={() => void resume()}>
            {t("certHandoff.retry")}
          </Button>
          {approval && (
            <Link to="/approvals?status=pending" target="_blank" rel="noopener noreferrer">
              {t("certHandoff.approveLink")}
            </Link>
          )}
        </div>
      )}
      {wave.rows.map((row) => {
        const observation = observedRows.find((r) => r.row_number === row.row_number);
        const observedAt = observation?.watched_at;
        const servedFingerprint = observation?.served_fingerprint_sha256;
        const sawReplacement =
          observedAt &&
          servedFingerprint &&
          Date.parse(observedAt) >= Date.parse(wave.created_at) &&
          row.watch_status === "serves_trstctl" &&
          row.trstctl_fingerprints_sha256.includes(servedFingerprint);
        return (
          <div key={row.row_number} className="grid gap-1">
            <p>
              {t("certHandoff.details", { row: row.row_number, state: row.identity_status || t("certHandoff.reserved") })} · {row.target_id}
            </p>
            <SourceRouteSummary route={row.source_route} />
            {row.reviewed_profile_name && (
              <p>
                {t("certHandoff.profile")} · {row.reviewed_profile_name}
              </p>
            )}
            {row.live && <p>{t(sawReplacement ? "certHandoff.served" : "certHandoff.reserved")}</p>}
            {observedAt && (
              <div>
                <p>
                  {t("certHandoff.observed")} · <time dateTime={observedAt}>{observedAt}</time> · {observation?.watch_endpoint}
                </p>
                {servedFingerprint && <code className="break-all">{servedFingerprint}</code>}
                {observation?.watch_detail && <p>{observation.watch_detail}</p>}
              </div>
            )}
            <p>
              {t("certHandoff.old")} <code className="break-all">{row.imported_fingerprint_sha256}</code>
            </p>
            {row.trstctl_fingerprints_sha256.length > 0 && (
              <div>
                {t("certHandoff.issued")}
                <ul>
                  {row.trstctl_fingerprints_sha256.map((fp) => (
                    <li key={fp}>
                      <code className="break-all">{fp}</code>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {row.identity_status && <Link to={"/identities?identity=" + encodeURIComponent(row.identity_id)}>{row.identity_id}</Link>}
          </div>
        );
      })}
      {wave.status === "cut_over" &&
        hasPermission(user, "connectors:write") &&
        (open ? (
          <form className="grid gap-2" onSubmit={(event) => void handleSubmit(rollback)(event)}>
            <p>{t("certHandoff.undoHelp")}</p>
            <Field label={t("certHandoff.reason")} required error={errors.reason?.message}>
              {(control) => <Input {...control} {...register("reason")} disabled={busy} />}
            </Field>
            <Button type="submit" variant="destructive" disabled={busy}>
              {t("certHandoff.confirmUndo")}
            </Button>
            <Button type="button" variant="outline" disabled={busy} onClick={() => setOpen(false)}>
              {t("certImport.close")}
            </Button>
          </form>
        ) : (
          <Button type="button" variant="outline" onClick={() => setOpen(true)}>
            {t("certHandoff.undo")}
          </Button>
        ))}
      {error && <p role="alert">{error}</p>}
    </article>
  );
}
