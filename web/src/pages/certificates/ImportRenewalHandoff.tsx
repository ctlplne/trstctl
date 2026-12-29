import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, ApiError, type Me } from "@/lib/api";
import type { EndpointIssuer, SwitchingImportRowList, SwitchingWave, SwitchingWaveList, SwitchingWavePreview, SwitchingWaveRequest } from "@/lib/api-types.gen";
import { hasPermission } from "@/lib/access";
import { apiProblemMessage } from "@/lib/apiProblem";
import { isAccessDenied, newIdempotencyKey } from "@/lib/apiTransport";
import { forgetCommand, recallCommand, rememberCommand } from "@/lib/openCommands";
import { pendingScope } from "@/lib/pendingEndpointBindings";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { HandoffForm } from "./HandoffForm";
import { HandoffReceipt } from "./HandoffReceipt";

type Submitted = { key: string; input: SwitchingWaveRequest & { issuer: Pick<EndpointIssuer, "source" | "id">; preview_digest: string } };
export function ImportRenewalHandoff({
  importID,
  user,
  scope,
  rows,
}: {
  importID: string;
  user: Me;
  scope: readonly [string, string, string];
  rows: SwitchingImportRowList["items"];
}) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const queryKey = ["certificate-import-waves", ...scope, importID];
  const [pending, setPending] = useState<Submitted | null>(null);
  const [review, setReview] = useState<{ input: Submitted["input"]; result: SwitchingWavePreview; key: string } | null>(null);
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [approval, setApproval] = useState(false);
  const inFlight = useRef<AbortController | null>(null);
  useEffect(() => () => inFlight.current?.abort(), []);
  const waves = useApiQuery(queryKey, ({ signal }) => api.listSwitchingWaves(importID, user.tenant_id, signal), { retry: false });
  const canManage = hasPermission(user, "connectors:write") && hasPermission(user, "certs:issue");
  const canSelect = canManage && hasPermission(user, "connectors:read");

  function forget() {
    setPending(null);
    setApproval(false);
  }

  function updateReceipt(wave: SwitchingWave) {
    client.setQueryData<SwitchingWaveList>(queryKey, (old) => ({ items: [wave, ...(old?.items ?? []).filter((item) => item.id !== wave.id)] }));
    void client.invalidateQueries({ queryKey });
    void client.invalidateQueries({ queryKey: ["certificate-import-rows", ...scope, importID] });
  }

  async function run(work: (signal: AbortSignal) => Promise<void>) {
    if (inFlight.current) return;
    const controller = new AbortController();
    inFlight.current = controller;
    setBusy(true);
    setError("");
    try {
      await work(controller.signal);
    } catch (failure) {
      if (!controller.signal.aborted) setError(apiProblemMessage(failure, t("certHandoff.err")));
    } finally {
      inFlight.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function preview(input: SwitchingWaveRequest & { issuer: Submitted["input"]["issuer"] }) {
    await run(async (signal) => {
      const result = await api.previewSwitchingWave(importID, input, user.tenant_id, signal);
      // A handover asked before a reload and never answered is sent again as it
      // was, so that the certificates are not handed over twice.
      const open = recallCommand(pendingScope(user), ["certificate-handover", importID, input]);
      const reviewed = { ...input, preview_digest: open?.digest ?? result.digest };
      if (!signal.aborted) setReview({ input: reviewed, result, key: open?.key ?? newIdempotencyKey() });
    });
  }

  async function apply(command: Submitted) {
    await run(async (signal) => {
      setPending(command);
      const { preview_digest: digest, ...input } = command.input;
      const asked = ["certificate-handover", importID, input];
      rememberCommand(pendingScope(user), asked, { key: command.key, digest });
      try {
        const wave = await api.cutOverSwitchingWave(importID, command.input, command.key, user, signal);
        forgetCommand(pendingScope(user), asked);
        if (signal.aborted) return;
        updateReceipt(wave);
        forget();
        setReview(null);
        setEditing(false);
      } catch (failure) {
        if (signal.aborted) return;
        void client.invalidateQueries({ queryKey });
        if (failure instanceof ApiError) {
          // An answer, a wait for approval included, is kept by the server as a
          // handover of its own; only a lost answer needs the key here.
          if (failure.status < 500) forgetCommand(pendingScope(user), asked);
          if (failure.status === 409) {
            forget();
            setReview(null);
            setEditing(false);
          } else if (failure.status === 403) {
            let problem;
            try {
              problem = JSON.parse(failure.body);
            } catch {
              /* A proxy may return plain text. */
            }
            setApproval(problem?.code === "identity_approval_required" && problem?.approval_status === "pending");
          }
        }
        throw failure;
      }
    });
  }

  if (isAccessDenied(waves.errorValue)) return <p role="alert">{waves.error}</p>;
  return (
    <section className="grid gap-3" aria-label={t("certHandoff.scope")}>
      {waves.error && (
        <p role="alert">
          {waves.error}{" "}
          <Button type="button" variant="outline" onClick={waves.refetch}>
            {t("certImport.retry")}
          </Button>
        </p>
      )}
      {canManage && !canSelect && <p>{t("certHandoff.readMissing")}</p>}
      {canSelect && !editing && !pending && (
        <Button
          type="button"
          variant="outline"
          onClick={() => {
            setError("");
            setEditing(true);
          }}
        >
          {t("certHandoff.open")}
        </Button>
      )}
      {canSelect && editing && !pending && (
        <HandoffForm
          user={user}
          scope={scope}
          rows={rows}
          busy={busy}
          review={review?.result ?? null}
          onPreview={preview}
          onEdit={() => setReview(null)}
          onApply={() => review && void apply({ input: review.input, key: review.key })}
          onClose={() => {
            setEditing(false);
            setReview(null);
            setError("");
          }}
        />
      )}
      {canManage && pending && (
        <div className="grid gap-2">
          <p>{t("certHandoff.pending")}</p>
          <p>{t("certHandoff.pendingDetails", { name: pending.input.name, count: pending.input.assignments.length })}</p>
          <span>
            {pending.input.issuer.source} · {pending.input.issuer.id}
          </span>
          {pending.input.assignments.map((a) => (
            <span key={a.row_number}>
              {t("certImport.row", { row: a.row_number })} · {a.target_id} · {a.profile_name || t("certHandoff.useDefault")}
            </span>
          ))}
          <p>
            {t("certHandoff.prevDigest")} <code className="break-all">{pending.input.preview_digest}</code>
          </p>
          {approval && (
            <Link to="/approvals?status=pending" target="_blank" rel="noopener noreferrer">
              {t("certHandoff.approveLink")}
            </Link>
          )}
          <Button type="button" disabled={busy} onClick={() => void apply(pending)}>
            {t("certHandoff.retry")}
          </Button>
        </div>
      )}

      {error && <p role="alert">{error}</p>}
      {Boolean(waves.data?.items.length) && (
        <div className="grid gap-2">
          <h4>{t("certHandoff.history")}</h4>
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              waves.refetch();
              void client.invalidateQueries({ queryKey: ["certificate-import-rows", ...scope, importID] });
            }}
          >
            {t("certHandoff.refresh")}
          </Button>
          {waves.data?.items.map((wave) => (
            <HandoffReceipt
              key={wave.id}
              wave={wave}
              observedRows={rows}
              user={user}
              showResume={!pending || pending.input.preview_digest !== wave.preview_digest || pending.input.name !== wave.name}
              onUpdated={(v) => {
                updateReceipt(v);
                if (pending?.input.preview_digest === v.preview_digest && pending.input.name === v.name && user.subject === v.created_by) {
                  forget();
                  setReview(null);
                  setEditing(false);
                  setError("");
                }
              }}
            />
          ))}
        </div>
      )}
    </section>
  );
}
