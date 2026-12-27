import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type ApplicationEstate } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useQueryClient } from "@/lib/query";
import { who } from "@/lib/people";

type OpenReview = (application: string, reviewID?: string) => void;

const changes = {
  pilot_changed: "posture.appPilot.pilot_changed",
  pilot_added: "posture.appPilot.pilot_added",
  pilot_removed: "posture.appPilot.pilot_removed",
  clients_added: "posture.clients.clients_added",
  clients_removed: "posture.clients.clients_removed",
  clients_changed: "posture.clients.clients_changed",
  client_reports_added: "posture.clients.client_reports_added",
  client_reports_removed: "posture.clients.client_reports_removed",
  client_reports_changed: "posture.clients.client_reports_changed",
  dependencies_changed: "posture.change.dependencies_changed",
  ticket_changed: "posture.change.ticket_changed",
  plan_changed: "posture.change.plan_changed",
  assignee_changed: "posture.change.assignee_changed",
  ticket_report_changed: "posture.change.ticket_report_changed",
  asset_changed: "posture.assets.asset_changed",
  asset_added: "posture.assets.asset_added",
  asset_removed: "posture.assets.asset_removed",
  asset_report_changed: "posture.assets.asset_report_changed",
  trace_changed: "posture.trace.trace_changed",
  service_removed: "posture.reviews.service_removed",
  service_added: "posture.reviews.service_added",
  owner_changed: "posture.reviews.owner_changed",
  impact_changed: "posture.reviews.impact_changed",
  identity_added: "posture.reviews.identity_added",
  identity_removed: "posture.reviews.identity_removed",
  direction_changed: "posture.reviews.direction_changed",
  certificate_changed: "posture.reviews.certificate_changed",
  review_changed: "posture.reviews.review_changed",
  target_added: "posture.reviews.target_added",
  target_removed: "posture.reviews.target_removed",
  target_changed: "posture.reviews.target_changed",
} as const;

function SaveList({ data, file, open, disabled }: { data: ApplicationEstate; file: File; open: OpenReview; disabled: boolean }) {
  const { t } = useTranslation();
  const [agreed, setAgreed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [issue, setIssue] = useState<"conflict" | "denied" | "invalid" | "ambiguous">();
  const [key] = useState(() => newIdempotencyKey());
  const client = useQueryClient();
  const digest = data.catalog_sha256;
  if (!digest || !data.comparison) return null;
  if (data.comparison.state === "unknown" || typeof data.comparison.expected_services !== "number") return <p>{t("posture.reviews.incomplete")}</p>;
  const locked = Boolean(issue && issue !== "ambiguous");
  async function save() {
    if (busy || locked || !agreed || disabled || !digest) return;
    setBusy(true);
    try {
      const receipt = await api.reviewApplicationCatalog(await file.text(), digest, data.active_review_id ?? "", key);
      if (!receipt.review_id || receipt.catalog_sha256 !== digest || (receipt.previous_review_id ?? "") !== (data.active_review_id ?? "")) throw new Error();
      client.setQueryData(["application-review", data.application_id, receipt.review_id], receipt);
      // A concurrent reviewer may already have superseded this save. Read
      // the exact receipt and let the server identify the active review.
      open(data.application_id, receipt.review_id);
      void client.invalidateQueries({
        queryKey: ["application-estate"],
        // Opening the receipt requests fresh evidence. Do not resend files
        // from comparisons the operator has already left.
        refetchType: "none",
      });
    } catch (err) {
      const status = typeof err === "object" && err !== null && "status" in err ? Number(err.status) : 0;
      setIssue(
        status === 409
          ? "conflict"
          : status === 401 || status === 403
            ? "denied"
            : status >= 400 && status < 500 && status !== 408 && status !== 429
              ? "invalid"
              : "ambiguous",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="grid gap-2 rounded-control border border-border p-3">
      <h5 className="font-semibold">{t("posture.reviews.saveTitle")}</h5>
      <p>{t("posture.reviews.saveHelp")}</p>
      <label className="flex items-start gap-2">
        <Checkbox
          className="mt-0.5"
          checked={agreed}
          disabled={disabled || busy || locked || issue === "ambiguous"}
          onChange={(e) => setAgreed(e.target.checked)}
        />
        {t("posture.reviews.confirm")}
      </label>
      {issue && <p role="alert">{t(`posture.reviews.${issue}`)}</p>}
      <Button className="justify-self-start" type="button" size="sm" disabled={disabled || busy || locked || !agreed} onClick={() => void save()}>
        {t(busy ? "posture.reviews.saving" : issue === "ambiguous" ? "posture.reviews.retry" : "posture.reviews.save")}
      </Button>
    </section>
  );
}

export function CatalogReview({ data, file, open, disabled }: { data: ApplicationEstate; file?: File; open: OpenReview; disabled: boolean }) {
  const { t, formatDateTime } = useTranslation();
  const review = data.catalog_review;
  if (!file && !review) return null;
  const earlier = review && review.review_id !== data.active_review_id;
  const base = file ? data.active_review_id : review?.previous_review_id;
  const edits = data.catalog_changes ?? [];
  const removed = edits.some((edit) => edit.kind.endsWith("_removed"));
  return (
    <section className="grid min-w-0 gap-2 wrap-anywhere">
      <h4 className="font-semibold">{t(file ? "posture.reviews.preview" : earlier ? "posture.reviews.earlier" : "posture.reviews.active")}</h4>
      {earlier && <p>{t("posture.reviews.historyHelp")}</p>}
      {review && (
        <>
          <p>
            {t("posture.reviews.receipt", {
              reviewer: who(review.reviewer, review.reviewer_person),
              time: formatDateTime(review.reviewed_at),
            })}
          </p>
          <p className="text-caption text-muted-foreground">{t("posture.reviews.ref", { id: review.review_id })}</p>
          {data.reviewed_catalog && (
            <p>
              {t("posture.reviews.expiry", {
                time: formatDateTime(data.reviewed_catalog.valid_until),
              })}
            </p>
          )}
        </>
      )}
      {data.catalog_sha256 && (
        <details>
          <summary className="cursor-pointer">{t("posture.reviews.fileDigest")}</summary>
          <code className="break-all text-caption">{data.catalog_sha256}</code>
        </details>
      )}
      <div className="flex flex-wrap gap-2">
        {review?.previous_review_id && (
          <Button disabled={disabled} size="sm" type="button" variant="outline" onClick={() => open(data.application_id, review.previous_review_id)}>
            {t("posture.reviews.prior")}
          </Button>
        )}
        {(earlier || (file && data.active_review_id)) && (
          <Button disabled={disabled} size="sm" type="button" variant="outline" onClick={() => open(data.application_id)}>
            {t(file ? "posture.reviews.viewCurrent" : "posture.reviews.back")}
          </Button>
        )}
      </div>
      <h5 className="font-medium">{t("posture.reviews.changes")}</h5>
      <p className="text-caption text-muted-foreground">{base ? t("posture.reviews.against", { id: base }) : t("posture.reviews.newList")}</p>
      {file && removed && <p className="font-medium">{t("posture.reviews.diffWarning")}</p>}
      {edits.length > 0 ? (
        <ul className="max-h-72 divide-y divide-border overflow-auto">
          {edits.map((edit, index) => (
            <li key={index} className="grid gap-1 py-2">
              <span className="font-medium">
                {edit.service} · {edit.environment}
              </span>
              <span>
                {t(Object.prototype.hasOwnProperty.call(changes, edit.kind) ? changes[edit.kind as keyof typeof changes] : "posture.reviews.unknownEdit")}
              </span>
              {(edit.asset_id || edit.source) && (
                <code className="text-caption">{[edit.asset_kind, edit.asset_id, edit.source].filter(Boolean).join(" · ")}</code>
              )}
              {edit.identity_id && <code className="text-caption">{edit.identity_id}</code>}
              {edit.target_id && <code className="text-caption">{edit.target_id}</code>}
              {edit.before && (
                <span>
                  {t("posture.reviews.was")} · {edit.before}
                </span>
              )}
              {edit.after && (
                <span>
                  {t("posture.reviews.now")} · {edit.after}
                </span>
              )}
            </li>
          ))}
        </ul>
      ) : (
        base && <p>{t("posture.reviews.unchanged")}</p>
      )}
      {file && (
        <SaveList
          key={JSON.stringify([data.application_id, data.catalog_sha256, data.active_review_id])}
          data={data}
          file={file}
          open={open}
          disabled={disabled}
        />
      )}
    </section>
  );
}
