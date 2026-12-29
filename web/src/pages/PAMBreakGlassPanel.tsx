/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table overflow region needs keyboard focus for horizontal scrolling. */
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { api, type PAMEmergencyCheckout, type PAMEmergencyGrant } from "@/lib/api";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime, type FormatPolicy } from "@/i18n/format";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Dialog } from "@/components/Dialog";
import { OnlyOperatorOffer, SingleOperatorApproveAction, useSingleOperatorMode } from "@/components/SingleOperatorApproval";
import { CredentialChip } from "@/components/CredentialChip";
import { ErrorState, LoadingState, UnavailableState } from "@/components/StatePrimitives";
import { who, whoAll } from "@/lib/people";

// A272: break-glass identity provider administrators. A named responder
// releases one at once, without review: every approver is notified, the
// password and the current TOTP code (never the seed) are shown once with
// the hardware security key holders, checking it in rotates the password,
// and the grant waits for a post-incident review by someone else (A258).

const LIFETIMES = [300, 900, 1800, 3600];

type Released = { username?: string; password?: string; totp_code?: string; totp_valid_until?: string };

type ReviewDraft = {
  actor: string;
  grant: PAMEmergencyGrant;
  outcome: "justified" | "unjustified";
  notes: string;
  key: string;
};

// A target can be used repeatedly. Bind the draft to the exact event that the reviewer read.
function sameGrant(left: PAMEmergencyGrant, right: PAMEmergencyGrant) {
  return (
    left.session_id === right.session_id &&
    left.target_type === right.target_type &&
    left.target_id === right.target_id &&
    left.responder === right.responder &&
    left.reason === right.reason &&
    left.role === right.role &&
    left.opened_at === right.opened_at &&
    left.expires_at === right.expires_at
  );
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function parseReleased(credential: string): Released {
  try {
    const parsed: unknown = JSON.parse(credential);
    if (parsed && typeof parsed === "object") return parsed as Released;
  } catch {
    // A credential that is not the JSON account is shown whole.
  }
  return { password: credential };
}

export function PAMBreakGlassPanel({ subject, canRelease, canReview }: { subject: string; canRelease: boolean; canReview: boolean }) {
  const { locale, timeZone, t } = useTranslation();
  const policy = useMemo<FormatPolicy>(() => ({ locale, timeZone }), [locale, timeZone]);
  const queryClient = useQueryClient();
  const ids = { grant: useId(), target: useId(), reason: useId(), lifetime: useId(), outcome: useId(), notes: useId() };
  const targets = useApiQuery(["pam-targets"], api.pamTargets, { retry: false });
  const grants = useApiQuery(["pam-emergency-grants", subject], api.pamEmergencyGrants, { retry: false });
  const [form, setForm] = useState({ target: "", reason: "", lifetime: 300 });
  const [confirming, setConfirming] = useState(false);
  const [released, setReleased] = useState<{ result: PAMEmergencyCheckout; account: Released } | null>(null);
  const reviewForm = useRef<HTMLFormElement | null>(null);
  const [draft, setReviewing] = useState<ReviewDraft | null>(null);
  const [busy, setBusy] = useState(false);
  const ownReviewPending = canReview && (grants.data?.items ?? []).some((grant) => grant.responder === subject && grant.review.status === "pending");
  const singleOperatorOn = useSingleOperatorMode(ownReviewPending, { kind: "privileged_access" });
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const keys = useRef({ release: crypto.randomUUID(), checkin: crypto.randomUUID() });
  const returnFocus = useRef<HTMLButtonElement | null>(null);

  async function act(work: () => Promise<string>) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setNotice(await work());
      await Promise.all([["pam-emergency-grants"], ["pam-checkouts"]].map((queryKey) => queryClient.invalidateQueries({ queryKey })));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }
  const accounts = (targets.data?.items ?? []).filter((target) => target.target_type === "breakglass" && target.enabled);
  const release = (button: HTMLButtonElement) =>
    act(async () => {
      returnFocus.current = button;
      const result = await api.openPAMEmergencyCheckout(
        { request_id: crypto.randomUUID(), target_type: "breakglass", target_id: form.target, reason: form.reason.trim(), ttl_seconds: form.lifetime },
        keys.current.release,
      );
      keys.current.release = crypto.randomUUID();
      setConfirming(false);
      setForm({ target: "", reason: "", lifetime: 300 });
      setReleased({ result, account: parseReleased(result.credential) });
      return t("admin.access.breakglass.releasedNotice", { target: result.checkout.target_id });
    });
  const checkIn = (requestID: string, target: string) =>
    act(async () => {
      await api.checkInPAMCheckout(requestID, keys.current.checkin);
      keys.current.checkin = crypto.randomUUID();
      setReleased(null);
      return t("admin.access.breakglass.checkedInNotice", { target });
    });

  const items = grants.error ? [] : (grants.data?.items ?? []);
  const canDecide = (grant: PAMEmergencyGrant) =>
    canReview && !!subject && !!grant.session_id && grant.review.status === "pending" && (grant.responder !== subject || singleOperatorOn);
  const reviewing = draft && draft.actor === subject && items.some((grant) => sameGrant(grant, draft.grant) && canDecide(grant)) ? draft : null;
  useEffect(() => {
    reviewForm.current?.focus();
  }, [reviewing?.grant.session_id]);
  useEffect(() => {
    if (draft && !reviewing) {
      setReviewing(null);
      if (draft.actor === subject && canReview && !grants.error) setError(t("admin.access.breakglass.changed"));
    }
  }, [draft, reviewing, subject, canReview, grants.error, t]);

  async function review(singleOperator = false) {
    if (!reviewing || busy || grants.fetching || !reviewing.notes.trim()) return;
    const { grant, outcome, key } = reviewing;
    if (singleOperator !== (grant.responder === subject) || (singleOperator && !singleOperatorOn)) return;
    const notes = reviewing.notes.trim();
    await act(async () => {
      const result = await api.reviewPAMEmergencyGrant(grant.session_id, { outcome, notes, ...(singleOperator ? { single_operator: true } : {}) }, key);
      if (
        !result ||
        !sameGrant(result, grant) ||
        result.review?.status !== "reviewed" ||
        result.review.reviewer !== subject ||
        result.review.outcome !== outcome ||
        result.review.notes !== notes ||
        (result.review.sole_operator ?? false) !== singleOperator ||
        !Number.isFinite(Date.parse(result.review.reviewed_at ?? ""))
      ) {
        throw new Error(t("admin.access.breakglass.unconfirmed"));
      }
      setReviewing(null);
      return [t("admin.access.breakglass.reviewedNotice"), t("admin.access.breakglass.grantID", { id: result.session_id })].join(" ");
    });
  }

  return (
    <section aria-labelledby="pam-breakglass-heading" className="grid gap-3">
      <div>
        <h3 id="pam-breakglass-heading" tabIndex={-1} className="text-body font-semibold">
          {t("admin.access.breakglass.heading")}
        </h3>
        <p className="text-sm text-muted-foreground">{t("admin.access.breakglass.description")}</p>
      </div>
      {notice ? (
        <p role="status" className="text-sm text-status-success">
          {notice}
        </p>
      ) : null}
      {error ? <ErrorState title={t("admin.access.breakglass.failed")}>{error}</ErrorState> : null}

      {canRelease ? (
        accounts.length === 0 ? (
          targets.data ? (
            <UnavailableState title={t("admin.access.breakglass.noAccounts")} />
          ) : null
        ) : (
          <form
            className="grid gap-2 rounded-panel border border-border p-3 text-sm"
            onSubmit={(event) => {
              event.preventDefault();
              setConfirming(true);
            }}
          >
            <label htmlFor={ids.target}>{t("admin.access.breakglass.account")}</label>
            <Select id={ids.target} value={form.target} required onChange={(event) => setForm({ ...form, target: event.target.value })}>
              <option value="" disabled>
                {t("admin.access.breakglass.chooseAccount")}
              </option>
              {accounts.map((target) => (
                <option key={target.id} value={target.id}>
                  {target.id}
                </option>
              ))}
            </Select>
            <label htmlFor={ids.reason}>{t("admin.access.breakglass.reason")}</label>
            <Textarea
              id={ids.reason}
              className="min-h-16"
              required
              value={form.reason}
              onChange={(event) => setForm({ ...form, reason: event.target.value })}
            />
            <label htmlFor={ids.lifetime}>{t("admin.access.breakglass.lifetime")}</label>
            <Select id={ids.lifetime} value={String(form.lifetime)} onChange={(event) => setForm({ ...form, lifetime: Number(event.target.value) })}>
              {LIFETIMES.map((seconds) => (
                <option key={seconds} value={seconds}>
                  {t("admin.access.breakglass.minutes", { count: seconds / 60 })}
                </option>
              ))}
            </Select>
            {confirming ? (
              <div className="grid gap-2" role="alert">
                <p>{t("admin.access.breakglass.confirm", { target: form.target })}</p>
                <div className="flex gap-2">
                  <Button type="button" size="sm" variant="destructive" disabled={busy} onClick={(event) => void release(event.currentTarget)}>
                    {t("admin.access.breakglass.releaseConfirmed")}
                  </Button>
                  <Button type="button" size="sm" variant="ghost" onClick={() => setConfirming(false)}>
                    {t("admin.access.breakglass.cancel")}
                  </Button>
                </div>
              </div>
            ) : (
              <div>
                <Button type="submit" size="sm" disabled={busy || !form.target || !form.reason.trim()}>
                  {t("admin.access.breakglass.release")}
                </Button>
              </div>
            )}
          </form>
        )
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-body font-semibold">{t("admin.access.breakglass.grants")}</h4>
        <Button type="button" size="sm" variant="outline" disabled={busy || grants.fetching} onClick={grants.refetch}>
          {t("admin.access.breakglass.grantsRefresh")}
        </Button>
      </div>
      {grants.error ? <ErrorState title={t("admin.access.breakglass.grantsError")} /> : null}
      {grants.loading ? <LoadingState>{t("admin.access.breakglass.loading")}</LoadingState> : null}
      {!grants.error && grants.data && items.length === 0 ? <UnavailableState title={t("admin.access.breakglass.noGrants")} /> : null}
      <OnlyOperatorOffer wanted={ownReviewPending} pick={{ kind: "privileged_access" }} />
      {items.length > 0 ? (
        <div className="overflow-auto" tabIndex={0} role="region" aria-label={t("admin.access.breakglass.grants")}>
          <table className="ui-table">
            <caption className="sr-only">{t("admin.access.breakglass.grants")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("admin.access.breakglass.grantTarget")}</th>
                <th scope="col">{t("admin.access.breakglass.responder")}</th>
                <th scope="col">{t("admin.access.breakglass.reason")}</th>
                <th scope="col">{t("admin.access.breakglass.opened")}</th>
                <th scope="col">{t("admin.access.breakglass.notified")}</th>
                <th scope="col">{t("admin.access.breakglass.review")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((grant, index) => (
                <tr key={grant.session_id}>
                  <td>
                    {grant.target_type}/{grant.target_id}
                    <span id={ids.grant + "-" + index} className="block break-all font-mono text-xs">
                      {t("admin.access.breakglass.grantID", { id: grant.session_id })}
                    </span>
                  </td>
                  <td>{who(grant.responder, grant.responder_person)}</td>
                  <td>{grant.reason}</td>
                  <td>{formatDateTime(grant.opened_at, policy)}</td>
                  <td>
                    {grant.notified_approvers?.length
                      ? whoAll(grant.notified_approvers, grant.notified_approvers_people)
                      : t("admin.access.breakglass.notifiedNone")}
                  </td>
                  <td>
                    {grant.review.status === "pending" ? (
                      canDecide(grant) ? (
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          aria-describedby={ids.grant + "-" + index}
                          disabled={busy || grants.fetching}
                          onClick={() => {
                            setNotice(null);
                            setError(null);
                            setReviewing({ grant, actor: subject, outcome: "justified", notes: "", key: crypto.randomUUID() });
                          }}
                        >
                          {t("admin.access.breakglass.recordReview", { target: grant.target_id })}
                        </Button>
                      ) : (
                        t("admin.access.breakglass.reviewPending")
                      )
                    ) : grant.review.status === "not_opened" ? (
                      <>
                        {t("admin.access.breakglass.notOpened")}
                        {grant.review.notes ? <span className="block text-xs text-muted-foreground">{grant.review.notes}</span> : null}
                      </>
                    ) : (
                      <>
                        {t("admin.access.breakglass.reviewed", {
                          outcome: grant.review.outcome ?? "",
                          reviewer: who(grant.review.reviewer, grant.review.reviewer_person) ?? "",
                        })}
                        {grant.review.reviewed_at ? (
                          <time className="block text-xs" dateTime={grant.review.reviewed_at}>
                            {formatDateTime(grant.review.reviewed_at, policy, { timeStyle: "long" })}
                          </time>
                        ) : null}
                        {grant.review.sole_operator ? <span className="block">{t("admin.access.breakglass.soleReview")}</span> : null}
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {reviewing ? (
        <form
          ref={reviewForm}
          tabIndex={-1}
          className="grid gap-2 rounded-panel border border-border p-3 text-sm"
          aria-label={t("admin.access.breakglass.reviewFor", { target: reviewing.grant.target_id })}
          onSubmit={(event) => {
            event.preventDefault();
            void review();
          }}
        >
          <h4 className="font-semibold">{t("admin.access.breakglass.reviewFor", { target: reviewing.grant.target_id })}</h4>
          <div className="grid gap-1 break-words">
            <strong className="break-all">{t("admin.access.breakglass.grantID", { id: reviewing.grant.session_id })}</strong>
            <p>
              {reviewing.grant.target_type}/{reviewing.grant.target_id} · {t("admin.access.breakglass.responder")}{" "}
              {who(reviewing.grant.responder, reviewing.grant.responder_person)}
            </p>
            <p>
              {t("admin.access.breakglass.opened")} {formatDateTime(reviewing.grant.opened_at, policy, { timeStyle: "long" })}
            </p>
            <p>
              {t("admin.access.breakglass.scheduledExpiry")} {formatDateTime(reviewing.grant.expires_at, policy, { timeStyle: "long" })}
            </p>
            <p>
              {t("admin.access.breakglass.reason")} · {reviewing.grant.reason}
            </p>
            <p className="text-muted-foreground">{t("admin.access.breakglass.reviewScope")}</p>
          </div>
          <label htmlFor={ids.outcome}>{t("admin.access.breakglass.outcome")}</label>
          <Select
            id={ids.outcome}
            disabled={busy}
            value={reviewing.outcome}
            onChange={(event) => setReviewing({ ...reviewing, key: crypto.randomUUID(), outcome: event.target.value as "justified" | "unjustified" })}
          >
            <option value="justified">{t("admin.access.breakglass.justified")}</option>
            <option value="unjustified">{t("admin.access.breakglass.unjustified")}</option>
          </Select>
          <label htmlFor={ids.notes}>{t("admin.access.breakglass.notes")}</label>
          <Textarea
            id={ids.notes}
            className="min-h-16"
            required
            disabled={busy}
            value={reviewing.notes}
            onChange={(event) => setReviewing({ ...reviewing, key: crypto.randomUUID(), notes: event.target.value })}
          />
          <div className="flex gap-2">
            {reviewing.grant.responder !== subject ? (
              <Button type="submit" size="sm" disabled={busy || grants.fetching || !reviewing.notes.trim()}>
                {t("admin.access.breakglass.saveReview")}
              </Button>
            ) : null}
            {singleOperatorOn && reviewing.grant.responder === subject ? (
              <SingleOperatorApproveAction
                key={reviewing.key}
                size="sm"
                busy={busy}
                disabled={grants.fetching || !reviewing.notes.trim()}
                onConfirm={() => review(true)}
              />
            ) : null}
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => setReviewing(null)}>
              {t("admin.access.breakglass.cancel")}
            </Button>
          </div>
        </form>
      ) : null}

      {released ? (
        <Dialog
          open
          onClose={() => setReleased(null)}
          titleId="pam-breakglass-release-heading"
          descriptionId="pam-breakglass-release-description"
          returnFocusRef={returnFocus}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative w-full max-w-lg rounded-panel border border-border bg-card p-5 shadow-elevation2"
        >
          <h2 id="pam-breakglass-release-heading" className="text-title font-semibold">
            {t("admin.access.breakglass.releasedTitle", { target: released.result.checkout.target_id })}
          </h2>
          <p id="pam-breakglass-release-description" className="mt-1 text-sm text-muted-foreground">
            {t("admin.access.breakglass.releasedDescription", { deadline: formatDateTime(released.result.checkout.expires_at, policy) })}
          </p>
          <dl className="mt-3 grid gap-2 text-sm">
            {released.account.username ? (
              <>
                <dt className="font-medium">{t("admin.access.breakglass.username")}</dt>
                <dd>{released.account.username}</dd>
              </>
            ) : null}
            <dt className="font-medium">{t("admin.access.breakglass.password")}</dt>
            <dd>
              <CredentialChip value={released.account.password ?? ""} label={t("admin.access.breakglass.password")} fullValue />
            </dd>
            {released.account.totp_code ? (
              <>
                <dt className="font-medium">{t("admin.access.breakglass.totpCode")}</dt>
                <dd>
                  <CredentialChip value={released.account.totp_code} label={t("admin.access.breakglass.totpCode")} fullValue />
                  {released.account.totp_valid_until ? (
                    <span className="ml-2 text-muted-foreground">
                      {t("admin.access.breakglass.totpValidUntil", { until: formatDateTime(released.account.totp_valid_until, policy) })}
                    </span>
                  ) : null}
                </dd>
              </>
            ) : null}
            {released.result.hardware_key_holders?.length ? (
              <>
                <dt className="font-medium">{t("admin.access.breakglass.keyHolders")}</dt>
                <dd>{released.result.hardware_key_holders.join(", ")}</dd>
              </>
            ) : null}
          </dl>
          <div className="mt-3 flex justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() => void checkIn(released.result.checkout.request_id, released.result.checkout.target_id)}
            >
              {t("admin.access.breakglass.checkIn")}
            </Button>
            <Button type="button" onClick={() => setReleased(null)}>
              {t("admin.access.breakglass.close")}
            </Button>
          </div>
        </Dialog>
      ) : null}
    </section>
  );
}
