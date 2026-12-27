import { receivedText } from "@/lib/receivedText";
import { type FormEvent, useState } from "react";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useCan } from "@/components/rbac";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type NHIReviewCampaign, type NHIReviewItem } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";

// Q1: access reviews that act. A review can be built from what trstctl records
// instead of a hand-typed list, a revoke decision revokes the credential once
// and its item closes only on evidence, and a keep decision renews the owner's
// attestation with a next review date.
type Source = "people_and_keys" | "graph_reachers" | "stale_owner_attestation" | "pam_accounts";

export function AccessReviewGenerate({ onGenerated }: { onGenerated: (campaignId: string) => void }) {
  const { t } = useTranslation();
  const canWrite = useCan("access:write");
  const [form, setForm] = useState({ name: "", source: "graph_reachers" as Source, target: "", olderThanDays: "", reviewer: "" });
  const [pendingKey, setPendingKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [coverage, setCoverage] = useState<string | null>(null);
  if (!canWrite) return null;

  // A changed request is a new request: it never reuses the last key.
  const change = (patch: Partial<typeof form>) => {
    setForm((current) => ({ ...current, ...patch }));
    setPendingKey(null);
  };

  async function generate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    setCoverage(null);
    const key = pendingKey ?? crypto.randomUUID();
    setPendingKey(key);
    try {
      const days = Number(form.olderThanDays);
      const result = await api.generateNHIReviewCampaign(
        {
          name: form.name.trim(),
          source: form.source,
          ...(form.source === "graph_reachers"
            ? { target: form.target.trim() }
            : form.source === "stale_owner_attestation" && days > 0
              ? { older_than_days: days }
              : {}),
          ...(form.reviewer.trim() ? { reviewer_subject: form.reviewer.trim() } : {}),
        },
        key,
      );
      setPendingKey(null);
      setMessage(t("policy.nhiReview.generate.done", { count: result.campaign.item_count }));
      setCoverage(result.coverage?.note ?? null);
      onGenerated(result.campaign.id);
    } catch (cause) {
      setMessage(apiProblemMessage(cause, t("policy.nhiReview.generate.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      aria-labelledby="nhi-review-generate-heading"
      className="grid gap-3 rounded-md border border-border p-4 text-sm lg:grid-cols-6"
      onSubmit={(event) => void generate(event)}
    >
      <div className="lg:col-span-6">
        <h3 id="nhi-review-generate-heading" className="font-semibold">
          {t("policy.nhiReview.generate.heading")}
        </h3>
        <p className="mt-1 text-muted-foreground">{t("policy.nhiReview.generate.help")}</p>
      </div>
      <Field label={t("policy.nhiReview.generate.name")} className="lg:col-span-2">
        {(control) => <Input {...control} value={form.name} onChange={(event) => change({ name: event.target.value })} />}
      </Field>
      <Field label={t("policy.nhiReview.generate.source")} className="lg:col-span-2">
        {(control) => (
          <Select {...control} value={form.source} onChange={(event) => change({ source: event.target.value as Source })}>
            <option value="people_and_keys">{t("policy.nhiReview.generate.sourcePeople")}</option>
            <option value="graph_reachers">{t("policy.nhiReview.generate.sourceGraph")}</option>
            <option value="stale_owner_attestation">{t("policy.nhiReview.generate.sourceStale")}</option>
            <option value="pam_accounts">{t("policy.nhiReview.generate.sourcePAM")}</option>
          </Select>
        )}
      </Field>
      <Field label={t("policy.nhiReview.generate.reviewer")} className="lg:col-span-2">
        {(control) => <Input {...control} value={form.reviewer} onChange={(event) => change({ reviewer: event.target.value })} />}
      </Field>
      {form.source === "graph_reachers" ? (
        <Field label={t("policy.nhiReview.generate.target")} className="lg:col-span-4">
          {(control) => (
            <Input
              {...control}
              value={form.target}
              placeholder={t("policy.nhiReview.generate.targetPlaceholder")}
              onChange={(event) => change({ target: event.target.value })}
            />
          )}
        </Field>
      ) : form.source === "people_and_keys" ? (
        <p className="text-muted-foreground lg:col-span-4">{t("policy.nhiReview.generate.peopleHelp")}</p>
      ) : form.source === "pam_accounts" ? (
        <p className="text-muted-foreground lg:col-span-4">{t("policy.nhiReview.generate.pamHelp")}</p>
      ) : (
        <Field label={t("policy.nhiReview.generate.olderThanDays")} className="lg:col-span-4">
          {(control) => (
            <Input {...control} type="number" min={1} value={form.olderThanDays} onChange={(event) => change({ olderThanDays: event.target.value })} />
          )}
        </Field>
      )}
      <div className="flex items-end lg:col-span-2">
        <Button className="w-full" type="submit" disabled={busy || !form.name.trim() || (form.source === "graph_reachers" && !form.target.trim())}>
          {t("policy.nhiReview.generate.action")}
        </Button>
      </div>
      {message ? (
        <p role="status" className="lg:col-span-6">
          {message}
        </p>
      ) : null}
      {coverage ? <p className="text-muted-foreground lg:col-span-6">{t("policy.nhiReview.generate.coverage", { note: coverage })}</p> : null}
    </form>
  );
}

// The references of a person's reach, written by the certification campaign:
// type, target, role, state, approvers, approval ID and day, joined by "|".
const REACH_PREFIX = "pam-reach:";
const REACH_PERIOD_PREFIX = "pam-reach-period:";
const REACH_EMERGENCY_PREFIX = "pam-reach-emergency:";
const REACH_MORE_PREFIX = "pam-reach-more:";
// A person for whom the review had no item of their own: name, how many, and "emergency".
const REACH_PERSON_PREFIX = "pam-reach-person:";

interface ReachLine {
  kind: string;
  target: string;
  role: string;
  state: string;
  approvers: string;
  approval: string;
  date: string;
}

function parseReach(raw: string): ReachLine {
  const [kind = "", target = "", role = "", state = "", approvers = "", approval = "", date = ""] = raw.split("|");
  return { kind, target, role, state, approvers: approvers.split(",").filter(Boolean).join(", "), approval, date };
}

function reachMessage(line: ReachLine) {
  if (!line.approvers) return "policy.nhiReview.reach.lineWithoutApproval";
  return line.role ? "policy.nhiReview.reach.line" : "policy.nhiReview.reach.lineWithoutRole";
}

function periodNote(raw: string, several: boolean, t: ReturnType<typeof useTranslation>["t"]): string {
  const [from = "", to = ""] = raw.split("/");
  return t(several ? "policy.nhiReview.reach.peoplePeriod" : "policy.nhiReview.reach.period", { from, to });
}

function personNote(raw: string, t: ReturnType<typeof useTranslation>["t"]): string {
  const [name = "", count = "0", emergency = ""] = raw.split("|");
  return t(emergency ? "policy.nhiReview.reach.personEmergency" : "policy.nhiReview.reach.person", { name, count: Number(count) });
}

// AccessReviewOutcome says what a decision did: for a revoke, whether trstctl
// requested the credential's revoke, left it to its own revocation, failed, or
// closed the item on evidence; for a keep, the next review date.
// Q1-L8: an item built from the access graph names what a dynamic-secret
// lease's login holds inside its target, as the leader last read it (G2), in
// graph:rights references; they read as their own line, the other references
// as before.
export function AccessReviewItemEvidence({ refs }: { refs: string[] }) {
  const { t, formatDateTime } = useTranslation();
  const plain: string[] = [];
  const reach: ReachLine[] = [];
  let reachPeriod = "";
  const reachTail: string[] = [];
  const rights = { login: "", grants: "", read: "", unknown: "", notRead: false };
  for (const ref of refs) {
    if (ref.startsWith("graph:rights-login:")) rights.login = ref.slice("graph:rights-login:".length);
    else if (ref.startsWith("graph:rights-read:")) rights.read = ref.slice("graph:rights-read:".length);
    else if (ref.startsWith("graph:rights-unknown:")) rights.unknown = ref.slice("graph:rights-unknown:".length);
    else if (ref === "graph:rights-not-read") rights.notRead = true;
    else if (ref.startsWith("graph:rights:")) rights.grants = ref.slice("graph:rights:".length);
    else if (ref.startsWith(REACH_PREFIX)) reach.push(parseReach(ref.slice(REACH_PREFIX.length)));
    else if (ref.startsWith(REACH_PERSON_PREFIX)) reachTail.push(personNote(ref.slice(REACH_PERSON_PREFIX.length), t));
    else if (ref.startsWith(REACH_PERIOD_PREFIX))
      reachPeriod = periodNote(
        ref.slice(REACH_PERIOD_PREFIX.length),
        refs.some((other) => other.startsWith(REACH_PERSON_PREFIX)),
        t,
      );
    else if (ref.startsWith(REACH_EMERGENCY_PREFIX)) reachTail.push(t("policy.nhiReview.reach.emergency", { count: ref.slice(REACH_EMERGENCY_PREFIX.length) }));
    else if (ref.startsWith(REACH_MORE_PREFIX)) reachTail.push(t("policy.nhiReview.reach.more", { count: ref.slice(REACH_MORE_PREFIX.length) }));
    else plain.push(ref);
  }
  let line: string | null = null;
  if (rights.grants) {
    line = t("policy.nhiReview.rights.held", {
      login: rights.login || "-",
      grants: rights.grants,
      time: rights.read ? formatDateTime(rights.read) : "-",
    });
  } else if (rights.unknown) {
    line = t("policy.nhiReview.rights.unknown", { reason: rights.unknown });
  } else if (rights.notRead) {
    line = t("policy.nhiReview.rights.notRead");
  }
  return (
    <>
      {plain.length > 0 ? <p>{plain.join(", ")}</p> : null}
      {reach.length > 0 || reachPeriod || reachTail.length > 0 ? (
        <div className="grid gap-1 text-xs">
          {reachPeriod ? <p className="font-medium">{reachPeriod}</p> : null}
          {reach.length > 0 ? (
            <ul className="grid gap-1">
              {reach.map((line) => (
                <li key={`${line.approval}-${line.target}-${line.role}`} className="break-words">
                  {t(reachMessage(line), { ...line })}
                </li>
              ))}
            </ul>
          ) : null}
          {reachTail.map((line) => (
            <p key={line} className="font-medium">
              {line}
            </p>
          ))}
        </div>
      ) : null}
      {line ? <p className="mt-1 text-xs">{line}</p> : null}
    </>
  );
}

export function AccessReviewOutcome({
  item,
  campaignId,
  onRetried,
}: {
  item: NHIReviewItem;
  campaignId?: string;
  onRetried?: (campaign: NHIReviewCampaign) => void;
}) {
  const { t, formatDate } = useTranslation();
  if (item.status === "certified" && item.next_review_at) {
    return <p className="mt-1 text-xs text-muted-foreground">{t("policy.nhiReview.outcome.nextReview", { date: formatDate(item.next_review_at) })}</p>;
  }
  if (item.status !== "revoked" || !item.revocation_status) return null;
  const label = {
    requested: t("policy.nhiReview.outcome.requested"),
    manual: t("policy.nhiReview.outcome.manual"),
    failed: t("policy.nhiReview.outcome.failed"),
    // Q1-L3: an item also closes when trstctl no longer holds the credential.
    closed: item.closed_as === "gone" ? t("policy.nhiReview.outcome.gone") : t("policy.nhiReview.outcome.closed"),
  }[item.revocation_status];
  return (
    <div className="mt-1 text-xs">
      <p className={item.revocation_status === "failed" ? "font-medium text-destructive" : "font-medium"}>{label}</p>
      <p className="break-words text-muted-foreground">{item.revocation_status === "closed" ? item.closing_evidence : item.revocation_detail}</p>
      {item.revocation_status === "failed" ? <AccessReviewRetry campaignId={campaignId} item={item} onRetried={onRetried} /> : null}
    </div>
  );
}

// AccessReviewRetry (Q1-L2) retries a failed revocation. trstctl retries on
// its own for a week, waiting longer each time; an operator who fixed the
// cause retries now, with a reason. A network retry of the same click reuses
// its key, so it never makes a second attempt.
function AccessReviewRetry({ campaignId, item, onRetried }: { campaignId?: string; item: NHIReviewItem; onRetried?: (campaign: NHIReviewCampaign) => void }) {
  const { t } = useTranslation();
  const canWrite = useCan("access:write");
  const [reason, setReason] = useState("");
  const [pendingKey, setPendingKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const auto = <p className="mt-1 text-muted-foreground">{t("policy.nhiReview.outcome.autoRetry")}</p>;
  if (!canWrite || !campaignId || !onRetried) return auto;

  async function retry() {
    if (!campaignId || !onRetried) return;
    const key = pendingKey ?? crypto.randomUUID();
    setPendingKey(key);
    setBusy(true);
    setError(null);
    try {
      const campaign = await api.retryNHIReviewRevocation(campaignId, item.item_id, { reason: reason.trim() }, key);
      setPendingKey(null);
      setReason("");
      onRetried(campaign);
    } catch (cause) {
      setError(apiProblemMessage(cause, t("policy.nhiReview.outcome.retryFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mt-2 grid max-w-sm gap-2">
      {auto}
      <Field label={t("policy.nhiReview.outcome.retryReason")} controlId={`nhi-review-retry-${item.item_id}`}>
        {(control) => (
          <Input
            {...control}
            value={reason}
            maxLength={200}
            onChange={(event) => {
              setReason(event.target.value);
              setPendingKey(null);
            }}
          />
        )}
      </Field>
      <Button type="button" size="sm" variant="outline" disabled={busy || !reason.trim()} onClick={() => void retry()}>
        {t("policy.nhiReview.outcome.retry")}
      </Button>
      {error ? (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}

// AccessReviewSignedResult (A276) downloads a completed campaign's result
// with the audit key's signature over it, for evidence kept outside
// trstctl; verify it with the audit verification keys.
export function AccessReviewSignedResult({ campaignId, completed }: { campaignId: string; completed: boolean }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  if (!completed) return null;

  async function download() {
    setBusy(true);
    setMessage(null);
    try {
      const signed = await api.nhiReviewResult(campaignId);
      const blob = new Blob([receivedText(signed)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `access-certification-${campaignId}.json`;
      link.click();
      URL.revokeObjectURL(url);
      setMessage(t("policy.nhiReview.result.downloaded"));
    } catch (cause) {
      setMessage(apiProblemMessage(cause, t("policy.nhiReview.result.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mt-3 flex flex-wrap items-center gap-3">
      <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void download()}>
        {t("policy.nhiReview.result.download")}
      </Button>
      {message ? (
        <p role="status" className="text-sm">
          {message}
        </p>
      ) : null}
    </div>
  );
}
