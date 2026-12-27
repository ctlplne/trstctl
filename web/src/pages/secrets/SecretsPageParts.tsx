import { useEffect, useState, type FormEvent, type ReactNode, type RefObject } from "react";
import { CapabilityTag } from "@/components/CapabilityTag";
import { Copy, Loader2, PlayCircle, ShieldCheck, X } from "lucide-react";
import { ErrorState, PermissionDeniedState, UnavailableState } from "@/components/StatePrimitives";
import type { CapabilityExecutionPosture } from "@/lib/capabilities";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { StepShell } from "@/components/wizard/StepShell";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { formatDateTime as formatDateTimePolicy } from "@/i18n/format";
import type { MessageKey } from "@/i18n/messages";
import {
  ApiError,
  type DynamicLease,
  type MachineLoginResponse,
  type Owner,
  type SecretApprovalAction,
  type SecretMeta,
  type SecretStoreCreatePreview,
  type SecretRepositoryScanPosture,
  type SecretRotationDueRun,
  type SecretRotationSchedule,
  type ThirdPartySecretScanPosture,
} from "@/lib/api";
import { StatusBadge } from "@/components/StatusBadge";
import { who } from "@/lib/people";

export { GrantSecretVerification } from "./GrantSecretVerification";

export function SecretStoreNotice({
  access,
  checkFailed,
  problem,
}: {
  access: CapabilityExecutionPosture;
  checkFailed: boolean;
  problem: { status: number; message: string } | null;
}) {
  const { t } = useTranslation();
  if (access.checking) return <p role="status">{t("capabilities.loading")}</p>;
  if (checkFailed || (access.enforced && access.state === "unknown")) {
    return <UnavailableState title={t("secrets.store.unknown")}>{t("secrets.store.refresh")}</UnavailableState>;
  }
  if (access.state === "denied" || (access.runnable && problem?.status === 403)) {
    return <PermissionDeniedState>{t("secrets.store.denied")}</PermissionDeniedState>;
  }
  if (!access.runnable) {
    if (access.unavailable?.code === "dependency_not_configured") {
      return (
        <UnavailableState title={t("secrets.store.off")}>
          <p>{access.unavailable.detail}</p>
          <p className="mt-2">{t("secrets.store.enable")}</p>
        </UnavailableState>
      );
    }
    return <UnavailableState title={t("secrets.store.absent")}>{access.unavailable?.detail}</UnavailableState>;
  }
  if (!problem) return null;
  if (problem.status === 401) return <PermissionDeniedState>{t("secrets.store.expired")}</PermissionDeniedState>;
  return (
    <UnavailableState title={t("source.secrets.api.unavailable.or.disabled.90f9a5c4b4")}>
      <p>{problem.message}</p>
      <p className="mt-2">{t("secrets.store.failed")}</p>
    </UnavailableState>
  );
}

export function NativeSecretCreateForm({
  name,
  value,
  ownerID,
  owners,
  busy,
  previewBusy,
  loadBlocked,
  preview,
  previewError,
  previewStale,
  nameRef,
  onNameChange,
  onValueChange,
  onOwnerChange,
  onReview,
  onCancel,
  onSubmit,
}: {
  name: string;
  value: string;
  ownerID: string;
  owners: Owner[];
  busy: boolean;
  previewBusy: boolean;
  loadBlocked: boolean;
  preview: SecretStoreCreatePreview | null;
  previewError: string | null;
  previewStale: boolean;
  nameRef: RefObject<HTMLInputElement | null>;
  onNameChange: (value: string) => void;
  onValueChange: (value: string) => void;
  onOwnerChange: (value: string) => void;
  onReview: () => Promise<void>;
  onCancel: () => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const { t } = useTranslation();
  const [step, setStep] = useState(0);

  useEffect(() => {
    if (preview) setStep(1);
  }, [preview]);

  const resetReview = (change: (next: string) => void, next: string) => {
    setStep(0);
    change(next);
  };
  const reviewDisabled = busy || previewBusy || loadBlocked || !name.trim() || !value || (owners.length > 0 && !ownerID);
  const steps = [
    {
      id: "details",
      label: t("secrets.store.detailsStep"),
      description: t("secrets.store.detailsStepHelp"),
      progressState: !reviewDisabled ? ("done" as const) : ("pending" as const),
    },
    {
      id: "review",
      label: t("secrets.store.reviewStep"),
      description: t("secrets.store.reviewStepHelp"),
      progressState: preview?.ready ? ("done" as const) : preview ? ("blocked" as const) : ("pending" as const),
    },
  ];

  return (
    <form aria-label={translateNow("source.create.secret.b72a982613")} onSubmit={onSubmit} className="grid gap-3">
      <StepShell
        steps={steps}
        currentIndex={step}
        nextDisabled={reviewDisabled}
        nextLabel={previewBusy ? t("secrets.store.previewBusy") : t("secrets.store.previewAction")}
        onNext={step === 0 ? () => void onReview() : undefined}
        onPrevious={step === 1 ? () => setStep(0) : undefined}
        progressLabel={t("secrets.store.createProgress")}
      >
        {step === 0 ? (
          <div className="grid gap-4 md:grid-cols-2">
            <Field controlId="secret-create-name" label={translateNow("source.secret.name.5cdf573b89")} required>
              {(control) => (
                <Input
                  {...control}
                  ref={nameRef}
                  value={name}
                  onChange={(event) => resetReview(onNameChange, event.target.value)}
                  placeholder={translateNow("source.app.db.password.917cb98f9d")}
                  required
                />
              )}
            </Field>
            <Field
              label={translateNow("source.owner.4b1b8aa360")}
              description={owners.length > 0 ? t("secrets.store.ownerHelp") : t("secrets.store.noOwnersHelp")}
              required={owners.length > 0}
            >
              {(control) => (
                <Select {...control} value={ownerID} onChange={(event) => resetReview(onOwnerChange, event.target.value)} required={owners.length > 0}>
                  <option value="">{owners.length > 0 ? t("secrets.store.chooseOwner") : t("secrets.store.unassignedOwner")}</option>
                  {owners.map((owner) => (
                    <option key={owner.id} value={owner.id}>
                      {owner.environment ? t("secrets.store.ownerOption", { name: owner.name, environment: owner.environment }) : owner.name}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field className="md:col-span-2" label={translateNow("source.secret.value.6ef47d9880")} description={t("secrets.store.valueHelp")} required>
              {(control) => <Input {...control} type="password" value={value} onChange={(event) => resetReview(onValueChange, event.target.value)} required />}
            </Field>
            {previewStale && <p className="text-sm text-warning md:col-span-2">{t("secrets.store.previewStale")}</p>}
            {previewError && (
              <div className="md:col-span-2">
                <ErrorState title={t("secrets.store.previewFailed")}>{previewError}</ErrorState>
              </div>
            )}
          </div>
        ) : preview ? (
          <section aria-label={t("secrets.store.previewLabel")} className="grid gap-4 rounded-control border border-border bg-background p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="font-semibold">{preview.ready ? t("secrets.store.previewReady") : t("secrets.store.previewBlocked")}</h3>
                <p className="mt-1 text-sm text-muted-foreground">{t("secrets.store.previewNoEffects")}</p>
              </div>
              <StatusBadge
                value={preview.ready ? "ready" : "blocked"}
                label={preview.ready ? t("secrets.store.ready") : t("secrets.store.blocked")}
                tone={preview.ready ? "success" : "warning"}
              />
            </div>
            <dl className="grid gap-3 text-sm md:grid-cols-3">
              <div>
                <dt className="text-muted-foreground">{t("secrets.store.previewName")}</dt>
                <dd className="break-all font-medium">{preview.name}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">{t("secrets.store.previewVersion")}</dt>
                <dd className="font-medium">{t("secrets.store.previewVersionValue", { version: preview.next_version })}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">{t("secrets.store.previewPermission")}</dt>
                <dd className="font-mono text-xs">{preview.required_permission}</dd>
              </div>
            </dl>
            {preview.blockers.length > 0 && (
              <div>
                <h4 className="font-medium">{t("secrets.store.previewBlockers")}</h4>
                <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-destructive">
                  {preview.blockers.map((blocker) => (
                    <li key={blocker}>{blocker}</li>
                  ))}
                </ul>
              </div>
            )}
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <h4 className="font-medium">{t("secrets.store.previewChanges")}</h4>
                <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-muted-foreground">
                  {preview.execute_writes.map((change) => (
                    <li key={change}>{change}</li>
                  ))}
                </ul>
              </div>
              <div>
                <h4 className="font-medium">{t("secrets.store.previewRecovery")}</h4>
                <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-muted-foreground">
                  {preview.recovery_steps.map((recoveryStep) => (
                    <li key={recoveryStep}>{recoveryStep}</li>
                  ))}
                </ul>
              </div>
            </div>
            <p className="text-sm text-muted-foreground">{preview.secret_data_handling}</p>
            <p className="break-all font-mono text-xs text-muted-foreground">
              {t("secrets.store.previewFingerprint")}: {preview.request_fingerprint}
            </p>
          </section>
        ) : (
          <ErrorState title={t("secrets.store.previewFailed")}>{t("secrets.store.reviewRequired")}</ErrorState>
        )}
      </StepShell>
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="ghost" onClick={onCancel} disabled={busy || previewBusy}>
          {translateNow("source.cancel.19766ed6cc")}
        </Button>
        {step === 1 && (
          <Button type="submit" disabled={busy || previewBusy || !preview?.ready} loading={busy}>
            {t("secrets.store.createReviewed")}
          </Button>
        )}
      </div>
    </form>
  );
}

export type SecretApprovalQueueItem = {
  id: string;
  name: string;
  action: SecretApprovalAction;
  requestId: string;
  intentDigest: string;
  idempotencyKey: string;
  openedAt: string;
  /** The version the secret had when the change was asked for: a higher one shows that the change was written. */
  versionAtRequest?: number;
  status: "pending" | "approved" | "completed" | "closed";
  /** Why a request that will never be carried out ended, in a sentence for the person who asked. */
  ended?: string;
  approvals?: number;
  approver?: string;
  approver_person?: string;
  error?: string;
};

type Translate = ReturnType<typeof useTranslation>["t"];

export type SecretRotationDeferredEvidence = {
  schedule_id: string;
  reason: "approval_pending" | "command_in_flight" | "command_claimed" | "config_revision_unanchored";
  due_at: string;
  error?: string;
};

export const secretRotationDeferredReasonKeys = {
  approval_pending: "secrets.rotation.deferredReason.approvalPending",
  command_in_flight: "secrets.rotation.deferredReason.commandInFlight",
  command_claimed: "secrets.rotation.deferredReason.commandClaimed",
  config_revision_unanchored: "secrets.rotation.deferredReason.configRevisionUnanchored",
} as const;

const secretRotationDeferredReasons = new Set<SecretRotationDeferredEvidence["reason"]>([
  "approval_pending",
  "command_in_flight",
  "command_claimed",
  "config_revision_unanchored",
]);

const secretRotationTickSystemErrors = new Set([
  "scheduler operation was interrupted; retry this tick",
  "scheduler processing failed; retry this tick and inspect server logs",
  "scheduler tick lease expired before durable completion; the exact tick was terminalized as indeterminate and a new Idempotency-Key is required",
]);

const secretRotationDeferredErrors: Record<SecretRotationDeferredEvidence["reason"], string> = {
  approval_pending: "scheduled rotation is waiting for approval",
  command_in_flight: "scheduled rotation command is already in progress",
  command_claimed: "scheduled rotation command is already in progress",
  config_revision_unanchored: "schedule configuration must be re-saved before it can run",
};

const secretRotationGenericTerminalErrors = new Set([
  "application-secret approval is no longer usable",
  "no such secret",
  "resource not found",
  "approval requester cannot approve their own request",
  "approval request expired",
  "approval request superseded",
  "approval authority already consumed",
  "approval target version or state drifted",
  "approval request has not reached quorum",
  "connector rotation target is required",
  "secret sync target is not configured",
  "connector rotation old_ref must be version:<n>",
  "connector rotation old_ref does not name the current version",
  "scheduled rotation failed",
]);

const secretRotationUnsupportedErrors = new Set([
  "dynamic-lease rotation is unavailable until its issue, delivery, and predecessor retirement phases share one durable worker command",
  "scheduled static-provider rotation is unavailable until a durable worker owns stage, cutover, verification, rollback, and retirement",
  "scheduled static-provider rotation is unavailable: the provider does not allow static rotation",
  "scheduled rotation is unavailable",
]);

function recordValue(candidate: unknown): candidate is Record<string, unknown> {
  return candidate !== null && typeof candidate === "object" && !Array.isArray(candidate);
}

function secretRotationRunErrorIsClosed(status: unknown, detail: unknown): boolean {
  if (typeof status !== "string" || (detail !== undefined && typeof detail !== "string")) return false;
  if (detail === undefined || detail === "") return true;
  switch (status) {
    case "completed":
    case "queued":
      return false;
    case "delivery_failed":
      return detail === "connector delivery failed";
    case "rollback_failed":
      return detail === "scheduled rotation rollback failed";
    case "unsupported":
      return secretRotationUnsupportedErrors.has(detail);
    case "failed":
    case "rolled_back":
    case "retire_pending":
      return secretRotationGenericTerminalErrors.has(detail);
    default:
      return false;
  }
}

// The browser treats the API as an untrusted byte boundary too. This mirrors
// the server's closed durable vocabulary so a corrupted proxy/cache or an old
// retained receipt cannot turn provider text back into operator-visible copy.
export function secretRotationDueEvidenceHasClosedErrors(value: unknown): boolean {
  if (!recordValue(value) || !Array.isArray(value.runs) || !Array.isArray(value.deferred)) return false;
  if (
    value.system_error !== undefined &&
    (typeof value.system_error !== "string" || (value.system_error !== "" && !secretRotationTickSystemErrors.has(value.system_error)))
  ) {
    return false;
  }
  for (const candidate of value.runs) {
    if (!recordValue(candidate) || !recordValue(candidate.rotation)) return false;
    const runError = candidate.error ?? "";
    const rotationError = candidate.rotation.error ?? "";
    const rollbackError = candidate.rotation.rollback_error ?? "";
    if (
      !secretRotationRunErrorIsClosed(candidate.status, runError) ||
      !secretRotationRunErrorIsClosed(candidate.status, rotationError) ||
      runError !== rotationError ||
      (rollbackError !== "" && rollbackError !== "scheduled rotation rollback failed")
    ) {
      return false;
    }
  }
  for (const candidate of value.deferred) {
    if (!recordValue(candidate) || !secretRotationDeferredReasons.has(candidate.reason as SecretRotationDeferredEvidence["reason"])) {
      return false;
    }
    const detail = candidate.error ?? "";
    if (
      typeof detail !== "string" ||
      (detail !== "" && detail !== secretRotationDeferredErrors[candidate.reason as SecretRotationDeferredEvidence["reason"]])
    ) {
      return false;
    }
  }
  return true;
}

export type SecretRotationDueEvidence = SecretRotationDueRun & {
  scanned?: number;
  deferred?: SecretRotationDeferredEvidence[];
  run_limit_reached?: boolean;
  scan_limit_reached?: boolean;
  complete?: boolean;
  partial?: boolean;
  failed_schedule_id?: string;
  system_error?: string;
};

export type SecretRotationPartialReceipt = SecretRotationDueEvidence & {
  scanned: number;
  deferred: SecretRotationDeferredEvidence[];
  run_limit_reached: boolean;
  scan_limit_reached: boolean;
  complete: false;
  partial: boolean;
  system_error: string;
};

const secretRotationScheduleRunStatuses = new Set([
  "completed",
  "queued",
  "failed",
  "rolled_back",
  "rollback_failed",
  "retire_pending",
  "delivery_failed",
  "unsupported",
]);
const secretRotationUUIDPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// R-09: scheduler receipt decoding lives with the extracted Secrets page parts,
// not in the monolith. A 503 is renderable evidence only when it is the exact,
// bounded scheduler envelope; generic problem bodies must clear the prior tick.
export function parseSecretRotationPartialReceipt(error: unknown): SecretRotationPartialReceipt | null {
  if (!(error instanceof ApiError) || error.status !== 503) return null;

  let value: unknown;
  try {
    value = JSON.parse(error.body);
  } catch {
    return null;
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;

  const receipt = value as Record<string, unknown>;
  const runs = receipt.runs;
  const deferred = receipt.deferred;
  const ran = receipt.ran;
  const scanned = receipt.scanned;
  const systemError = receipt.system_error;
  if (
    typeof ran !== "number" ||
    !Number.isInteger(ran) ||
    ran < 0 ||
    ran > 50 ||
    typeof scanned !== "number" ||
    !Number.isInteger(scanned) ||
    scanned < 0 ||
    scanned > 500 ||
    !Array.isArray(runs) ||
    !Array.isArray(deferred) ||
    receipt.complete !== false ||
    typeof receipt.partial !== "boolean" ||
    typeof receipt.run_limit_reached !== "boolean" ||
    typeof receipt.scan_limit_reached !== "boolean" ||
    typeof systemError !== "string" ||
    systemError.trim() === "" ||
    (receipt.failed_schedule_id !== undefined &&
      (typeof receipt.failed_schedule_id !== "string" || !secretRotationUUIDPattern.test(receipt.failed_schedule_id)))
  ) {
    return null;
  }

  const stringField = (record: Record<string, unknown>, key: string) => typeof record[key] === "string" && record[key] !== "";
  const optionalStringField = (record: Record<string, unknown>, key: string) => record[key] === undefined || typeof record[key] === "string";
  const timestampField = (record: Record<string, unknown>, key: string) => stringField(record, key) && !Number.isNaN(Date.parse(record[key] as string));
  const uuidField = (record: Record<string, unknown>, key: string) => typeof record[key] === "string" && secretRotationUUIDPattern.test(record[key] as string);
  const validRun = (candidate: unknown) => {
    if (!recordValue(candidate) || !recordValue(candidate.rotation)) return false;
    const rotation = candidate.rotation;
    return (
      uuidField(candidate, "schedule_id") &&
      uuidField(candidate, "run_id") &&
      stringField(candidate, "status") &&
      secretRotationScheduleRunStatuses.has(candidate.status as string) &&
      timestampField(candidate, "ran_at") &&
      typeof candidate.reconciled === "boolean" &&
      optionalStringField(candidate, "error") &&
      stringField(rotation, "key") &&
      stringField(rotation, "old_ref") &&
      typeof rotation.new_ref === "string" &&
      typeof rotation.completed === "boolean" &&
      typeof rotation.queued === "boolean" &&
      typeof rotation.rolled_back === "boolean" &&
      typeof rotation.rollback_attempted === "boolean" &&
      typeof rotation.rollback_failed === "boolean" &&
      optionalStringField(rotation, "rollback_error") &&
      optionalStringField(rotation, "failed_phase") &&
      optionalStringField(rotation, "error")
    );
  };
  const validDeferred = (candidate: unknown) =>
    recordValue(candidate) &&
    uuidField(candidate, "schedule_id") &&
    typeof candidate.reason === "string" &&
    secretRotationDeferredReasons.has(candidate.reason as SecretRotationDeferredEvidence["reason"]) &&
    timestampField(candidate, "due_at") &&
    optionalStringField(candidate, "error");

  if (
    runs.length !== ran ||
    scanned < runs.length + deferred.length ||
    receipt.partial !== (runs.length > 0 || deferred.length > 0) ||
    (receipt.run_limit_reached === true && ran !== 50) ||
    (receipt.scan_limit_reached === true && scanned !== 500) ||
    !runs.every(validRun) ||
    !deferred.every(validDeferred) ||
    !secretRotationDueEvidenceHasClosedErrors(receipt)
  ) {
    return null;
  }
  return receipt as unknown as SecretRotationPartialReceipt;
}

// S-C19 (extracted per R-09 before editing the Secrets monolith): rotation
// schedules showed a next-run timestamp, which means the operator has to do
// date arithmetic in their head to notice that a rotation never happened. The
// served schedule already carries everything needed to say it outright:
// enabled, next_run_at, last_run_at, last_run_status.

export type RotationHealth = {
  /** Overdue: enabled, its next run is in the past, and nothing has run since. */
  overdue: boolean;
  /** How far past due, in whole days (0 when not overdue). */
  overdueDays: number;
  /** Stale: enabled and the last successful run is older than two intervals. */
  stale: boolean;
  /** Never run at all — a schedule that exists but has produced nothing. */
  neverRun: boolean;
  /** The last run failed, which is why the next one may not have happened. */
  lastRunFailed: boolean;
};

const DAY_MS = 24 * 60 * 60 * 1000;

export function rotationHealth(schedule: SecretRotationSchedule, now: Date = new Date()): RotationHealth {
  const neverRun = !schedule.last_run_at;
  const lastRunStatus = (schedule.last_run_status ?? "").toLowerCase();
  const lastRunFailed = ["failed", "rolled_back", "delivery_failed", "rollback_failed", "retire_pending"].includes(lastRunStatus);
  if (!schedule.enabled) {
    // A disabled schedule is a deliberate operator choice, never a finding.
    return { overdue: false, overdueDays: 0, stale: false, neverRun, lastRunFailed };
  }
  const nextRun = Date.parse(schedule.next_run_at ?? "");
  const overdue = Number.isFinite(nextRun) && nextRun < now.getTime();
  const overdueDays = overdue ? Math.floor((now.getTime() - nextRun) / DAY_MS) : 0;

  const lastRun = Date.parse(schedule.last_run_at ?? "");
  // Two intervals of silence is the signal: one missed run can be a worker
  // hiccup, two means the schedule is not actually rotating anything.
  const staleAfterMs = Math.max(schedule.interval_seconds, 1) * 2 * 1000;
  const stale = Number.isFinite(lastRun) ? now.getTime() - lastRun > staleAfterMs : overdue;

  return { overdue, overdueDays, stale, neverRun, lastRunFailed };
}

export function RotationHealthBadges({ schedule, now }: { schedule: SecretRotationSchedule; now?: Date }) {
  const health = rotationHealth(schedule, now);
  if (!health.overdue && !health.stale && !health.neverRun && !health.lastRunFailed) {
    return <span className="text-caption text-muted-foreground">{translateNow("secrets.rotationHealth.onTrack")}</span>;
  }
  return (
    <div className="flex flex-wrap gap-1">
      {health.overdue ? (
        <StatusBadge
          vocabulary="lifecycle"
          value="overdue"
          label={
            health.overdueDays > 0
              ? translateNow("secrets.rotationHealth.overdueDays", { days: String(health.overdueDays) })
              : translateNow("secrets.rotationHealth.overdue")
          }
          tone="critical"
        />
      ) : null}
      {health.stale && !health.overdue ? (
        <StatusBadge vocabulary="lifecycle" value="stale" label={translateNow("secrets.rotationHealth.stale")} tone="warning" />
      ) : null}
      {health.neverRun ? <StatusBadge vocabulary="lifecycle" value="never_run" label={translateNow("secrets.rotationHealth.neverRun")} tone="warning" /> : null}
      {health.lastRunFailed ? (
        <StatusBadge vocabulary="lifecycle" value="failed" label={translateNow("secrets.rotationHealth.lastRunFailed")} tone="critical" />
      ) : null}
    </div>
  );
}

export function RevealPanel({ title, value, children, onDismiss }: { title: string; value: string; children: ReactNode; onDismiss: () => void }) {
  const [copyState, setCopyState] = useState<"idle" | "writing" | "copied" | "failed">("idle");
  async function copyValue() {
    setCopyState("writing");
    try {
      if (!navigator.clipboard?.writeText) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(value);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  }
  return (
    <div className="ui-panel grid gap-3 p-3 text-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="font-medium">{title}</p>
          <p className="mt-1 text-muted-foreground">{children}</p>
        </div>
        <Button type="button" variant="ghost" size="sm" onClick={onDismiss}>
          <X className="h-4 w-4" aria-hidden="true" />
          {translateNow("source.dismiss.48845bff33")}
        </Button>
      </div>
      <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-sm bg-muted px-3 py-2 font-mono text-xs">{value}</pre>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="outline" disabled={copyState === "writing"} onClick={() => void copyValue()}>
          <Copy className="h-4 w-4" aria-hidden="true" />
          {translateNow("source.copy.once.acfaa3d4d6")}
        </Button>
        {copyState === "copied" && (
          <span role="status" className="text-xs text-muted-foreground">
            {translateNow("source.copied.from.this.reveal.panel.0707425cf6")}
          </span>
        )}
        {copyState === "failed" && (
          <span role="alert" className="text-xs text-status-warning">
            {translateNow("secrets.developer.copyFailed")}
          </span>
        )}
      </div>
    </div>
  );
}

export function Snippet({ title, text }: { title: string; text: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);

  async function copySnippet() {
    setCopied(false);
    setCopyFailed(false);
    try {
      if (!navigator.clipboard?.writeText) throw new Error("clipboard unavailable");
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopyFailed(true);
    }
  }

  return (
    <div className="ui-panel grid gap-2 p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium">{title}</p>
        <Button type="button" size="sm" variant="outline" onClick={() => void copySnippet()} aria-label={t("secrets.developer.copySnippet", { title })}>
          <Copy className="h-4 w-4" aria-hidden="true" />
          {t("secrets.developer.copy")}
        </Button>
      </div>
      <pre className="overflow-x-auto whitespace-pre-wrap rounded-sm bg-muted px-3 py-2 font-mono text-xs">{text}</pre>
      {copied && (
        <p role="status" className="text-xs text-status-success">
          {t("secrets.developer.copied")}
        </p>
      )}
      {copyFailed && (
        <p role="alert" className="text-xs text-destructive">
          {t("secrets.developer.copyFailed")}
        </p>
      )}
    </div>
  );
}

function shellQuoteArgument(value: string): string {
  if (/^[A-Za-z0-9_./:=?&%+,@-]+$/.test(value)) return value;
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

export function formatCommandArgv(argv: string[]): string {
  return argv.map(shellQuoteArgument).join(" ");
}

export function MachineSession({ session }: { session: MachineLoginResponse }) {
  return (
    <dl className="ui-panel grid gap-2 p-3 text-sm md:grid-cols-2">
      <div>
        <dt className="font-medium text-muted-foreground">{translateNow("source.session.id.cb9ac5c561")}</dt>
        <dd className="break-all font-mono text-xs">{session.session_id}</dd>
      </div>
      <div>
        <dt className="font-medium text-muted-foreground">{translateNow("source.principal.afc19f1734")}</dt>
        <dd>{session.principal}</dd>
      </div>
      <div>
        <dt className="font-medium text-muted-foreground">{translateNow("source.method.52a0f9b65b")}</dt>
        <dd>{session.method}</dd>
      </div>
      <div>
        <dt className="font-medium text-muted-foreground">{translateNow("source.expires.f6725f3af0")}</dt>
        <dd>{formatDate(session.expires_at)}</dd>
      </div>
      <div className="md:col-span-2">
        <dt className="font-medium text-muted-foreground">{translateNow("source.scopes.0d5644ff52")}</dt>
        <dd>{session.scopes.join(", ") || translateNow("source.no.scopes.f466129b86")}</dd>
      </div>
    </dl>
  );
}

/** Whose native expiry a lease carries (OD-5); a lease read before the
 * server named it, with an expiry, is an AWS session's. */
export function nativeExpiryKind(lease: DynamicLease): DynamicLease["native_expiry_kind"] {
  return lease.native_expiry_kind ?? (lease.native_expires_at ? "aws_session" : undefined);
}

function recordedLeaseTime(value?: string): value is string {
  return !!value && new Date(value).getUTCFullYear() > 1;
}

export function hasRemovalReceipt(lease: DynamicLease | null | undefined) {
  return lease?.state === "revoked" && lease.revocation_status === "completed" && recordedLeaseTime(lease.revocation_completed_at);
}

export function DynamicLeaseMetadata({ lease }: { lease: DynamicLease }) {
  const awsLease = nativeExpiryKind(lease) === "aws_session";
  const { formatDateTime } = useTranslation();
  const leaseTime = (value?: string) => {
    if (!recordedLeaseTime(value)) return "—";
    return (
      <time dateTime={value} title={value}>
        {formatDateTime(value, undefined, { timeStyle: "long" })}
      </time>
    );
  };
  return (
    <div className="space-y-3">
      <div className="space-y-2 rounded-control border border-border bg-muted/40 p-3">
        <h4 className="font-semibold">{translateNow("source.state.a3b50c4767")}</h4>
        <dl className="grid gap-2 md:grid-cols-3">
          <div>
            <dt className="font-medium text-muted-foreground">{translateNow("secrets.dynamic.localState")}</dt>
            <dd>{lease.state}</dd>
          </div>
          {lease.state === "revoked" && lease.revoked_at && (
            <div>
              <dt className="font-medium text-muted-foreground">{translateNow("secrets.dynamic.closedAt")}</dt>
              <dd>{leaseTime(lease.revoked_at)}</dd>
            </div>
          )}
          <div>
            <dt className="font-medium text-muted-foreground">{translateNow(completedAtLabel(lease, awsLease))}</dt>
            <dd>{leaseTime(lease.revocation_completed_at)}</dd>
          </div>
        </dl>
      </div>
      <dl className="grid gap-2 md:grid-cols-2">
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.lease.id.9730377afc")}</dt>
          <dd className="break-all font-mono text-xs">{lease.id}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.provider.472590ae97")}</dt>
          <dd>{lease.provider}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.role.14736a2eb9")}</dt>
          <dd>{lease.role}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">
            {lease.state === "pending" || lease.state === "failed" ? translateNow("secrets.history.requestTime") : translateNow("source.issued.0221e48751")}
          </dt>
          <dd>{leaseTime(lease.issued_at)}</dd>
        </div>
        {lease.requested_by ? (
          <div>
            <dt className="font-medium text-muted-foreground">{translateNow("secrets.dynamic.requestedBy")}</dt>
            <dd className="break-all">{who(lease.requested_by, lease.requested_by_person)}</dd>
          </div>
        ) : null}
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("secrets.dynamic.revocationDeadline")}</dt>
          <dd>{leaseTime(lease.expires_at)}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("secrets.dynamic.renewalCeiling")}</dt>
          <dd>{leaseTime(lease.hard_expires_at)}</dd>
        </div>
        {lease.native_expires_at && (
          <div>
            <dt className="font-medium text-muted-foreground">
              {translateNow(
                lease.role_chaining ? "secrets.dynamic.chainedSessionsEndBy" : awsLease ? "secrets.dynamic.nativeExpiresAt" : "secrets.dynamic.tokenExpiresAt",
              )}
            </dt>
            <dd>{leaseTime(lease.native_expires_at)}</dd>
          </div>
        )}
      </dl>
    </div>
  );
}

export function RepositoryScanPosture({ posture }: { posture: SecretRepositoryScanPosture }) {
  const { t } = useTranslation();
  return (
    <div className="ui-panel grid min-w-0 max-w-full grid-cols-[minmax(0,1fr)] gap-3 p-comfortable text-sm">
      <div className="flex min-w-0 flex-wrap items-center gap-3">
        <CapabilityTag value={posture.capability} className="rounded-md bg-status-success/10 px-2 py-1 font-mono text-xs text-status-success" />
        <span className="font-medium">{posture.served ? t("secrets.repoScan.active") : t("secrets.repoScan.unavailable")}</span>
        <span className="text-muted-foreground">{t("secrets.repoScan.ruleFloor", { scanner: posture.scanner, rules: posture.minimum_rules_active })}</span>
      </div>
      <div className="min-w-0 max-w-full overflow-x-auto">
        <table className="ui-table min-w-208">
          <caption className="sr-only">{t("secrets.repoScan.providerCaption")}</caption>
          <thead>
            <tr>
              <th scope="col">{t("secrets.repoScan.provider")}</th>
              <th scope="col">{t("secrets.repoScan.triggers")}</th>
              <th scope="col">{t("secrets.repoScan.ingress")}</th>
              <th scope="col">{t("secrets.repoScan.outbox")}</th>
            </tr>
          </thead>
          <tbody>
            {posture.providers.map((provider) => (
              <tr key={provider.id} className="align-top">
                <td className="font-medium">{provider.name}</td>
                <td>{provider.realtime_triggers.join(", ")}</td>
                <td>{provider.ingest_mode}</td>
                <td>{provider.outbox_mode}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <dl className="grid min-w-0 gap-3 md:grid-cols-2">
        <div>
          <dt className="font-medium text-muted-foreground">{t("secrets.repoScan.webhookPaths")}</dt>
          <dd className="mt-1 grid min-w-0 gap-1 break-all font-mono text-xs">
            {posture.webhook_paths.map((path) => (
              <span key={path}>{path}</span>
            ))}
          </dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("secrets.repoScan.eventFlow")}</dt>
          <dd className="mt-1 grid min-w-0 gap-1 break-all font-mono text-xs">
            {posture.event_flow.map((event) => (
              <span key={event}>{event}</span>
            ))}
          </dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("secrets.repoScan.releaseGates")}</dt>
          <dd className="mt-1">{posture.release_gates.map((gate) => gate.id).join(", ")}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("secrets.repoScan.residuals")}</dt>
          <dd className="mt-1">{posture.residuals.join(" ")}</dd>
        </div>
      </dl>
    </div>
  );
}

export function ThirdPartyScanPosture({ posture }: { posture: ThirdPartySecretScanPosture }) {
  const { t } = useTranslation();
  return (
    <div className="ui-panel grid min-w-0 max-w-full grid-cols-[minmax(0,1fr)] gap-3 p-comfortable text-sm">
      <div className="flex min-w-0 flex-wrap items-center gap-3">
        <CapabilityTag value={posture.capability} className="rounded-md bg-status-success/10 px-2 py-1 font-mono text-xs text-status-success" />
        <span className="font-medium">{posture.served ? t("secrets.thirdPartyScan.active") : t("secrets.thirdPartyScan.unavailable")}</span>
        <span className="text-muted-foreground">{t("secrets.repoScan.ruleFloor", { scanner: posture.scanner, rules: posture.minimum_rules_active })}</span>
      </div>
      <div className="min-w-0 max-w-full overflow-x-auto">
        <table className="ui-table min-w-208">
          <caption className="sr-only">{t("secrets.thirdPartyScan.providerCaption")}</caption>
          <thead>
            <tr>
              <th scope="col">{t("secrets.repoScan.provider")}</th>
              <th scope="col">{t("secrets.thirdPartyScan.artifactKinds")}</th>
              <th scope="col">{t("secrets.repoScan.ingress")}</th>
              <th scope="col">{t("secrets.repoScan.outbox")}</th>
            </tr>
          </thead>
          <tbody>
            {posture.providers.map((provider) => (
              <tr key={provider.id} className="align-top">
                <td className="font-medium">{provider.name}</td>
                <td>{provider.artifact_kinds.join(", ")}</td>
                <td>{provider.ingest_mode}</td>
                <td>{provider.outbox_mode}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <dl className="grid min-w-0 gap-3 md:grid-cols-2">
        <div>
          <dt className="font-medium text-muted-foreground">{t("secrets.thirdPartyScan.ingestPaths")}</dt>
          <dd className="mt-1 grid min-w-0 gap-1 break-all font-mono text-xs">
            {posture.ingest_paths.map((path) => (
              <span key={path}>{path}</span>
            ))}
          </dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("secrets.repoScan.eventFlow")}</dt>
          <dd className="mt-1 grid min-w-0 gap-1 break-all font-mono text-xs">
            {posture.event_flow.map((event) => (
              <span key={event}>{event}</span>
            ))}
          </dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("secrets.repoScan.releaseGates")}</dt>
          <dd className="mt-1">{posture.release_gates.map((gate) => gate.id).join(", ")}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("secrets.repoScan.residuals")}</dt>
          <dd className="mt-1">{posture.residuals.join(" ")}</dd>
        </div>
      </dl>
    </div>
  );
}

export function SecretApprovalQueue({
  items,
  busyKey,
  canRetry,
  onApprove,
  onRetry,
}: {
  items: SecretApprovalQueueItem[];
  busyKey: string | null;
  canRetry: (item: SecretApprovalQueueItem) => boolean;
  onApprove: (item: SecretApprovalQueueItem) => void;
  onRetry: (item: SecretApprovalQueueItem) => void;
}) {
  const { t } = useTranslation();
  return (
    <div className="ui-panel grid gap-3 p-comfortable">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="text-title font-semibold">{t("secrets.approvals.heading")}</h3>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.approvals.description")}</p>
        </div>
        <span className="text-xs font-medium text-muted-foreground">{t("secrets.approvals.badge")}</span>
      </div>
      {items.length === 0 ? (
        <p className="rounded-control border border-border bg-muted/30 px-3 py-2 text-sm text-muted-foreground">{t("secrets.approvals.empty")}</p>
      ) : (
        <div className="grid gap-2" role="list" aria-label={t("secrets.approvals.listLabel")}>
          {items.map((item) => {
            const approveBusy = busyKey === `${item.id}:approve`;
            const retryBusy = busyKey === `${item.id}:retry`;
            const retryReady = canRetry(item);
            const actionLabel = secretApprovalActionLabel(item.action, t);
            return (
              <article key={item.id} role="listitem" className="grid gap-3 rounded-md border border-border bg-background p-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <p className="font-medium">
                      {actionLabel} - {item.name}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {t("secrets.approvals.openedStatus", { openedAt: formatDate(item.openedAt), status: secretApprovalStatusLabel(item, t) })}
                    </p>
                  </div>
                  <span className="rounded-control border border-border px-2 py-1 text-xs font-semibold text-muted-foreground">{item.status}</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    aria-label={t("secrets.approvals.approveAction", { action: actionLabel, name: item.name })}
                    disabled={approveBusy || retryBusy || item.status === "completed" || item.status === "closed"}
                    onClick={() => onApprove(item)}
                  >
                    {approveBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <ShieldCheck className="h-4 w-4" aria-hidden="true" />}
                    {t("secrets.approvals.approve")}
                  </Button>
                  {item.action === "rotate" ? null : (
                    <Button
                      type="button"
                      size="sm"
                      disabled={approveBusy || retryBusy || !retryReady}
                      aria-label={t("secrets.approvals.retryAction", { action: actionLabel, name: item.name })}
                      onClick={() => onRetry(item)}
                    >
                      {retryBusy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <PlayCircle className="h-4 w-4" aria-hidden="true" />}
                      {t("secrets.approvals.retry")}
                    </Button>
                  )}
                </div>
                {item.ended ? (
                  <p role="status" className="text-sm">
                    {item.ended}
                  </p>
                ) : null}
                {item.action === "rotate" && item.status !== "completed" && item.status !== "closed" ? (
                  <p role="status" className="text-sm text-muted-foreground">
                    {t("secrets.approvals.rotateWaits")}
                  </p>
                ) : null}
                {item.error && <ErrorState title={t("secrets.approvals.errorTitle")}>{item.error}</ErrorState>}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function defaultThirdPartyProviders(): ThirdPartySecretScanPosture["providers"] {
  return [
    { id: "cicd_log", name: "CI/CD logs", artifact_kinds: ["ci_cd_log"], ingest_mode: "", secret_handling: "", outbox_mode: "" },
    {
      id: "container_registry",
      name: "Container registry exports",
      artifact_kinds: ["container_registry_export"],
      ingest_mode: "",
      secret_handling: "",
      outbox_mode: "",
    },
    { id: "slack", name: "Slack exports", artifact_kinds: ["slack_export"], ingest_mode: "", secret_handling: "", outbox_mode: "" },
    { id: "jira", name: "Jira exports", artifact_kinds: ["jira_export"], ingest_mode: "", secret_handling: "", outbox_mode: "" },
    { id: "teams", name: "Microsoft Teams channel messages", artifact_kinds: ["teams_export"], ingest_mode: "", secret_handling: "", outbox_mode: "" },
    { id: "confluence", name: "Confluence content", artifact_kinds: ["confluence_export"], ingest_mode: "", secret_handling: "", outbox_mode: "" },
  ];
}

export function secretApprovalQueueID(action: SecretApprovalAction, name: string): string {
  return `${action}:${name}`;
}

export function secretApprovalActionLabel(action: SecretApprovalAction, t: Translate): string {
  switch (action) {
    case "rotate":
      return t("secrets.approvals.actionRotate");
    case "recover":
      return t("secrets.approvals.actionRecover");
    case "delete":
      return t("secrets.approvals.actionDelete");
    case "undelete":
      return t("secrets.approvals.actionUndelete");
  }
}

function secretApprovalStatusLabel(item: SecretApprovalQueueItem, t: Translate): string {
  if (item.status === "completed") return t("secrets.approvals.statusCompleted");
  if (item.status === "closed") return t("secrets.approvals.statusClosed");
  if (item.status === "approved") {
    if (item.approver && item.approvals != null)
      return t("secrets.approvals.statusApprovedWithCount", { approver: who(item.approver, item.approver_person), count: item.approvals });
    if (item.approver) return t("secrets.approvals.statusApprovedBy", { approver: who(item.approver, item.approver_person) });
    return t("secrets.approvals.statusApproved");
  }
  return item.approvals != null ? t("secrets.approvals.statusCount", { count: item.approvals }) : t("secrets.approvals.statusAwaiting");
}

export function mergeMeta(current: SecretMeta[], incoming: SecretMeta[]): SecretMeta[] {
  const byName = new Map(current.map((item) => [item.name, item]));
  for (const item of incoming) byName.set(item.name, item);
  return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name));
}

/** How a completed revocation's time is named (OD-5): by the way the
 * credential ended when the server says, else by whose expiry it waited for. */
function completedAtLabel(lease: DynamicLease, awsLease: boolean): MessageKey {
  switch (lease.revocation_method) {
    case "deny_policy":
      return "secrets.dynamic.awsDenialConfirmedAt";
    case "token_revoked":
      return "secrets.dynamic.tokenRevokedAt";
    case "native_expiry":
      return awsLease ? "secrets.dynamic.awsExpiryConfirmedAt" : "secrets.dynamic.tokenExpiryConfirmedAt";
    default:
      return awsLease ? "secrets.dynamic.awsExpiryConfirmedAt" : "secrets.dynamic.providerRevokedAt";
  }
}

export function leaseMetadataOnly(lease: DynamicLease): DynamicLease {
  return {
    id: lease.id,
    provider: lease.provider,
    role: lease.role,
    state: lease.state,
    issued_at: lease.issued_at,
    expires_at: lease.expires_at,
    hard_expires_at: lease.hard_expires_at,
    native_expires_at: lease.native_expires_at,
    native_expiry_kind: lease.native_expiry_kind,
    role_chaining: lease.role_chaining,
    requested_by: lease.requested_by,
    revocation_status: lease.revocation_status,
    revoked_at: lease.revoked_at,
    revocation_completed_at: lease.revocation_completed_at,
    revocation_method: lease.revocation_method,
  };
}

function formatDate(value?: string): string {
  if (!value) return "-";
  return formatDateTimePolicy(value);
}

export function parseScopeList(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((scope) => scope.trim())
    .filter(Boolean);
}

export function encodeTransitBytes(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function decodeTransitBytes(value: string): string {
  const binary = atob(value);
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}
