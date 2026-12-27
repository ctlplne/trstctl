import { X, FileKey2 } from "lucide-react";
import { useState } from "react";
import { CEREMONY_SERVER_FLOOR, rootCeremonyRequest, rootCeremonySpec } from "@/lib/rootCeremony";
import { EmptyState } from "@/components/EmptyState";
import { ErrorState } from "@/components/StatePrimitives";
import { LabeledSelect, MANAGED_CA_KEY_ALGORITHMS } from "./CAHierarchyFormParts";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { CredentialChip } from "@/components/CredentialChip";
import { Dialog } from "@/components/Dialog";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { OnlyOperatorOffer, SingleOperatorApproveAction } from "@/components/SingleOperatorApproval";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";
import {
  api,
  type CAAuthority,
  type CAAuthorityRotationPlanPreview,
  type CACeremonyPlanPreview,
  type CACeremonyStartRequest,
  type CAKeyCeremony,
} from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { CeremonyReviewFacts } from "@/components/CeremonyReviewFacts";
import { ceremonyPurposeText } from "@/lib/ceremonyPurpose";
import { who } from "@/lib/people";

const managedIntermediateSpec = z
  .object({
    common_name: z.string().trim().min(1),
    max_path_len: z.number().int().min(0).optional(),
    signature_algorithm: z.string().trim().min(1).optional(),
    ttl_seconds: z.number().int().positive().optional(),
    permitted_dns_domains: z.array(z.string().trim().min(1)).optional(),
    extended_key_usages: z.array(z.string().trim().min(1)).optional(),
  })
  .strict();

const managedIntermediateForm = z.object({
  parent_id: z.uuid(),
  spec_json: z
    .string()
    .trim()
    .min(1)
    .superRefine((value, context) => {
      try {
        if (managedIntermediateSpec.safeParse(JSON.parse(value)).success) return;
      } catch {
        // The same field error covers invalid JSON and an invalid CA spec.
      }
      context.addIssue({ code: "custom", message: translateNow("caHierarchy.managedIntermediate.invalidSpec") });
    }),
});

type ManagedIntermediateValues = z.infer<typeof managedIntermediateForm>;

export const managedIntermediateDefaultSpec: CACeremonyStartRequest["spec"] = {
  common_name: "Issuing Intermediate CA",
  max_path_len: 0,
  signature_algorithm: "ECDSA-P256",
  ttl_seconds: 71_280_000,
};

export function ManagedIntermediateCeremonyForm({
  busy,
  parents,
  onReview,
}: {
  busy: boolean;
  parents: CAAuthority[];
  onReview: (request: CACeremonyStartRequest) => void;
}) {
  const { t } = useTranslation();
  const threshold = CEREMONY_SERVER_FLOOR;
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<ManagedIntermediateValues>({
    resolver: zodResolver(managedIntermediateForm),
    defaultValues: {
      parent_id: "",
      spec_json: JSON.stringify(managedIntermediateDefaultSpec, null, 2),
    },
  });
  return (
    <form
      className="grid gap-3 rounded-control border border-border p-4"
      onSubmit={handleSubmit((values) =>
        onReview({
          operation: "create_intermediate",
          threshold,
          parent_id: values.parent_id,
          spec: managedIntermediateSpec.parse(JSON.parse(values.spec_json)),
        }),
      )}
    >
      <h3 className="font-semibold">{t("caHierarchy.managedIntermediate.title")}</h3>
      <p className="text-sm text-muted-foreground">{t("caHierarchy.managedIntermediate.help")}</p>
      <label className="grid gap-1 text-sm font-medium">
        {t("caHierarchy.managedIntermediate.parent")}
        <Select {...register("parent_id")}>
          <option value="">{t("caHierarchy.managedIntermediate.selectParent")}</option>
          {parents.map((parent) => (
            <option key={parent.id} value={parent.id}>
              {parent.common_name} ({parent.kind}, {parent.status})
            </option>
          ))}
        </Select>
      </label>
      {errors.parent_id ? (
        <p role="alert" className="text-sm text-destructive">
          {t("caHierarchy.managedIntermediate.parentRequired")}
        </p>
      ) : null}
      <label className="grid gap-1 text-sm font-medium">
        {t("caHierarchy.managedIntermediate.spec")}
        <textarea className="ui-input min-h-32 font-mono text-xs" rows={7} {...register("spec_json")} />
      </label>
      {errors.spec_json ? (
        <p role="alert" className="text-sm text-destructive">
          {errors.spec_json.message}
        </p>
      ) : null}
      <div>
        <Button type="submit" disabled={busy}>
          {t("caHierarchy.managedIntermediate.review")}
        </Button>
      </div>
    </form>
  );
}

export function CARotationReviewDialog({
  busy,
  error,
  onClose,
  onConfirm,
  preview,
}: {
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onConfirm: () => void;
  preview: CAAuthorityRotationPlanPreview;
}) {
  const { t } = useTranslation();
  const titleId = "ca-rotation-review-heading";
  const descriptionId = "ca-rotation-review-description";
  return (
    <Dialog
      open
      onClose={busy ? () => undefined : onClose}
      titleId={titleId}
      descriptionId={descriptionId}
      closeOnBackdropClick={!busy}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="text-title font-semibold">
            {t("caHierarchy.rotationPreview.title")}
          </h2>
          <p id={descriptionId} className="mt-1 text-sm text-muted-foreground">
            {t("caHierarchy.rotationPreview.description")}
          </p>
        </div>
        <Button type="button" variant="ghost" size="icon" disabled={busy} onClick={onClose} aria-label={t("caHierarchy.rotationPreview.close")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>

      <div className="grid gap-5 p-5 text-sm">
        <section className="rounded-control border border-status-success/35 bg-status-success/5 p-4" aria-label={t("caHierarchy.preview.effectFreeLabel")}>
          <p className="font-semibold text-foreground">{t("caHierarchy.preview.effectFree")}</p>
          <p className="mt-1 text-muted-foreground">{t("caHierarchy.rotationPreview.effectFreeDetail")}</p>
        </section>

        <dl className="grid gap-3 sm:grid-cols-2">
          <ReviewValue label={t("caHierarchy.rotationPreview.predecessor")} value={`${preview.predecessor.common_name} · ${preview.predecessor.status}`} />
          <ReviewValue label={t("caHierarchy.rotationPreview.successor")} value={`${preview.successor.common_name} · ${preview.successor.status}`} />
          <ReviewValue label={t("caHierarchy.preview.permission")} value={preview.required_permission} />
          <ReviewValue label={t("caHierarchy.rotationPreview.reason")} value={preview.reason || t("caHierarchy.rotationPreview.noReason")} />
          <div className="grid gap-1 sm:col-span-2">
            <dt className="text-caption text-muted-foreground">{t("caHierarchy.preview.fingerprint")}</dt>
            <dd>
              <CredentialChip value={preview.request_fingerprint} label={t("caHierarchy.preview.fingerprint")} head={12} tail={8} />
            </dd>
          </div>
        </dl>

        <ReviewList title={t("caHierarchy.rotationPreview.changes")} items={preview.changes} />
        <ReviewList title={t("caHierarchy.preview.risks")} items={preview.risks} />
        <ReviewList title={t("caHierarchy.preview.verify")} items={preview.verification_steps} />

        {error ? (
          <p className="rounded-control border border-destructive/35 bg-destructive/5 p-3 text-destructive" role="alert">
            {error}
          </p>
        ) : null}

        <footer className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
            {t("caHierarchy.preview.cancel")}
          </Button>
          <Button type="button" loading={busy} disabled={!preview.ready || busy} onClick={onConfirm}>
            {t("caHierarchy.rotationPreview.confirm")}
          </Button>
        </footer>
      </div>
    </Dialog>
  );
}

export function CACeremonyReviewDialog({
  busy,
  error,
  onClose,
  onConfirm,
  preview,
}: {
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onConfirm: () => void;
  preview: CACeremonyPlanPreview;
}) {
  const { t } = useTranslation();
  const titleId = "ca-ceremony-review-heading";
  const descriptionId = "ca-ceremony-review-description";
  const authority = preview.authority ?? preview.parent;
  // A release or a key revocation acts on an existing authority: it has no CA
  // specification to show.
  const specless = Boolean(preview.release_review) || preview.operation === "revoke_ca" || preview.operation === "publish_last_crl";
  return (
    <Dialog
      open
      onClose={busy ? () => undefined : onClose}
      titleId={titleId}
      descriptionId={descriptionId}
      closeOnBackdropClick={!busy}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="text-title font-semibold">
            {t("caHierarchy.preview.title")}
          </h2>
          <p id={descriptionId} className="mt-1 text-sm text-muted-foreground">
            {t("caHierarchy.preview.description")}
          </p>
        </div>
        <Button type="button" variant="ghost" size="icon" disabled={busy} onClick={onClose} aria-label={t("caHierarchy.preview.close")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>

      <div className="grid gap-5 p-5 text-sm">
        <section className="rounded-control border border-status-success/35 bg-status-success/5 p-4" aria-label={t("caHierarchy.preview.effectFreeLabel")}>
          <p className="font-semibold text-foreground">{t("caHierarchy.preview.effectFree")}</p>
          <p className="mt-1 text-muted-foreground">{t("caHierarchy.preview.effectFreeDetail")}</p>
        </section>

        <dl className="grid gap-3 sm:grid-cols-2">
          <ReviewValue label={t("caHierarchy.preview.operation")} value={preview.operation} />
          <ReviewValue label={t("caHierarchy.preview.approvals")} value={t("caHierarchy.preview.approvalCount", { count: preview.approval_threshold })} />
          <ReviewValue label={t("caHierarchy.preview.permission")} value={preview.required_permission} />
          {!specless && <ReviewValue label={t("caHierarchy.preview.commonName")} value={preview.normalized_spec.common_name} />}
          {preview.release_review && (
            <>
              <ReviewValue label={t("caHierarchy.release.certificate")} value={preview.release_review.certificate_id} />
              <ReviewValue label={t("caHierarchy.release.subject")} value={preview.release_review.subject ?? ""} />
              <ReviewValue label={t("caHierarchy.release.sha256")} value={preview.release_review.certificate_sha256} />
              <ReviewValue label={t("caHierarchy.release.expires")} value={preview.release_review.not_after ?? ""} />
              <ReviewValue
                label={t("caHierarchy.release.sourceEvent")}
                value={`${preview.release_review.source_event_id} · ${preview.release_review.source_sequence}`}
              />
              <ReviewValue label={t("caHierarchy.release.reason")} value={preview.release_review.reason} />
              {preview.release_review.revocation_event_id && (
                <ReviewValue
                  label={t("caHierarchy.release.revocationEvent")}
                  value={`${preview.release_review.revocation_event_id} · ${preview.release_review.revocation_sequence}`}
                />
              )}
            </>
          )}
          {authority ? (
            <ReviewValue label={t("caHierarchy.preview.authority")} value={`${authority.common_name} · ${authority.kind} · ${authority.status}`} />
          ) : null}
          <div className="grid gap-1">
            <dt className="text-caption text-muted-foreground">{t("caHierarchy.preview.fingerprint")}</dt>
            <dd>
              <CredentialChip value={preview.request_fingerprint} label={t("caHierarchy.preview.fingerprint")} head={12} tail={8} />
            </dd>
          </div>
        </dl>

        {!specless && (
          <section className="border-t border-border pt-4">
            <h3 className="font-semibold">{t("caHierarchy.preview.exactSpec")}</h3>
            <pre className="mt-2 max-h-48 overflow-auto rounded-control bg-muted p-3 text-xs">{JSON.stringify(preview.normalized_spec, null, 2)}</pre>
          </section>
        )}

        <ReviewList title={t("caHierarchy.preview.changes")} items={preview.changes} />
        <ReviewList title={t("caHierarchy.preview.risks")} items={preview.risks} />
        <ReviewList title={t("caHierarchy.preview.verify")} items={preview.verification_steps} />

        {preview.sensitive_inputs.length > 0 ? (
          <section className="border-t border-border pt-4">
            <h3 className="font-semibold">{t("caHierarchy.preview.protectedInputs")}</h3>
            <p className="mt-1 text-muted-foreground">{t("caHierarchy.preview.protectedInputsDetail")}</p>
            <p className="mt-2 font-mono text-caption text-muted-foreground">{preview.sensitive_inputs.join(", ")}</p>
          </section>
        ) : null}

        {error ? (
          <p className="rounded-control border border-destructive/35 bg-destructive/5 p-3 text-destructive" role="alert">
            {error}
          </p>
        ) : null}

        <footer className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
            {t("caHierarchy.preview.cancel")}
          </Button>
          <Button type="button" loading={busy} disabled={!preview.ready || busy} onClick={onConfirm}>
            {t("caHierarchy.preview.confirm")}
          </Button>
        </footer>
      </div>
    </Dialog>
  );
}

function ReviewValue({ label, value }: { label: string; value: string }) {
  return (
    <div className="grid gap-1">
      <dt className="text-caption text-muted-foreground">{label}</dt>
      <dd className="wrap-break-word font-medium text-foreground">{value}</dd>
    </div>
  );
}

function ReviewList({ items, title }: { items: string[]; title: string }) {
  return (
    <section className="border-t border-border pt-4">
      <h3 className="font-semibold">{title}</h3>
      <ul className="mt-2 grid gap-2 text-muted-foreground">
        {items.map((item) => (
          <li key={item} className="flex gap-2">
            <span aria-hidden="true" className="text-brand-accent">
              •
            </span>
            <span>{item}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function CeremonySection({
  active,
  parents,
  ceremony,
  busy,
  error,
  canWrite,
  owned,
  onReview,
  onLookup,
  onApprove,
  onApproveAsOnlyOperator,
  onCancel,
  onView,
}: {
  active: boolean;
  parents: CAAuthority[];
  ceremony: CAKeyCeremony | null;
  busy: boolean;
  error: string | null;
  canWrite: boolean;
  owned: boolean;
  onReview: (request: CACeremonyStartRequest) => void;
  onLookup: (id: string) => void;
  onApprove: (id: string) => void;
  onApproveAsOnlyOperator?: (id: string) => void;
  onCancel: (ceremony: CAKeyCeremony) => void;
  onView: (id: string) => void;
}) {
  const { t } = useTranslation();
  const threshold = CEREMONY_SERVER_FLOOR;
  const [rootKeyAlgorithm, setRootKeyAlgorithm] = useState<string>(MANAGED_CA_KEY_ALGORITHMS[0]);
  const [ceremonyLookupID, setCeremonyLookupID] = useState("");
  const startRootCeremony = () => {
    if (!canWrite || busy) return;
    onReview({ ...rootCeremonyRequest, threshold, spec: { ...rootCeremonySpec, signature_algorithm: rootKeyAlgorithm } });
  };
  return (
    <section aria-labelledby="ceremony-heading" className={active ? "grid gap-3 border-y border-border py-4" : "hidden"}>
      <div className="flex items-start gap-3">
        <FileKey2 className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div>
          <h2 id="ceremony-heading" className="text-title font-semibold">
            {translateNow("source.ca.key.ceremony.244faa4ab3")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("caHierarchy.managedIntermediate.sectionHelp")}</p>
        </div>
      </div>
      {!canWrite && (
        <p id="ca-view-only" className="text-sm text-muted-foreground">
          {t("caHierarchy.ceremony.viewOnly")}
        </p>
      )}
      <fieldset disabled={!canWrite} className="min-w-0 grid gap-3">
        <div className="flex flex-wrap items-end gap-3">
          <LabeledSelect
            id="root-ceremony-key-algorithm"
            label={t("caHierarchy.rootCeremony.keyAlgorithm")}
            value={rootKeyAlgorithm}
            onChange={setRootKeyAlgorithm}
          >
            {MANAGED_CA_KEY_ALGORITHMS.map((algorithm) => (
              <option key={algorithm} value={algorithm}>
                {algorithm}
              </option>
            ))}
          </LabeledSelect>
          <Button type="button" onClick={startRootCeremony} disabled={busy || !canWrite} aria-describedby={canWrite ? undefined : "ca-view-only"}>
            {translateNow("source.start.root.ceremony.01836ae713")}
          </Button>
        </div>
        <p className="max-w-3xl text-sm text-muted-foreground">
          {t("caHierarchy.rootCeremony.defaultRequest", { algorithm: rootKeyAlgorithm })} {t("caHierarchy.rootCeremony.keyAlgorithmHelp")}
        </p>
        {parents.length > 0 ? (
          <ManagedIntermediateCeremonyForm key={parents.map((authority) => authority.id).join(",")} busy={busy} parents={parents} onReview={onReview} />
        ) : null}
      </fieldset>
      <WaitingCeremonies active={active} busy={busy} shown={ceremony} onOpen={onLookup} onCancel={canWrite ? onCancel : undefined} />
      <CeremonyLookupForm busy={busy} id={ceremonyLookupID} onChange={setCeremonyLookupID} onLoad={() => onLookup(ceremonyLookupID.trim())} />
      {error && <ErrorState title={translateNow("source.ceremony.action.failed.974d5f2180")}>{error}</ErrorState>}
      {ceremony ? (
        <CeremonyPanel
          ceremony={ceremony}
          busy={busy}
          canWrite={canWrite}
          owned={owned}
          onApprove={onApprove}
          onApproveAsOnlyOperator={onApproveAsOnlyOperator}
          onCancel={onCancel}
          onView={onView}
        />
      ) : (
        <EmptyState title={translateNow("source.no.ceremony.loaded.3e9d28986c")}>{t("caHierarchy.ceremonyLookup.empty")}</EmptyState>
      )}
    </section>
  );
}

function CeremonyPanel({
  canWrite,
  owned,
  busy,
  ceremony,
  onApprove,
  onApproveAsOnlyOperator,
  onCancel,
  onView,
}: {
  busy: boolean;
  ceremony: CAKeyCeremony;
  canWrite: boolean;
  owned: boolean;
  onApprove: (id: string) => void;
  /** Given only when the signed-in person opened this ceremony and single-operator mode is on. */
  onApproveAsOnlyOperator?: (id: string) => void;
  onCancel: (ceremony: CAKeyCeremony) => void;
  onView: (id: string) => void;
}) {
  const { t } = useTranslation();
  const complete = ceremony.approvals >= ceremony.threshold || ceremony.status !== "pending";
  const reason =
    ceremony.status !== "pending"
      ? t("caHierarchy.ceremony.closed")
      : complete
        ? t("caHierarchy.ceremony.met")
        : owned && canWrite
          ? t(onApproveAsOnlyOperator ? "caHierarchy.ceremony.onlyOperator" : "caHierarchy.ceremony.requester")
          : null;
  const approvalHelp = !canWrite ? "ca-view-only" : reason ? "ca-approval-help" : undefined;
  return (
    <section aria-labelledby="active-ceremony-heading" className="ui-panel p-comfortable text-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 id="active-ceremony-heading" className="text-title font-semibold">
            {translateNow("source.active.ceremony.282727eb03")}
          </h3>
          <p className="mt-1 font-mono text-xs">{ceremony.id}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {ceremony.status === "pending" && (
            <Button
              type="button"
              variant="outline"
              disabled={busy || !canWrite}
              aria-describedby={canWrite ? undefined : "ca-view-only"}
              onClick={() => onCancel(ceremony)}
            >
              {t("caHierarchy.ceremonyCancel.action")}
            </Button>
          )}
          <Button
            type="button"
            variant="outline"
            disabled={busy || complete || owned || !canWrite}
            aria-describedby={approvalHelp}
            onClick={() => onApprove(ceremony.id)}
            aria-label={translateNow("source.approve.ceremony.value1.36200975a5", { value1: ceremony.id })}
          >
            {translateNow("source.approve.6007acbe30")}
          </Button>
          {canWrite && owned && onApproveAsOnlyOperator && !complete ? (
            <SingleOperatorApproveAction busy={busy} disabled={complete} onConfirm={() => onApproveAsOnlyOperator(ceremony.id)} />
          ) : null}
          <Button
            type="button"
            variant="ghost"
            disabled={busy}
            onClick={() => onView(ceremony.id)}
            aria-label={translateNow("source.view.ceremony.value1.4ed0eab2e0", { value1: ceremony.id })}
          >
            {t("parity.view_69bd4e")}
          </Button>
        </div>
      </div>
      {reason && (
        <p id="ca-approval-help" className="mt-3 text-sm text-muted-foreground">
          {reason}
        </p>
      )}
      {ceremony.notice && !complete ? <p className="mt-3 text-sm text-status-warning">{ceremony.notice}</p> : null}
      <OnlyOperatorOffer wanted={canWrite && owned && !complete} pick={{ kind: "ca_ceremonies" }} />
      <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <CeremonyValue label={t("caHierarchy.purpose.label")} value={ceremonyPurposeText(t, ceremony.purpose)} />
        <CeremonyValue label="Approvals" value={`${ceremony.approvals} / ${ceremony.threshold} approvals`} />
        <CeremonyValue label="Status" value={ceremony.status} />
        <CeremonyValue label="Opened by" value={ceremony.opener || "-"} />
        {ceremony.closed_by && <CeremonyValue label={t("caHierarchy.ceremonyCancel.closedBy")} value={who(ceremony.closed_by, ceremony.closed_by_person)} />}
        {ceremony.close_reason && <CeremonyValue label={t("caHierarchy.ceremonyCancel.reason")} value={ceremony.close_reason} />}
      </dl>
      {!ceremony.release_review && (
        <div className="mt-4">
          <CeremonyReviewFacts ceremony={ceremony} />
        </div>
      )}
    </section>
  );
}

const cancellationSchema = z.object({
  reason: z.string().trim().min(1).max(512),
});

export function CancelCeremonyDialog({
  ceremony,
  busy,
  error,
  onClose,
  onConfirm,
}: {
  ceremony: CAKeyCeremony;
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onConfirm: (reason: string) => void;
}) {
  const { t } = useTranslation();
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<z.infer<typeof cancellationSchema>>({
    resolver: zodResolver(cancellationSchema),
    defaultValues: { reason: "" },
  });
  const titleId = "ca-ceremony-cancel-heading";
  return (
    <Dialog
      open
      onClose={busy ? () => undefined : onClose}
      titleId={titleId}
      closeOnBackdropClick={!busy}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative w-full max-w-xl rounded-panel border border-border bg-card shadow-elevation2"
    >
      <div className="grid gap-4 p-5 text-sm">
        <h2 id={titleId} className="text-title font-semibold">
          {t("caHierarchy.ceremonyCancel.title")}
        </h2>
        <p className="text-muted-foreground">{t("caHierarchy.ceremonyCancel.help")}</p>
        <p className="break-all font-mono text-xs">{ceremony.id}</p>
        <form className="grid gap-4" onSubmit={handleSubmit((values) => onConfirm(values.reason))}>
          <div className="grid gap-1 font-medium">
            <label htmlFor="ca-ceremony-cancel-reason">{t("caHierarchy.ceremonyCancel.reason")}</label>
            <textarea
              id="ca-ceremony-cancel-reason"
              rows={3}
              className="ui-input"
              aria-invalid={Boolean(errors.reason)}
              aria-describedby={errors.reason ? "ca-ceremony-cancel-reason-error" : undefined}
              {...register("reason")}
            />
            {errors.reason && (
              <span id="ca-ceremony-cancel-reason-error" className="text-destructive">
                {t("caHierarchy.ceremonyCancel.reasonRequired")}
              </span>
            )}
          </div>
          {error && (
            <p role="alert" className="text-destructive">
              {error}
            </p>
          )}
          <footer className="flex justify-end gap-2 border-t border-border pt-4">
            <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
              {t("caHierarchy.ceremonyCancel.keep")}
            </Button>
            <Button type="submit" loading={busy} disabled={busy}>
              {t("caHierarchy.ceremonyCancel.confirm")}
            </Button>
          </footer>
        </form>
      </div>
    </Dialog>
  );
}

/** The ceremonies that wait for an approval, so that a custodian need not be sent an ID. */
function WaitingCeremonies({
  active,
  busy,
  shown,
  onOpen,
  onCancel,
}: {
  active: boolean;
  busy: boolean;
  shown: CAKeyCeremony | null;
  onOpen: (id: string) => void;
  onCancel?: (ceremony: CAKeyCeremony) => void;
}) {
  const { t, formatDateTime } = useTranslation();
  // The shown one is part of the key: approving or canceling it changes the list.
  const waiting = useApiQuery(["ca-ceremonies-pending", shown?.id, shown?.status, shown?.approvals], () => api.caCeremonies("pending"), {
    enabled: active,
    retry: false,
  });
  const others = (waiting.data ?? []).filter((ceremony) => ceremony.id !== shown?.id);
  if (others.length === 0) return null;
  return (
    <section aria-labelledby="waiting-ceremonies-heading" className="ui-panel p-comfortable text-sm">
      <h3 id="waiting-ceremonies-heading" className="font-semibold">
        {t("caHierarchy.ceremonyWaiting.title")}
      </h3>
      <p className="mt-1 text-muted-foreground">{t("caHierarchy.ceremonyWaiting.what")}</p>
      <ul className="mt-2 grid gap-2">
        {others.map((ceremony) => (
          <li key={ceremony.id} className="flex flex-wrap items-center justify-between gap-2">
            <span className="min-w-0 wrap-anywhere">
              <span className="font-medium">{ceremonyPurposeText(t, ceremony.purpose)}</span>{" "}
              {ceremony.review?.common_name || ceremony.review?.authority ? (
                <bdi className="font-medium">{ceremony.review.common_name || ceremony.review.authority} </bdi>
              ) : null}
              {t("caHierarchy.ceremonyWaiting.row", {
                opener: ceremony.opener || "-",
                at: formatDateTime(ceremony.created_at),
                approvals: String(ceremony.approvals),
                threshold: String(ceremony.threshold),
              })}
            </span>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => onOpen(ceremony.id)}
              aria-label={t("caHierarchy.ceremonyWaiting.openNamed", { purpose: ceremonyPurposeText(t, ceremony.purpose) })}
            >
              {t("caHierarchy.ceremonyWaiting.open")}
            </Button>
            {onCancel && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => onCancel(ceremony)}
                aria-label={t("caHierarchy.ceremonyWaiting.cancelNamed", { purpose: ceremonyPurposeText(t, ceremony.purpose) })}
              >
                {t("caHierarchy.ceremonyWaiting.cancel")}
              </Button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function CeremonyLookupForm({ busy, id, onChange, onLoad }: { busy: boolean; id: string; onChange: (id: string) => void; onLoad: () => void }) {
  const { t } = useTranslation();
  const valid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id.trim());
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (valid) onLoad();
      }}
    >
      <label className="grid flex-1 gap-1 text-sm font-medium">
        {t("caHierarchy.ceremonyLookup.label")}
        <input
          className="ui-input"
          autoComplete="off"
          maxLength={36}
          value={id}
          onChange={(event) => onChange(event.target.value)}
          aria-describedby="ca-ceremony-lookup-help"
        />
      </label>
      <Button type="submit" variant="outline" disabled={busy || !valid}>
        {t("caHierarchy.ceremonyLookup.load")}
      </Button>
      <p id="ca-ceremony-lookup-help" className="w-full text-caption text-muted-foreground">
        {t("caHierarchy.ceremonyLookup.help")}
      </p>
    </form>
  );
}

export function CeremonyDetailDialog({ ceremony, onClose }: { ceremony: CAKeyCeremony; onClose: () => void }) {
  const { t } = useTranslation();
  const titleId = "ceremony-detail-heading";
  return (
    <Dialog
      open
      onClose={onClose}
      titleId={titleId}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="text-title font-semibold">
            {t("parity.ceremonyDetail_9cb326")}
          </h2>
          <p className="mt-1 break-all font-mono text-xs text-muted-foreground">{ceremony.id}</p>
        </div>
        <Button type="button" variant="ghost" size="icon" onClick={onClose} aria-label={t("parity.closeCeremonyDetail_92fb97")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>
      <div className="grid gap-4 p-5 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge vocabulary="lifecycle" value={ceremony.status} />
          <span className="text-body font-medium">
            {translateNow("source.value1.of.value2.approvals.cb7e517061", { value1: ceremony.approvals, value2: ceremony.threshold })}
          </span>
        </div>
        {!ceremony.release_review && <CeremonyReviewFacts ceremony={ceremony} />}
        <dl className="grid gap-3 sm:grid-cols-2">
          <CeremonyValue label={t("caHierarchy.purpose.label")} value={ceremonyPurposeText(t, ceremony.purpose)} />
          <CeremonyValue label={t("caHierarchy.purpose.exact")} value={ceremony.purpose} mono />
          {ceremony.release_review && (
            <>
              <CeremonyValue label={t("caHierarchy.release.certificate")} value={ceremony.release_review.certificate_id} mono />
              <CeremonyValue label={t("caHierarchy.release.subject")} value={ceremony.release_review.subject ?? ""} />
              <CeremonyValue label={t("caHierarchy.release.sha256")} value={ceremony.release_review.certificate_sha256} mono />
              <CeremonyValue label={t("caHierarchy.release.expires")} value={ceremony.release_review.not_after ?? ""} />
              <CeremonyValue
                label={t("caHierarchy.release.sourceEvent")}
                value={`${ceremony.release_review.source_event_id} · ${ceremony.release_review.source_sequence}`}
                mono
              />
              <CeremonyValue label={t("caHierarchy.release.reason")} value={ceremony.release_review.reason} />
              {ceremony.release_review.revocation_event_id && (
                <CeremonyValue
                  label={t("caHierarchy.release.revocationEvent")}
                  value={`${ceremony.release_review.revocation_event_id} · ${ceremony.release_review.revocation_sequence}`}
                  mono
                />
              )}
            </>
          )}
          <CeremonyValue label="Opened by" value={ceremony.opener || "-"} />
          <CeremonyValue label="Created" value={ceremony.created_at} />
          <CeremonyValue label="Threshold" value={`${ceremony.threshold} approvals required`} />
          {ceremony.closed_at && <CeremonyValue label={t("caHierarchy.ceremonyCancel.closedAt")} value={ceremony.closed_at} />}
          {ceremony.closed_by && <CeremonyValue label={t("caHierarchy.ceremonyCancel.closedBy")} value={who(ceremony.closed_by, ceremony.closed_by_person)} />}
          {ceremony.close_reason && <CeremonyValue label={t("caHierarchy.ceremonyCancel.reason")} value={ceremony.close_reason} />}
        </dl>
        <footer className="flex justify-end border-t border-border pt-4">
          <Button type="button" variant="outline" onClick={onClose}>
            {translateNow("source.close.7d9eb7acb1")}
          </Button>
        </footer>
      </div>
    </Dialog>
  );
}

function CeremonyValue({ label, mono = false, value }: { label: string; mono?: boolean; value: string }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className={`mt-1 break-all text-sm ${mono ? "font-mono" : ""}`}>{value}</dd>
    </div>
  );
}
