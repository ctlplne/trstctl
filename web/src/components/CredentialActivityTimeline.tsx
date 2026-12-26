import { connectorReceiptStatus } from "@/lib/statusVocab";
import type { ConnectorDelivery, RotationRun } from "@/lib/api";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";
import { Num } from "@/components/typography";

function shortFingerprint(value?: string): string {
  if (!value) return "-";
  return value.length <= 16 ? value : `${value.slice(0, 12)}...${value.slice(-8)}`;
}

export function CredentialActivityTimeline({
  credentialLabel,
  deliveryReceipt,
  verificationReceipt,
  rotationRun,
  deliveryNotice,
  rotationNotice,
  rollbackNotice,
}: {
  credentialLabel?: string;
  deliveryReceipt?: ConnectorDelivery;
  verificationReceipt?: ConnectorDelivery;
  rotationRun?: RotationRun;
  deliveryNotice?: string;
  rotationNotice?: string;
  rollbackNotice?: string;
}) {
  const { formatDateTime } = useTranslation();
  const restored =
    deliveryReceipt?.destination === "connector.rollback" && deliveryReceipt.status === "rolled_back"
      ? translateNow("identities.evidence.rollbackReceipt", { target: deliveryReceipt.target, id: deliveryReceipt.id })
      : undefined;
  const rows = [
    { label: translateNow("source.lifecycle.accepted.436d4137b8"), value: "state is projected from the event log" },
    {
      label: translateNow("source.connector.delivery.670c8c3d02"),
      detail: deliveryNotice ? undefined : deliveryReceipt?.detail,
      jobId: deliveryNotice ? undefined : deliveryReceipt?.outbox_id,
      value:
        deliveryNotice ??
        (deliveryReceipt
          ? `${connectorReceiptStatus(deliveryReceipt) === "verify_failed" ? translateNow("operations.status.verificationFailed") : deliveryReceipt.status} ${deliveryReceipt.connector}/${deliveryReceipt.target} after ${deliveryReceipt.attempts} attempt${deliveryReceipt.attempts === 1 ? "" : "s"}`
          : "no connector delivery receipt yet"),
    },
    {
      label: translateNow("identities.evidence.verificationLabel"),
      detail: deliveryNotice ? undefined : verificationReceipt?.detail,
      value:
        deliveryNotice ??
        (verificationReceipt
          ? translateNow("identities.evidence.verificationObservation", {
              status: translateNow(verificationReceipt.status === "verified" ? "source.verified.4f7838402f" : "operations.status.verificationFailed"),
              connector: verificationReceipt.connector,
              target: verificationReceipt.target,
              time: formatDateTime(verificationReceipt.updated_at || verificationReceipt.created_at),
            })
          : translateNow("identities.evidence.verificationMissing")),
    },
    {
      label: translateNow("source.rotation.run.a813bc1537"),
      value:
        rotationNotice ??
        (rotationRun
          ? `${rotationRun.status} via ${rotationRun.trigger}; successor ${shortFingerprint(rotationRun.successor_fingerprint)}`
          : "no lifecycle rotation run yet"),
    },
    {
      label: translateNow("source.rollback.evidence.bf960c995c"),
      value:
        rollbackNotice ??
        ([restored, rotationRun?.rollback_ref || deliveryReceipt?.rollback_ref].filter(Boolean).join(" ") || "no rollback reference recorded yet"),
    },
  ];

  return (
    <section aria-labelledby="credential-activity-timeline-heading" className="mt-5 border-t border-border pt-4">
      <h3 id="credential-activity-timeline-heading" className="font-semibold">
        {translateNow("source.credential.activity.timeline.e03f707dcc")}
      </h3>
      <p className="mt-1 text-sm text-muted-foreground">
        {credentialLabel ? translateNow("source.value1.has.b0d0cf279e", { value1: credentialLabel }) : translateNow("source.this.credential.has.c3e23e67fc")}{" "}
        {translateNow("source.lifecycle.state.plus.projected.connector.a.efb351b308")}
      </p>
      <ol className="mt-3 grid min-w-0 grid-cols-[repeat(auto-fit,minmax(min(100%,12rem),1fr))] gap-2 text-sm">
        {rows.map((row) => (
          <li key={row.label} className="min-w-0 rounded-md border border-border p-2">
            <p className="font-medium">{row.label}</p>
            <p className="mt-1 wrap-break-word text-xs text-muted-foreground wrap-anywhere">{row.value}</p>
            {row.detail && <p className="mt-2 whitespace-pre-line wrap-break-word text-xs wrap-anywhere">{row.detail}</p>}
            {row.jobId != null && (
              <p className="mt-2 text-xs text-muted-foreground">
                {translateNow("operations.detail.jobId")}: <Num>{row.jobId}</Num>
              </p>
            )}
          </li>
        ))}
      </ol>
    </section>
  );
}
