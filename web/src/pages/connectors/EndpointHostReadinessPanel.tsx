import { useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { EndpointHostReadiness } from "@/lib/api-types.gen";
import { newIdempotencyKey } from "@/lib/apiTransport";

// Whether a host can stop a listener is written only in its operator's own
// profile. The host answers a read-only check at any time, so a missing binding
// is found here and not when the stop fails during an incident.
export function EndpointHostReadinessPanel({
  readiness,
  targetId,
  identityId,
  onAsked,
}: {
  readiness: EndpointHostReadiness;
  targetId: string;
  identityId: string;
  onAsked: () => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const able = readiness.state === "can_stop" || readiness.state === "can_stop_and_restore";
  const stateText: Record<string, string> = {
    can_stop_and_restore: t("connectors.hostReadiness.canStopAndRestore"),
    can_stop: t("connectors.hostReadiness.canStop"),
    cannot_stop: t("connectors.hostReadiness.cannotStop"),
    unchecked: t("connectors.hostReadiness.unchecked"),
    queued: t("connectors.hostReadiness.queued"),
    stale: t("connectors.hostReadiness.stale"),
    failed: t("connectors.hostReadiness.failed"),
  };

  async function ask() {
    setBusy(true);
    setError(null);
    try {
      await api.requestEndpointRecoveryCheck(targetId, { identity_id: identityId }, newIdempotencyKey());
      onAsked();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  }

  const tone = able
    ? "border-status-success/30 bg-status-success/10"
    : readiness.state === "cannot_stop"
      ? "border-status-danger/30 bg-status-danger/10"
      : "border-status-warning/30 bg-status-warning/10";
  return (
    <section aria-label={t("connectors.hostReadiness.heading")} className={`grid gap-2 rounded-control border p-3 text-sm ${tone}`}>
      <h4 className="font-semibold">
        {t("connectors.hostReadiness.heading")}: {stateText[readiness.state] ?? readiness.state}
      </h4>
      <p>{readiness.detail}</p>
      {readiness.checked_at ? (
        <p className="text-muted-foreground">{t("connectors.hostReadiness.checkedAt", { time: formatDateTime(readiness.checked_at) })}</p>
      ) : null}
      <Button
        type="button"
        variant="outline"
        className="justify-self-start"
        onClick={() => (readiness.state === "queued" ? onAsked() : void ask())}
        disabled={busy}
      >
        {busy
          ? t("connectors.hostReadiness.asking")
          : readiness.state === "queued"
            ? t("connectors.hostReadiness.readAnswer")
            : t("connectors.hostReadiness.ask")}
      </Button>
      {error ? (
        <p role="alert" className="text-status-danger">
          {t("connectors.hostReadiness.askFailed")}: {error}
        </p>
      ) : null}
    </section>
  );
}
