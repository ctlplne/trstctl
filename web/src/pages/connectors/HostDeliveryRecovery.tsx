import { connectorReceiptStatus } from "@/lib/statusVocab";
import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { api, type ConnectorDelivery, type HostDeliveryRetry } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { liveRefetchInterval } from "@/lib/query";

export function failedHostCheck(receipt: ConnectorDelivery) {
  return receipt.destination === "connector.deploy" && connectorReceiptStatus(receipt) === "verify_failed";
}

// A delivery that trstctl makes itself, to a cloud certificate store or an appliance, and
// keeps trying. A person may have it tried at once.
const waitingReasons = ["target_not_contacted", "target_config_refused", "target_refused", "target_uncertain"];

export function waitingDelivery(receipt: ConnectorDelivery) {
  return receipt.destination === "connector.deploy" && receipt.status === "failed" && waitingReasons.includes(receipt.reason ?? "");
}

// One that trstctl gave up, as every failed one was before it kept trying.
function stoppedDelivery(receipt: ConnectorDelivery) {
  return receipt.destination === "connector.deploy" && receipt.status === "failed" && receipt.reason === "native_delivery_failed";
}

export function retryableDelivery(receipt: ConnectorDelivery) {
  return failedHostCheck(receipt) || waitingDelivery(receipt) || stoppedDelivery(receipt);
}

function sameReview(left: HostDeliveryRetry, right: HostDeliveryRetry) {
  return (
    left.target_id === right.target_id &&
    left.identity_id === right.identity_id &&
    left.target_revision === right.target_revision &&
    left.attempt === right.attempt &&
    left.fingerprint === right.fingerprint
  );
}

// A list entry is historical. Only the served detail can offer a retry, and
// only a newer signed check on this same receipt can settle it.
export function HostDeliveryRecovery({ initial, onResult }: { initial: ConnectorDelivery; onResult: (receipt: ConnectorDelivery) => void }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const permitted = hasPermission(user, "connectors:write") && user?.tenant_id === initial.tenant_id;
  const attempt = useRef<{ review: HostDeliveryRetry; key: string } | null>(null);
  const [sending, setSending] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const read = useQuery({
    queryKey: ["host-delivery", initial.tenant_id, user?.subject, initial.id, initial.attempts, initial.updated_at],
    staleTime: 0,
    retry: false,
    meta: { live: true },
    queryFn: async () => {
      const row = await api.connectorDelivery(initial.id);
      const retry = row.retry;
      if (
        row.id !== initial.id ||
        row.tenant_id !== initial.tenant_id ||
        row.identity_id !== initial.identity_id ||
        row.destination !== initial.destination ||
        row.connector !== initial.connector ||
        row.target !== initial.target ||
        row.outbox_id !== initial.outbox_id ||
        row.idempotency_key !== initial.idempotency_key ||
        row.fingerprint !== initial.fingerprint ||
        row.attempts < initial.attempts ||
        (retry &&
          (!retryableDelivery(row) ||
            retry.attempt !== row.attempts ||
            retry.identity_id !== row.identity_id ||
            retry.fingerprint !== row.fingerprint ||
            !retry.target_revision ||
            !retry.target_id ||
            !retry.fingerprint))
      ) {
        throw new Error(t("connectors.retry.unconfirmed"));
      }
      return row;
    },
    refetchInterval: (q) => (q.state.error || !q.state.data?.retry_pending ? false : liveRefetchInterval(3000)),
  });
  const current = read.isSuccess && read.isFetchedAfterMount ? read.data : undefined;
  const newer = current && current.attempts > initial.attempts ? current : undefined;
  useEffect(() => {
    if (newer) onResult(newer);
  }, [newer, onResult]);
  // A queued command can be cancelled if the destination changes before pickup.
  const pending = current?.retry_pending;
  const retry = current?.retry;
  const stopped = stoppedDelivery(initial);
  const own = stopped || waitingDelivery(initial);
  async function send() {
    if (sending || pending || newer || !permitted || !retry) return;
    if (!attempt.current || !sameReview(attempt.current.review, retry)) attempt.current = { review: retry, key: newIdempotencyKey() };
    setSending(true);
    setUncertain(false);
    try {
      const response = await api.retryHostDelivery(initial.id, retry, attempt.current.key);
      if (response.receipt_id !== initial.id || response.status !== "queued" || !sameReview(response.retry, retry))
        throw new Error(t("connectors.retry.unconfirmed"));
    } catch {
      setUncertain(true);
    } finally {
      await read.refetch();
      setSending(false);
    }
  }
  return (
    <section aria-labelledby="host-retry-title" className="mx-5 mt-4 grid gap-2 rounded-control border border-border bg-muted/30 p-4 text-sm">
      <h3 id="host-retry-title" className="font-semibold">
        {t(stopped ? "connectors.retry.stoppedTitle" : own ? "connectors.retry.ownTitle" : "connectors.retry.title")}
      </h3>
      {read.isError || (uncertain && !pending && !newer) ? (
        <p role="alert" className="text-status-warning">
          {t("connectors.retry.unconfirmed")}
        </p>
      ) : null}
      {pending ? (
        <p role="status">{t(own ? "connectors.retry.ownWaiting" : "connectors.retry.waiting")}</p>
      ) : current && !newer ? (
        <p className="break-words">
          {!retry
            ? t(own ? "connectors.retry.ownUnavailable" : "connectors.retry.unavailable")
            : !permitted
              ? t("connectors.retry.readOnly")
              : t(stopped ? "connectors.retry.stoppedHelp" : own ? "connectors.retry.ownHelp" : "connectors.retry.help", { target: current.target })}
        </p>
      ) : null}
      {retry && permitted && !pending && !newer ? <p className="break-all font-mono text-xs">{retry.fingerprint}</p> : null}
      <div className="flex flex-wrap gap-2">
        {retry && permitted && !pending && !newer ? (
          <Button type="button" size="sm" disabled={sending || read.isFetching} loading={sending} onClick={() => void send()}>
            {t("connectors.retry.action")}
          </Button>
        ) : null}
        <Button type="button" size="sm" variant="outline" disabled={sending || read.isFetching} onClick={() => void read.refetch({ cancelRefetch: false })}>
          {t("connectors.retry.check")}
        </Button>
      </div>
    </section>
  );
}
