import { useState } from "react";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CACeremonyStartRequest, CAKeyCeremony } from "@/lib/api";
import type { RetirementLastList } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { req } from "@/lib/apiTransport";
import { CEREMONY_SERVER_FLOOR } from "@/lib/rootCeremony";
import { useRetryKey } from "@/lib/useRetryKey";
import { LabeledInput } from "./CAHierarchyFormParts";

export type OpenCeremonyReview = (
  request: CACeremonyStartRequest,
  onCreated: (ceremony: CAKeyCeremony) => void,
  onError: (message: string) => void,
  setBusy: (busy: boolean) => void,
) => Promise<void>;

/** Says what clients of a CA get once its key signs no more, and offers the last revocation list
 * while it still can: for a replaced CA, after its custodians approved it. */
export function CALastRevocationList({
  caId,
  list,
  status,
  keyDestroyed,
  openCeremonyReview,
  onPublished,
}: {
  caId: string;
  list: RetirementLastList;
  status: string;
  keyDestroyed: boolean;
  openCeremonyReview: OpenCeremonyReview;
  onPublished: () => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const canPublish = useCan("keys:write");
  const [ceremonyID, setCeremonyID] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const key = useRetryKey();
  const keyGone = keyDestroyed || status === "revoked";
  const dates = { end: formatDateTime(list.certificates_end), until: list.list_until ? formatDateTime(list.list_until) : "" };

  function standing() {
    if (!keyGone) return list.covered ? "caHierarchy.lastList.covered" : "caHierarchy.lastList.needed";
    if (!list.list_until) return "caHierarchy.lastList.goneWithoutList";
    return list.covered ? "caHierarchy.lastList.goneCovered" : "caHierarchy.lastList.goneShort";
  }

  async function publish() {
    setBusy(true);
    setError("");
    try {
      await req(`/api/v1/ca/authorities/${encodeURIComponent(caId)}/last-crl`, {
        method: "POST",
        headers: { "Idempotency-Key": key.keyFor({ caId, ceremonyID }) },
        body: JSON.stringify({ ceremony_id: ceremonyID.trim() }),
      });
      key.finish();
      onPublished();
    } catch (err) {
      setError(apiProblemMessage(err, t("caHierarchy.lastList.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label={t("caHierarchy.lastList.heading")} className="grid gap-2 rounded-control border border-border p-3 text-sm">
      <h4 className="font-semibold">{t("caHierarchy.lastList.heading")}</h4>
      <p>{t(standing(), dates)}</p>
      {!keyGone && !list.covered && canPublish ? (
        <>
          <p className="text-muted-foreground">{t("caHierarchy.lastList.approval")}</p>
          <div className="flex flex-wrap items-end gap-2">
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() =>
                void openCeremonyReview(
                  { operation: "publish_last_crl", authority_id: caId, threshold: CEREMONY_SERVER_FLOOR },
                  (ceremony) => setCeremonyID(ceremony.id),
                  setError,
                  setBusy,
                )
              }
            >
              {t("caHierarchy.lastList.ask")}
            </Button>
            <LabeledInput id={`last-list-ceremony-${caId}`} label={t("caHierarchy.lastList.ceremony")} value={ceremonyID} onChange={setCeremonyID} />
            <Button type="button" variant="outline" loading={busy} disabled={!ceremonyID.trim()} onClick={() => void publish()}>
              {t("caHierarchy.lastList.publish")}
            </Button>
          </div>
        </>
      ) : null}
      {error ? <p role="alert">{error}</p> : null}
    </section>
  );
}
