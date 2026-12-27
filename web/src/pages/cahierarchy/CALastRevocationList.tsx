import { useState } from "react";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { RetirementLastList } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { req } from "@/lib/apiTransport";
import { useRetryKey } from "@/lib/useRetryKey";

/** Offers the last revocation list of a CA while its key can still sign one. */
export function CALastRevocationList({ caId, list, onPublished }: { caId: string; list: RetirementLastList; onPublished: () => void }) {
  const { t, formatDateTime } = useTranslation();
  const canPublish = useCan("issuers:write");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const key = useRetryKey();

  async function publish() {
    setBusy(true);
    setError("");
    try {
      await req(`/api/v1/ca/authorities/${encodeURIComponent(caId)}/last-crl`, {
        method: "POST",
        headers: { "Idempotency-Key": key.keyFor({ caId, end: list.certificates_end }) },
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
      <p>{t(list.covered ? "caHierarchy.lastList.covered" : "caHierarchy.lastList.needed", { end: formatDateTime(list.certificates_end) })}</p>
      {!list.covered && canPublish ? (
        <Button type="button" variant="outline" className="w-fit" loading={busy} onClick={() => void publish()}>
          {t("caHierarchy.lastList.publish")}
        </Button>
      ) : null}
      {error ? <p role="alert">{error}</p> : null}
    </section>
  );
}
