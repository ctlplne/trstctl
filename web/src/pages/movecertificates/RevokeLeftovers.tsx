import { useState } from "react";
import { Button } from "@/components/ui/button";
import { useCan } from "@/components/rbac";
import { useTranslation } from "@/i18n/I18nProvider";
import type { IssuerMoveLeftovers, IssuerMoveRevokeResult } from "@/lib/api-types.gen";
import { issuerMovesApi } from "@/lib/issuerMovesApi";
import { useRetryKey } from "@/lib/useRetryKey";

const statusMessages = { revoked: "move.leftovers.revoked", skipped: "move.leftovers.skipped", failed: "move.leftovers.failed" } as const;

/** Revoke everything that is left of a move as one reviewed step, with a result for each
 * certificate and what a CA refused. */
export function RevokeLeftovers({ id, onRevoked }: { id: string; onRevoked: () => void }) {
  const { t, formatDateTime } = useTranslation();
  const canRevoke = useCan("certs:revoke");
  const retry = useRetryKey();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [left, setLeft] = useState<IssuerMoveLeftovers>();
  const [result, setResult] = useState<IssuerMoveRevokeResult>();

  async function run(work: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await work();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  }
  const review = () =>
    run(async () => {
      setResult(undefined);
      setLeft(await issuerMovesApi.leftovers(id));
    });
  const revoke = (digest: string) =>
    run(async () => {
      const input = { digest };
      setResult(await issuerMovesApi.revokeLeftovers(id, input, retry.keyFor(input)));
      retry.finish();
      setLeft(await issuerMovesApi.leftovers(id));
      onRevoked();
    });

  return (
    <section className="grid gap-2 rounded-control border border-border p-3 text-sm" aria-labelledby="move-leftovers">
      <h3 id="move-leftovers" className="font-medium">
        {t("move.leftovers.title")}
      </h3>
      <p>{t("move.leftovers.help")}</p>
      <div>
        <Button type="button" variant="secondary" disabled={busy} onClick={() => void review()}>
          {t("move.leftovers.review")}
        </Button>
      </div>
      {error && <p role="alert">{error}</p>}
      {result && (
        <ul role="status" className="grid gap-1">
          {result.results.map((one) => (
            <li key={`${one.identity_id}/${one.serial}`}>
              {t(statusMessages[one.status], { name: one.site, serial: one.serial })} {one.error} {one.notice}
            </li>
          ))}
        </ul>
      )}
      {left && (
        <>
          {left.certificates.length === 0 && <p>{t("move.leftovers.none")}</p>}
          <ul className="grid gap-1">
            {left.certificates.map((one) => (
              <li key={`${one.identity_id}/${one.serial}`}>
                {t(one.superseded ? "move.leftovers.superseded" : "move.leftovers.item", {
                  name: one.site,
                  serial: one.serial,
                  issuer: one.issuer,
                  end: one.not_after ? formatDateTime(one.not_after) : "-",
                })}
              </li>
            ))}
          </ul>
          {left.refused.length > 0 && (
            <ul className="grid gap-1 text-destructive">
              {left.refused.map((one) => (
                <li key={one.serial}>{t("move.leftovers.refused", { name: one.site, serial: one.serial, ca: one.ca, answer: one.answer })}</li>
              ))}
            </ul>
          )}
          {left.certificates.length > 0 && canRevoke && (
            <div>
              <Button type="button" variant="destructive" disabled={busy} onClick={() => void revoke(left.digest)}>
                {t("move.leftovers.revoke", { count: left.certificates.length })}
              </Button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
