import { useState, type FormEvent } from "react";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type IdentityHandOverResult } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { newIdempotencyKey } from "@/lib/apiTransport";
import type { SiteToClose } from "@/pages/identities/CloseSitesDialog";

const resultKeys = {
  handed_over: "handOver.result.handedOver",
  would_hand_over: "handOver.result.wouldHandOver",
  already_handed_over: "handOver.result.alreadyHandedOver",
  cannot_hand_over: "handOver.result.cannotHandOver",
  failed: "handOver.result.failed",
} as const;

/** What whoever takes a site has to know: its certificate, its owner and where its files are. */
export function HandOverFacts({ item }: { item: IdentityHandOverResult["items"][number] }) {
  const { t, formatDateTime } = useTranslation();
  return (
    <>
      {item.certificate && (
        <p className="break-all text-caption">
          {t("handOver.certificate", {
            serial: item.certificate.serial,
            issuer: item.certificate.issuer,
            end: item.certificate.not_after ? formatDateTime(item.certificate.not_after) : "-",
          })}
        </p>
      )}
      {item.owner && <p className="text-caption">{t("handOver.owner", { name: item.owner.name })}</p>}
      {item.destination && (
        <ul className="break-all font-mono text-2xs text-muted-foreground">
          <li>{[item.destination.name, item.destination.connector, item.destination.agent].filter(Boolean).join(" · ")}</li>
          {Object.entries(item.destination.files).map(([key, value]) => (
            <li key={key}>
              {key}: {String(value)}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

/** Hands sites to somebody else: trstctl stops renewing and watching them, and their
 * certificates stay valid and in place. It shows what the new keeper gets, then does it. */
export function HandOverDialog({ sites, onClose, onChanged }: { sites: SiteToClose[]; onClose: () => void; onChanged: () => void }) {
  const { t } = useTranslation();
  const [to, setTo] = useState("");
  const [shown, setShown] = useState<IdentityHandOverResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const ids = sites.map((site) => site.id);
  const done = shown !== null && !shown.preview;
  const ready = (shown?.items ?? []).filter((item) => item.result === "would_hand_over").length;

  async function send(preview: boolean) {
    setBusy(true);
    setError(null);
    try {
      setShown(await api.handOverIdentities({ identity_ids: ids, handed_to: to.trim(), preview }, newIdempotencyKey()));
      if (!preview) onChanged();
    } catch (err) {
      setError(apiProblemMessage(err, t("handOver.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      titleId="hand-over-title"
      descriptionId="hand-over-desc"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100dvh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-border bg-card p-4 text-sm shadow-elevation2"
    >
      <h2 id="hand-over-title" className="text-title font-semibold">
        {sites.length === 1 ? t("handOver.titleOne", { name: sites[0].name }) : t("handOver.titleMany", { count: sites.length })}
      </h2>
      <p id="hand-over-desc" className="mt-1 text-muted-foreground">
        {done ? t("handOver.doneIntro") : t("handOver.intro")}
      </p>
      {!done && (
        <form
          className="mt-3 grid gap-2"
          onSubmit={(event: FormEvent) => {
            event.preventDefault();
            void send(true);
          }}
        >
          <label className="grid gap-1 font-medium">
            {t("handOver.to")}
            <Input
              required
              maxLength={200}
              className="font-normal"
              value={to}
              onChange={(event) => {
                setTo(event.target.value);
                setShown(null);
              }}
            />
          </label>
          <Button type="submit" size="sm" variant="outline" className="w-fit" loading={busy} disabled={to.trim() === ""}>
            {t("handOver.review")}
          </Button>
        </form>
      )}
      {shown && (
        <ul className="mt-3 grid gap-3">
          {shown.items.map((item) => (
            <li key={item.identity_id} className="grid gap-1 rounded-control border border-border bg-muted/20 p-3">
              <p className="font-semibold">
                {item.name} <span className="font-normal text-muted-foreground">{item.result ? t(resultKeys[item.result]) : null}</span>
              </p>
              {item.detail && <p className="text-muted-foreground">{item.detail}</p>}
              <HandOverFacts item={item} />
            </li>
          ))}
        </ul>
      )}
      {error && (
        <p role="alert" className="mt-3 font-medium text-risk-critical">
          {error}
        </p>
      )}
      <div className="mt-4 flex flex-wrap gap-2">
        {!done && shown && (
          <Button type="button" size="sm" loading={busy} disabled={ready === 0} onClick={() => void send(false)}>
            {t("handOver.confirm", { count: ready })}
          </Button>
        )}
        <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onClose}>
          {done ? t("closeSites.close") : t("closeSites.cancel")}
        </Button>
      </div>
    </Dialog>
  );
}
