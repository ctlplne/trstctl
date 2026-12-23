// SPDX-License-Identifier: BUSL-1.1

import { useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { api, type TenantSetupChecklist } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useTranslation } from "@/i18n/I18nProvider";

const kit = "./trstctl-deployment-key.jwe";
const containerKit = "/data/trstctl-deployment-key.jwe";
const compose = "docker compose -f deploy/docker/docker-compose.yml";
const composeExec = compose + " exec trstctl /usr/local/bin/trstctl";

// Shell syntax stays identical in every locale.
const createKit = `trstctl admin key-backup create --kit ${kit}`;
const verifyKit = `trstctl admin key-backup verify --kit ${kit}`;
const composeSteps = [
  `${composeExec} admin key-backup create --kit ${containerKit}`,
  `${composeExec} admin key-backup verify --kit ${containerKit}`,
  `${compose} cp trstctl:${containerKit} ${kit}`,
].join("\n");

const helm = "kubectl -n trstctl exec -it deploy/trstctl -c trstctl -- /usr/local/bin/trstctl";
// Without a terminal, because a terminal changes the bytes that it carries.
const helmCopy = `kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl admin key-backup print --kit ${containerKit} > ${kit}`;
const helmSteps = [`${helm} admin key-backup create --kit ${containerKit}`, `${helm} admin key-backup verify --kit ${containerKit}`, helmCopy].join("\n");

export function SetupKeyBackup({
  keyLoaded,
  confirmed,
  canConfirm,
  onSaved,
}: {
  keyLoaded: boolean | undefined;
  confirmed: boolean;
  canConfirm: boolean;
  onSaved: (value: TenantSetupChecklist) => void;
}) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const request = useRef<string | null>(null);
  async function confirm() {
    if (!canConfirm || confirmed || busy) return;
    setBusy(true);
    setError("");
    request.current ??= newIdempotencyKey();
    try {
      const receipt = await api.confirmSetupKeyBackup(request.current);
      if (!receipt.key_backup_confirmed) throw new Error(t("wizard.backup.noReceipt"));
      onSaved(receipt);
      request.current = null;
    } catch (err) {
      setError(err instanceof Error ? err.message : t("wizard.backup.noReceipt"));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="setup-backup-heading" className="grid gap-3">
      <h3 id="setup-backup-heading" className="text-title font-semibold">
        {t("wizard.backup.heading")}
      </h3>
      {keyLoaded !== undefined && <p>{t(keyLoaded ? "wizard.backup.loaded" : "wizard.backup.missing")}</p>}
      {confirmed ? (
        <p>{t("wizard.backup.confirmed")}</p>
      ) : (
        <>
          <p>{t("wizard.backup.instructions")}</p>
          <pre className="overflow-x-auto rounded-control bg-muted p-3">
            <code>{createKit}</code>
            {"\n"}
            <code>{verifyKit}</code>
          </pre>
          <details>
            <summary>{t("wizard.backup.compose")}</summary>
            <p>{t("wizard.backup.composeHelp")}</p>
            <pre className="overflow-x-auto rounded-control bg-muted p-3">
              <code>{composeSteps}</code>
            </pre>
          </details>
          <details>
            <summary>{t("wizard.backup.helm")}</summary>
            <p>{t("wizard.backup.helmHelp")}</p>
            <pre className="overflow-x-auto rounded-control bg-muted p-3">
              <code>{helmSteps}</code>
            </pre>
          </details>
          <p className="text-sm text-muted-foreground">{t("wizard.backup.storage")}</p>
          {canConfirm && (
            <Button type="button" variant="outline" disabled={busy} className="justify-self-start" onClick={() => void confirm()}>
              {t("wizard.backup.attest")}
            </Button>
          )}
        </>
      )}
      {error && <p role="alert">{error}</p>}
    </section>
  );
}
