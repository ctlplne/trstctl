import { useState } from "react";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type DeploymentTarget } from "@/lib/api";

// Where the device says the key in use lives, what that stops, and the one
// permission a person can give when the device does not tell.
export function KeyInUsePanel({ target, onChanged }: { target: DeploymentTarget; onChanged: () => void }) {
  const { t, formatDateTime } = useTranslation();
  const administrator = useCan("*");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const key = target.key_storage;
  if (!key) return null;
  const permission = key.software_key_permission;
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      setReason("");
      onChanged();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : String(failure));
    } finally {
      setBusy(false);
    }
  };
  const held = {
    // An A10 names no place for a key; a template without HSM settings is all it says.
    software: target.connector === "a10" ? t("connectors.keyInUse.noHsmNamed") : t("connectors.keyInUse.software"),
    hardware: t("connectors.keyInUse.hardware"),
    unknown: t("connectors.keyInUse.unknown"),
    none: t("connectors.keyInUse.none"),
  };
  return (
    <section aria-labelledby="connector-key-in-use" className="grid gap-2 text-sm md:col-span-3">
      <h3 id="connector-key-in-use" className="font-semibold">
        {t("connectors.keyInUse.title")}
      </h3>
      <p>{key.storage ? held[key.storage] : t("connectors.keyInUse.notRead")}</p>
      {key.read_at ? <p className="text-muted-foreground">{t("connectors.keyInUse.readAt", { time: formatDateTime(key.read_at) })}</p> : null}
      {key.storage === "hardware" ? <p>{t("connectors.keyInUse.proposeHsm")}</p> : null}
      {key.stops ? (
        <p role="status" className="text-status-warning">
          {key.stops}
        </p>
      ) : null}
      {permission ? (
        <div className="grid gap-1">
          <p>
            {t("connectors.keyInUse.allowed", {
              name: permission.allowed_by_person ?? permission.allowed_by,
              time: formatDateTime(permission.allowed_at),
              reason: permission.reason,
            })}
          </p>
          {administrator ? (
            <Button type="button" variant="secondary" disabled={busy} onClick={() => void run(() => api.withdrawSoftwareKey(target.id))}>
              {t("connectors.keyInUse.withdraw")}
            </Button>
          ) : null}
        </div>
      ) : null}
      {!permission && key.storage === "unknown" ? (
        administrator ? (
          <form
            className="grid gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              void run(() => api.allowSoftwareKey(target.id, { reason }));
            }}
          >
            <label className="grid gap-1">
              {t("connectors.keyInUse.reason")}
              <Input value={reason} maxLength={1024} required onChange={(event) => setReason(event.target.value)} />
            </label>
            <Button type="submit" variant="secondary" disabled={busy || !reason.trim()}>
              {t("connectors.keyInUse.allow")}
            </Button>
          </form>
        ) : (
          <p className="text-muted-foreground">{t("connectors.keyInUse.askAdministrator")}</p>
        )
      ) : null}
      {error ? (
        <p role="alert" className="text-status-danger">
          {error}
        </p>
      ) : null}
    </section>
  );
}
