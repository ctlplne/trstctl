// SPDX-License-Identifier: BUSL-1.1
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { providerApi } from "@/lib/providerApi";

/** Opens a limited work session in one customer and goes to that customer's console. */
export function ProviderWorkPanel({ customers }: { customers: { id: string; name: string }[] }) {
  const { t } = useTranslation();
  const [shown, setShown] = useState(false);
  const [customer, setCustomer] = useState("");
  const [role, setRole] = useState("");
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState("60");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function open(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const work = await providerApi.openWorkSession(customer, { role: role.trim(), reason: reason.trim(), minutes: Number(minutes) || 0 });
      await providerApi.enterWorkSession(customer, work.id);
      window.location.assign("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("providerWork.failed"));
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="provider-work-heading" className="ui-panel grid gap-3 p-comfortable">
      <h2 id="provider-work-heading" className="text-title font-semibold">
        {t("providerWork.consoleHeading")}
      </h2>
      <p className="text-caption text-muted-foreground">{t("providerWork.consoleWhat")}</p>
      {!shown ? (
        <Button type="button" variant="outline" onClick={() => setShown(true)}>
          {t("providerWork.start")}
        </Button>
      ) : (
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={(event) => void open(event)}>
          <label className="grid gap-1">
            <span className="text-caption font-medium">{t("providerWork.customer")}</span>
            <select className="h-9 rounded-control border border-border bg-card px-2" value={customer} onChange={(event) => setCustomer(event.target.value)}>
              <option value="">{t("providerWork.choose")}</option>
              {customers.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1">
            <span className="text-caption font-medium">{t("providerWork.role")}</span>
            <Input value={role} onChange={(event) => setRole(event.target.value)} />
          </label>
          <label className="grid gap-1">
            <span className="text-caption font-medium">{t("providerWork.reason")}</span>
            <Input value={reason} maxLength={500} onChange={(event) => setReason(event.target.value)} />
          </label>
          <label className="grid gap-1">
            <span className="text-caption font-medium">{t("providerWork.minutes")}</span>
            <Input type="number" min={1} max={480} value={minutes} onChange={(event) => setMinutes(event.target.value)} />
          </label>
          <Button type="submit" disabled={busy || !customer || !role.trim() || !reason.trim()}>
            {t("providerWork.open")}
          </Button>
        </form>
      )}
      {error ? <p role="alert">{error}</p> : null}
    </section>
  );
}
