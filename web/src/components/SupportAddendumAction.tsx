import { useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { ErrorState, UnavailableState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { ApiError } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { enrollmentSupportAddendum, saveTextFile } from "@/lib/reportsApi";

/** The enrollment addendum for a support bundle: failure counts by protocol and
 * cause only, with no names, addresses or identifiers. It is a read. */
export function SupportAddendumAction() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const inFlight = useRef(false);

  if (!hasPermission(user, "certs:read")) return null;

  async function download() {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError(null);
    setSaved(null);
    try {
      const addendum = await enrollmentSupportAddendum();
      setSaved(saveTextFile("trstctl-enrollment-support-addendum.json", "application/json", JSON.stringify(addendum, null, 2)));
    } catch (err) {
      setError(err);
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  const notServed = error instanceof ApiError && (error.status === 404 || error.status === 503);
  return (
    <div className="mt-3 grid gap-2 border-t border-border pt-3">
      <p className="font-semibold">{t("support.addendum.heading")}</p>
      <p className="max-w-3xl text-muted-foreground">{t("support.addendum.body")}</p>
      <div>
        <Button type="button" variant="outline" loading={busy} onClick={() => void download()}>
          {t("support.addendum.action")}
        </Button>
      </div>
      {notServed ? <UnavailableState title={t("support.addendum.notServed")} /> : null}
      {error && !notServed ? <ErrorState title={t("support.addendum.failed")}>{apiProblemMessage(error, t("support.addendum.failed"))}</ErrorState> : null}
      {saved ? <p role="status">{t("support.addendum.saved", { name: saved })}</p> : null}
    </div>
  );
}
