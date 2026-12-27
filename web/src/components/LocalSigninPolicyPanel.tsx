import { useRef, useState } from "react";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";

export function LocalSigninPolicyPanel({ tenant, subject }: { tenant: string; subject: string }) {
  const policyKey = ["tenant-local-signin-policy", tenant, subject] as const;
  const { t } = useTranslation();
  const admin = useCan("*");
  const client = useQueryClient();
  const setting = useApiQuery(policyKey, () => api.tenantLocalSignin());
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const attempt = useRef<{ enabled: boolean; key: string } | null>(null);
  async function change(enabled: boolean) {
    if (busy) return;
    if (!attempt.current || attempt.current.enabled !== enabled) attempt.current = { enabled, key: newIdempotencyKey() };
    setBusy(true);
    setError("");
    try {
      const state = await api.setTenantLocalSignin(enabled, attempt.current.key, setting.data?.edit_revision);
      client.setQueryData(policyKey, state);
      attempt.current = null;
      setConfirming(false);
      await client.invalidateQueries({ queryKey: policyKey });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const state = setting.data;
  return (
    <section aria-labelledby="local-signin-policy-heading" className="grid gap-2">
      <h2 id="local-signin-policy-heading" className="text-title font-semibold">
        {t("platform.localSignin.title")}
      </h2>
      {setting.error && <p role="alert">{setting.error}</p>}
      {!state && !setting.error && <p>{t("platform.localSignin.reading")}</p>}
      {state && (
        <p>
          {t(
            !state.local_account_available
              ? "platform.localSignin.unavailable"
              : state.enabled
                ? "platform.localSignin.enabled"
                : "platform.localSignin.disabled",
          )}
        </p>
      )}
      {admin && state?.local_account_available && (
        <>
          {state.enabled && (
            <p className="text-sm text-muted-foreground">
              {t(
                !state.identity_provider_configured
                  ? "platform.localSignin.idpNeeded"
                  : !state.identity_provider_session
                    ? "platform.localSignin.sessionNeeded"
                    : "platform.localSignin.backupNeeded",
              )}
            </p>
          )}
          {confirming && state.enabled ? (
            <div role="group" aria-labelledby="local-signin-disable-impact" className="grid gap-2">
              <p id="local-signin-disable-impact">{t("platform.localSignin.impact")}</p>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  onClick={() => {
                    setConfirming(false);
                    setError("");
                  }}
                >
                  {t("platform.localSignin.cancel")}
                </Button>
                <Button type="button" disabled={busy || !state.identity_provider_session} onClick={() => void change(false)}>
                  {t("platform.localSignin.confirm")}
                </Button>
              </div>
            </div>
          ) : (
            <Button
              type="button"
              variant="outline"
              disabled={busy || (state.enabled && !state.identity_provider_session)}
              onClick={() => (state.enabled ? setConfirming(true) : void change(true))}
            >
              {t(state.enabled ? "platform.localSignin.disable" : "platform.localSignin.enable")}
            </Button>
          )}
        </>
      )}
      {error && <p role="alert">{error}</p>}
    </section>
  );
}
