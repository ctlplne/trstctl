// SPDX-License-Identifier: BUSL-1.1
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import type { MessageKey } from "@/i18n/messages";
import { hasPermission } from "@/lib/access";
import type { ProviderPermissions } from "@/lib/api-types.gen";
import { useApiQuery } from "@/lib/query";
import { readProviderSettings } from "@/lib/tenantProviderPermissions";
import { who } from "@/lib/people";

type HostAction = NonNullable<ProviderPermissions["host_actions"]>[number];

const sentences: Record<string, MessageKey> = {
  token_create: "providerHost.token",
  local_signin_reset: "providerHost.reset",
  provider_grant: "providerHost.grant",
  emergency_access_ended: "providerHost.emergencyEnded",
};

/** What the provider did here from its host in the last thirty days, and emergency access that ran out. */
export function ProviderHostActions() {
  const { user, preview } = useAuth();
  if (preview || !user?.tenant_id || !hasPermission(user, "access:read")) return null;
  return <Lines />;
}

function Lines() {
  const { t } = useTranslation();
  const settings = useApiQuery(["provider-host-actions"], ({ signal }) => readProviderSettings(signal), { retry: false });
  const actions: HostAction[] = settings.data?.host_actions ?? [];
  if (actions.length === 0) return null;
  return (
    <section aria-labelledby="provider-host-heading" className="ui-panel grid gap-2 p-comfortable text-sm">
      <h2 id="provider-host-heading" className="font-semibold">
        {t("providerHost.heading")}
      </h2>
      <ul className="grid gap-1">
        {actions.map((action, index) => (
          <li key={index} className="wrap-anywhere">
            {formatDateTime(action.at)} ·{" "}
            {t(sentences[action.action] ?? "providerHost.other", { by: who(action.by, action.by_person), subject: who(action.subject, action.subject_person) })}
            {action.reason ? <> {t("providerHost.reason", { reason: action.reason })}</> : null}
            {action.scopes?.length ? <> {t("providerHost.rights", { rights: action.scopes.join(", ") })}</> : null}
            {action.expires_at ? <> {t("providerHost.ends", { at: formatDateTime(action.expires_at) })}</> : null}
          </li>
        ))}
      </ul>
    </section>
  );
}
