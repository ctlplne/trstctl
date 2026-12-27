// SPDX-License-Identifier: BUSL-1.1
import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

/** An emergency request of the provider that waits for this workspace's consent, so nobody has to
 * be handed its ID. */
export function ProviderRequestsWaiting() {
  const { user, preview } = useAuth();
  if (preview || !user?.tenant_id || !hasPermission(user, "access:read")) return null;
  return <Waiting />;
}

function Waiting() {
  const { t } = useTranslation();
  const [now] = useState(() => Date.now());
  const requests = useApiQuery(["provider-access", "waiting"], () => api.providerAccessRequests(), { retry: false });
  const waiting = Array.isArray(requests.data)
    ? requests.data.filter((item) => !item.denied && item.approvals === 0 && Date.parse(item.expires_at) > now).length
    : 0;
  if (waiting === 0) return null;
  return (
    <p role="status" className="rounded-control border border-status-warning bg-muted p-3 text-sm">
      {t("providerWork.requestsWaiting", { count: waiting })}{" "}
      <Link className="text-brand-accent underline" to="/admin/system">
        {t("providerWork.requestsOpen")}
      </Link>
    </p>
  );
}
