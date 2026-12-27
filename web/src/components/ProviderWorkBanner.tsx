// SPDX-License-Identifier: BUSL-1.1
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";

/** Says, on every page of a provider's work session, whose workspace this is and until when. */
export function ProviderWorkBanner() {
  const { t } = useTranslation();
  const work = useAuth().user?.provider_work;
  if (!work) return null;
  return (
    <p role="status" className="border-b border-status-warning bg-muted px-4 py-2 text-sm font-medium">
      {t("providerWork.banner", { workspace: work.workspace, role: work.role, until: formatDateTime(work.expires_at) })}
    </p>
  );
}
