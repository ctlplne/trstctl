// SPDX-License-Identifier: LicenseRef-trstctl-EE
import { useTranslation } from "@/i18n/I18nProvider";
import { providerApi } from "../../lib/providerApi";
import { useApiQuery } from "@/lib/query";

/** Who holds grants and could not sign in with the directory on, shown before it is switched on. */
export function ProviderDirectoryReadiness() {
  const { t } = useTranslation();
  const query = useApiQuery(["provider", "directory-readiness"], () => providerApi.directoryReadiness(), { retry: false });
  const missing = query.data?.without_account ?? [];
  if (!query.data || missing.length === 0) return null;
  return (
    <div role="status" className="rounded-control border border-status-warning bg-muted p-3 text-sm">
      <p>{t(query.data.directory_connected ? "providerDirectory.locked" : "providerDirectory.before", { count: missing.length })}</p>
      <ul className="mt-1 font-mono text-xs">
        {missing.map((holder) => (
          <li key={holder.operator_id} className="break-all">
            {holder.operator_id}
          </li>
        ))}
      </ul>
    </div>
  );
}
