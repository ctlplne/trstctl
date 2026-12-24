// SPDX-License-Identifier: BUSL-1.1

import { api } from "@/lib/api";
import { useApiQuery, useHasAppQueryProvider } from "@/lib/query";
import { translateNow } from "@/i18n/I18nProvider";

// Certificates that name no revocation address cannot be checked by a relying party.
// The server says which kind of CA is affected and which setting repairs it.
export function RevocationGapNotice() {
  const hasQueryProvider = useHasAppQueryProvider();
  if (!hasQueryProvider || typeof api.revocationNotices !== "function") return null;
  return <LiveRevocationGapNotice />;
}

function LiveRevocationGapNotice() {
  const notices = useApiQuery(["revocation-notices"], () => api.revocationNotices(), { retry: false });
  const sentences = notices.data?.notices ?? [];
  if (sentences.length === 0) return null;
  return (
    <section role="status" aria-label={translateNow("revocationGap.heading")} className="ui-panel grid min-w-0 gap-1 p-comfortable text-sm">
      <h2 className="font-semibold">{translateNow("revocationGap.heading")}</h2>
      {sentences.map((sentence) => (
        <p key={sentence} className="min-w-0 wrap-anywhere">
          {sentence}
        </p>
      ))}
    </section>
  );
}
