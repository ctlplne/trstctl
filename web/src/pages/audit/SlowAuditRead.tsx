import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";

/** How long a read of the change history may run before the page says what it is doing. */
export const slowAuditReadMs = 2_000;

/** Says what a long read is doing and lets the person stop it. */
export function SlowAuditRead({ active, messageKey, onStop }: { active: boolean; messageKey: MessageKey; onStop: () => void }) {
  const { t } = useTranslation();
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    if (!active) return;
    const timer = window.setTimeout(() => setSlow(true), slowAuditReadMs);
    return () => {
      window.clearTimeout(timer);
      setSlow(false);
    };
  }, [active]);
  if (!active || !slow) return null;
  return (
    <div role="status" className="flex flex-wrap items-center gap-3 text-sm">
      <p>{t(messageKey)}</p>
      <Button type="button" variant="outline" onClick={onStop}>
        {t("audit.slow.stop")}
      </Button>
    </div>
  );
}
