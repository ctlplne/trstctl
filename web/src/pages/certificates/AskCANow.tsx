// SPDX-License-Identifier: BUSL-1.1

import { useState } from "react";
import { api } from "@/lib/api";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

// A CA can move a renewal window at any time, for example before it revokes a
// certificate. This reads it at once instead of at the next scheduled poll.
export function AskCANow({ certificateID }: { certificateID: string }) {
  const { t } = useTranslation();
  const canAsk = useCan("certs:write");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  if (!canAsk) return null;

  const ask = async () => {
    setBusy(true);
    setMessage("");
    setError("");
    try {
      await api.refreshACMEARI(certificateID);
      setMessage(t("protocols.ari.asked"));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <span className="flex flex-wrap items-center gap-2">
      <Button type="button" variant="outline" size="sm" loading={busy} onClick={() => void ask()}>
        {t("protocols.ari.askNow")}
      </Button>
      {message ? (
        <span role="status" className="text-caption text-muted-foreground">
          {message}
        </span>
      ) : null}
      {error ? (
        <span role="alert" className="text-caption text-risk-critical">
          {error}
        </span>
      ) : null}
    </span>
  );
}
