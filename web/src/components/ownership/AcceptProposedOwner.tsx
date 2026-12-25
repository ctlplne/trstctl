import { useRef, useState } from "react";
import { api } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useAuth } from "@/auth/AuthProvider";
import { useToast } from "@/components/ToastProvider";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

type Props = {
  /** The certificates without an owner, each with the owner proposed for it. */
  proposals: { id: string; owner: string }[];
  onAccepted: () => void;
};

/** One button for one certificate or many. Each certificate goes to the owner that the page shows for
 * it, through the ordinary assignment, so a person accepts what they see and nothing else. */
export function AcceptProposedOwner({ proposals, onAccepted }: Props) {
  const { t } = useTranslation();
  const { toast } = useToast();
  const { user } = useAuth();
  // A request keeps its key while its content stays the same, so a second press repeats it.
  const keys = useRef(new Map<string, string>());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!user || proposals.length === 0) return null;
  async function accept() {
    if (!user) return;
    setBusy(true);
    setError(null);
    try {
      for (const owner of new Set(proposals.map((item) => item.owner))) {
        const input = {
          owner_id: owner,
          inventory_ids: proposals.filter((item) => item.owner === owner).map((item) => `certificate/${item.id}`),
          reason: t("owners.proposal.reason"),
        };
        const body = JSON.stringify(input);
        const key = keys.current.get(body) ?? newIdempotencyKey();
        keys.current.set(body, key);
        await api.assignOwnership(input, key, { tenant_id: user.tenant_id, subject: user.subject });
      }
      toast({ kind: "success", title: t(proposals.length === 1 ? "owners.proposal.accepted.one" : "owners.proposal.accepted") });
      onAccepted();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <span className="inline-grid gap-1">
      <Button type="button" size="sm" variant="outline" className="w-fit" disabled={busy || proposals.length > 100} onClick={() => void accept()}>
        {proposals.length === 1 ? t("owners.proposal.accept.one") : t("owners.proposal.accept", { count: String(proposals.length) })}
      </Button>
      {error && (
        <span role="alert" className="text-xs text-risk-critical">
          {error}
        </span>
      )}
    </span>
  );
}
