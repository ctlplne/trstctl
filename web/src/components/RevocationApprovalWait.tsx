import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { RevocationApproval } from "@/lib/revocationApproval";

/** What a revocation that a second person must decide waits for, with the request
 * to open. Once the request has been approved, the same button finishes the
 * revocation; nothing is entered again. A request that ended can be asked for anew. */
export function RevocationApprovalWait({ approval, onAskAgain }: { approval: RevocationApproval | null; onAskAgain: () => void }) {
  const { t } = useTranslation();
  if (!approval) return null;
  return (
    <div role="status" className="mt-3 grid gap-2 rounded-control border border-border bg-muted/30 p-3 text-sm">
      <p>{t(approval.closed ? "revocationApproval.closed" : "revocationApproval.waiting")}</p>
      <Link to={"/approvals?request=" + encodeURIComponent(approval.requestId)} className="font-medium text-brand-accent underline">
        {t("revocationApproval.open")}
      </Link>
      {approval.closed ? (
        <Button type="button" size="sm" variant="outline" onClick={onAskAgain}>
          {t("revocationApproval.askAgain")}
        </Button>
      ) : (
        <p className="text-muted-foreground">{t("revocationApproval.finishHelp")}</p>
      )}
    </div>
  );
}
