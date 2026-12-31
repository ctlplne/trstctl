import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { RevocationApproval } from "@/lib/revocationApproval";

const copy = {
  revocation: {
    waiting: "revocationApproval.waiting",
    closed: "revocationApproval.closed",
    finishHelp: "revocationApproval.finishHelp",
  },
  closeSites: {
    waiting: "closeSites.approval.waiting",
    closed: "closeSites.approval.closed",
    finishHelp: "closeSites.approval.finishHelp",
  },
  handOver: {
    waiting: "handOver.approval.waiting",
    closed: "handOver.approval.closed",
    finishHelp: "handOver.approval.finishHelp",
  },
} as const;

/** What a revocation that a second person must decide waits for, with the request
 * to open. Once the request has been approved, the same button finishes the
 * revocation; nothing is entered again. A request that ended can be asked for anew. */
export function RevocationApprovalWait({
  approval,
  onAskAgain,
  command = "revocation",
}: {
  approval: RevocationApproval | null;
  onAskAgain: () => void;
  /** Lifecycle commands use the same approval controls with their own instructions. */
  command?: keyof typeof copy;
}) {
  const { t } = useTranslation();
  if (!approval) return null;
  return (
    <div role="status" className="mt-3 grid gap-2 rounded-control border border-border bg-muted/30 p-3 text-sm">
      <p>{t(approval.closed ? copy[command].closed : copy[command].waiting)}</p>
      <Link to={"/approvals?request=" + encodeURIComponent(approval.requestId)} className="font-medium text-brand-accent underline">
        {t("revocationApproval.open")}
      </Link>
      {approval.closed ? (
        <Button type="button" size="sm" variant="outline" onClick={onAskAgain}>
          {t("revocationApproval.askAgain")}
        </Button>
      ) : (
        <p className="text-muted-foreground">{t(copy[command].finishHelp)}</p>
      )}
    </div>
  );
}
