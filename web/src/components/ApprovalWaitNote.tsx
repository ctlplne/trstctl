import { Link } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";

/** What a change that needs a second person waits for: who has to decide, how many
 * have, until when, and where they do it. */
export function ApprovalWaitNote({
  status,
  count,
  required,
  expiresAt,
  who,
}: {
  status: string;
  count: number;
  required: number;
  expiresAt?: string;
  who?: string;
}) {
  const { t, formatDateTime } = useTranslation();
  const text = [
    status === "approved" ? t("approvalWait.approved") : t("approvalWait.waiting", { count, required }),
    who,
    expiresAt ? t("approvalWait.until", { time: formatDateTime(expiresAt) }) : "",
  ]
    .filter(Boolean)
    .join(" ");
  return (
    <p className="text-sm">
      {text}{" "}
      <Link to="/approvals" className="font-medium text-brand-accent underline">
        {t("approvalWait.open")}
      </Link>
    </p>
  );
}
