// SPDX-License-Identifier: BUSL-1.1

import { Link } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CAKeyCeremony } from "@/lib/api";

/** Beside a form that spends a key ceremony: the approval that must come first and where
 * it is given. It goes away once the ceremony is known to have its approvals. */
export function CeremonyApprovalStep({ ceremony, ceremonyID }: { ceremony: CAKeyCeremony | null; ceremonyID: string }) {
  const { t } = useTranslation();
  const id = ceremonyID.trim();
  if (!id) return null;
  const known = ceremony?.id === id ? ceremony : null;
  if (known && (known.status !== "pending" || known.approvals >= known.threshold)) return null;
  return (
    <p role="status" className="rounded-control border border-warning-border bg-warning-subtle p-3 text-sm text-warning-foreground">
      {known ? t("caHierarchy.ceremonyStep.needs", { count: known.threshold - known.approvals }) : t("caHierarchy.ceremonyStep.check")}{" "}
      <Link className="font-medium underline" to="/ca-hierarchy?tab=lifecycle">
        {t("caHierarchy.ceremonyStep.open")}
      </Link>
    </p>
  );
}
