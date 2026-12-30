// SPDX-License-Identifier: BUSL-1.1

import type { ReactNode } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { Can } from "@/components/rbac";
import { PermissionDeniedState } from "@/components/StatePrimitives";
import { useTranslation } from "@/i18n/I18nProvider";

/** Mount the data reader only after checking the signed-in role, even on a direct link. */
export function ReadAccess({ permission, children }: { permission: string; children: ReactNode }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  // A role or tenant change must discard the old reader's rows, credentials and previews.
  const scope = JSON.stringify([user?.tenant_id, user?.subject, user?.signed_in_at, user?.permissions]);
  return (
    <Can key={scope} permission={permission} fallback={<PermissionDeniedState>{t("access.page.readRequired", { permission })}</PermissionDeniedState>}>
      {children}
    </Can>
  );
}
