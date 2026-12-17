import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "./access";
import { useRuntimeOperationExecution } from "./capabilities";

// Both the effect-free review and the write must be attached. Scoped grants
// are resolved for the exact identity by the server during each request.
export function useLifecycleAccess() {
  const { user } = useAuth();
  const { t } = useTranslation();
  const preview = useRuntimeOperationExecution("previewIdentityTransition");
  const execute = useRuntimeOperationExecution("transitionIdentity");
  const blocked = [preview, execute].find((op) => !op.runnable);
  let transitionReason: string | undefined;
  if (blocked?.checking) transitionReason = t("identities.lifecycle.accessChecking");
  else if (blocked?.state === "denied" || (user && !hasPermission(user, "identities:write"))) {
    transitionReason = t("identities.lifecycle.accessDenied");
  } else if (blocked) transitionReason = blocked.unavailable?.detail || t("identities.lifecycle.accessUnknown");

  // Mirror selectedRenewalReadPermissions. Reading a specific certificate
  // reveals the issuer, policy and deployment route in the review.
  const missing = user && ["certs:read", "identities:read", "issuers:read", "profiles:read", "connectors:read"].find((perm) => !hasPermission(user, perm));
  const selectionReason = transitionReason || (missing ? t("identities.lifecycle.routeAccess", { permission: missing }) : undefined);
  return { transitionReason, selectionReason };
}
