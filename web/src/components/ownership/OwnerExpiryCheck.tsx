import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type Owner } from "@/lib/api";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { useTranslation } from "@/i18n/I18nProvider";
import { Button } from "@/components/ui/button";
import { OwnerResponsibility } from "@/components/ownership/OwnerResponsibility";

type Props = { owner: Owner; showLink?: boolean };
type Readiness = NonNullable<Owner["expiry_readiness"]> & { access?: Owner["expiry_response_access"] };

// A directory entry tells us which contact the operator chose. Only the
// dispatcher's policy can say whether that person is currently eligible.
export function OwnerExpiryCheck({ owner, showLink = false }: Props) {
  const { user } = useAuth();
  const { t } = useTranslation();
  if (!user || user.tenant_id !== owner.tenant_id || !hasPermission(user, "owners:read")) return null;
  const permitted = hasPermission(user, "owners:write") && hasPermission(user, "notifications:read");
  return (
    <div className="grid gap-1 rounded-control border border-border bg-muted/20 p-3 text-sm">
      <p className="font-medium">{t("owners.expiry.heading")}</p>
      {owner.kind === "user" && !owner.email?.trim() && <p className="text-risk-critical">{t("owners.expiry.noEmail", { name: owner.name })}</p>}
      {owner.kind !== "user" && <p>{t("owners.expiry.nonPerson")}</p>}
      {permitted ? (
        <ContactStatus
          key={JSON.stringify([user.tenant_id, user.subject, hasPermission(user, "access:read"), contactRevision(owner)])}
          owner={owner}
          inspectRoles={hasPermission(user, "access:read")}
        />
      ) : (
        <p>{t("owners.expiry.restricted")}</p>
      )}
      <OwnerResponsibility ownerID={owner.id} />
      {showLink && (
        <Link className="w-fit text-primary underline" target="_blank" rel="noopener noreferrer" to={`/owners?owner=${encodeURIComponent(owner.id)}`}>
          {t("owners.expiry.review")}
        </Link>
      )}
    </div>
  );
}

function contactRevision(owner: Owner) {
  return JSON.stringify([
    owner.id,
    owner.tenant_id,
    owner.name,
    owner.kind,
    owner.email?.trim() ?? "",
    owner.escalation_chain ?? [],
    owner.ownership_verified_at,
    owner.ownership_current,
  ]);
}
function ContactStatus({ owner, inspectRoles }: { owner: Owner; inspectRoles: boolean }) {
  const { t } = useTranslation();
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState<Readiness | null>(null);
  const { id } = owner;
  // A directory entry can change between selection and the response.
  const expected = contactRevision(owner);
  useEffect(() => {
    let active = true;
    async function refresh() {
      const unknown: Readiness = { status: "unavailable", primary_eligible: false, backup_eligible: false };
      try {
        const current = await api.owner(id);
        const state = current?.expiry_readiness;
        if (active)
          setResult(
            current &&
              contactRevision(current) === expected &&
              state &&
              typeof state.primary_eligible === "boolean" &&
              typeof state.backup_eligible === "boolean"
              ? { ...state, access: current.expiry_response_access }
              : unknown,
          );
      } catch {
        if (active) setResult(unknown);
      }
    }
    void refresh();
    return () => {
      active = false;
    };
  }, [id, attempt, expected]);
  const message = () => {
    if (!result) return t("owners.expiry.pending");
    if (result.status === "disabled") return t("owners.expiry.disabled");
    if (result.status === "review_required") return t("owners.expiry.stale");
    if (result.status !== "checked") return t("owners.expiry.unavailable");
    if (result.primary_eligible) return result.backup_eligible ? t("owners.expiry.both") : t("owners.expiry.primary");
    return result.backup_eligible ? t("owners.expiry.backup") : t("owners.expiry.none");
  };
  const help = () => {
    if (!result) return null;
    if (result.status === "disabled") return t("owners.expiry.enableHelp");
    if (result.status === "review_required") return t("owners.expiry.reviewHelp");
    if (result.status !== "checked") return t("owners.expiry.retryHelp");
    if (!result.primary_eligible || !result.backup_eligible) return t("owners.expiry.addressHelp");
    return null;
  };
  const hint = help();
  return (
    <>
      <div role="status" aria-live="polite">
        {result?.status === "checked" && <p className="text-muted-foreground">{t("owners.expiry.emailEligibility")}</p>}
        <p className="font-medium">{message()}</p>
        {hint && <p className="mt-1 text-muted-foreground">{hint}</p>}
        {result?.status === "checked" && (result.primary_eligible || result.backup_eligible) && (
          <>
            {inspectRoles && (
              <>
                <p className="mt-2 font-medium">{t("owners.expiry.roles")}</p>
                {result.primary_eligible && (
                  <p className={result.access?.primary === "missing" ? "text-risk-critical" : undefined}>
                    {t(
                      result.access?.primary === "granted"
                        ? "owners.expiry.primaryGranted"
                        : result.access?.primary === "missing"
                          ? "owners.expiry.primaryMissing"
                          : "owners.expiry.primaryUnknown",
                    )}
                  </p>
                )}
                {result.backup_eligible && (
                  <p className={result.access?.next_backup === "missing" ? "text-risk-critical" : undefined}>
                    {t(
                      result.access?.next_backup === "granted"
                        ? "owners.expiry.backupGranted"
                        : result.access?.next_backup === "missing"
                          ? "owners.expiry.backupMissing"
                          : "owners.expiry.backupUnknown",
                    )}
                  </p>
                )}
              </>
            )}
            <p className="mt-1 text-muted-foreground">{t("owners.expiry.accessHelp")}</p>
          </>
        )}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-muted-foreground">{t("owners.expiry.limit")}</span>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={!result}
          onClick={() => {
            setResult(null);
            setAttempt((n) => n + 1);
          }}
        >
          {t("owners.expiry.refresh")}
        </Button>
      </div>
    </>
  );
}
