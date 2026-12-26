import { useIdentityNames } from "@/components/identityNames";
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Identity, type LifecycleAutomationPlan, type Me } from "@/lib/api";
import { certificateCanRenew, certificateIdentity } from "@/lib/certificatePresentation";
import { useApiQuery } from "@/lib/query";
import { CertificateRenewalReview } from "@/pages/certificates/CertificateRenewalReview";

type Item = LifecycleAutomationPlan["items"][number];
type Props = {
  items: Item[];
  account: Me;
  restriction?: string;
  onAccepted: (identity: Identity) => void;
};

// A plan refresh must never move an operator's selection to a successor.
function keyFor(item: Item) {
  return JSON.stringify([item.identity_id, item.certificate_id]);
}

export function EarlyRenewal({ items, account, restriction, onAccepted }: Props) {
  const { t } = useTranslation();
  const reasonID = useId();
  const [key, setKey] = useState("");
  const [review, setReview] = useState<Item | null>(null);
  const eligible = items.filter(
    (item) => item.renewal_source === "not_due" && !item.due && item.identity_status === "deployed" && item.blockers.length === 0 && item.certificate_id,
  );
  const selected = eligible.find((item) => keyFor(item) === key);
  const nameOf = useIdentityNames(eligible.map((item) => ({ id: item.identity_id, name: item.identity_name })));
  const pair = useApiQuery(
    ["early-renewal", account.tenant_id, account.subject, review?.identity_id, review?.certificate_id],
    async ({ signal }) => {
      if (!review) throw new Error(t("identities.automation.earlyStale"));
      const [identity, certificate] = await Promise.all([api.getIdentity(review.identity_id), api.getCertificate(review.certificate_id, { signal })]);
      if (
        identity.id !== review.identity_id ||
        identity.status !== "deployed" ||
        certificate.id !== review.certificate_id ||
        certificateIdentity(certificate, [identity]) !== identity ||
        !certificateCanRenew(certificate, identity)
      ) {
        throw new Error(t("identities.automation.earlyStale"));
      }
      return { identity, certificate };
    },
    { enabled: Boolean(review) && !restriction, retry: false, gcTime: 0 },
  );

  if (!eligible.length && !key && !review) return null;
  const blocked = restriction || (key && !selected ? t("identities.automation.earlyStale") : undefined);
  const pending = Boolean(review) && !pair.error && !pair.data && !restriction;
  return (
    <>
      <details className="min-w-0 border-t border-border pt-3 text-sm">
        <summary className="cursor-pointer font-medium">{t("identities.automation.early")}</summary>
        <p id={`${reasonID}-help`} className="mt-2 text-muted-foreground">
          {t("identities.automation.earlyHelp")}
        </p>
        <div className="mt-2 flex flex-wrap items-end gap-3">
          <div className="min-w-0 flex-1 basis-64">
            <Field label={t("identities.automation.earlyLabel")}>
              {(field) => (
                <Select
                  {...field}
                  value={selected ? key : ""}
                  disabled={!!restriction || pending}
                  onChange={(event) => {
                    setReview(null);
                    setKey(event.target.value);
                  }}
                >
                  <option value="">{t("identities.automation.earlyPick")}</option>
                  {eligible.map((item) => (
                    <option key={keyFor(item)} value={keyFor(item)}>
                      {t("identities.automation.earlyOption", {
                        name: nameOf(item.identity_id, item.identity_name),
                        owner: item.owner_name,
                        certificate: item.certificate_id,
                      })}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
          <Button
            type="button"
            variant="outline"
            loading={pending}
            disabled={!selected || !!blocked || pending}
            aria-describedby={blocked || pending ? reasonID : `${reasonID}-help`}
            onClick={() => {
              if (!selected || blocked) return;
              if (review && pair.error) pair.refetch();
              else setReview(selected);
            }}
          >
            {t("identities.automation.earlyReview")}
          </Button>
        </div>
        {(blocked || pending) && (
          <p id={reasonID} className="mt-1 text-xs text-muted-foreground">
            {blocked || t("certificates.selectedRenewalLoading")}
          </p>
        )}
        {pair.error && review && (
          <p role="alert">
            {t("identities.automation.earlyUnavailable")} {pair.error}
          </p>
        )}
      </details>
      {review && pair.data && !restriction && (
        <CertificateRenewalReview
          key={keyFor(review)}
          ids={[review.certificate_id]}
          certificates={[pair.data.certificate]}
          identities={[pair.data.identity]}
          account={account}
          onClose={() => {
            setReview(null);
            setKey("");
          }}
          onAccepted={onAccepted}
        />
      )}
    </>
  );
}
