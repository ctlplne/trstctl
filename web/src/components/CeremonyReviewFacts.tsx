import { useLifetimeText } from "@/components/issuance/Lifetime";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CAKeyCeremony } from "@/lib/api";

/** What the person who opened a key ceremony asked for, so an approver does not decide on a digest. */
export function CeremonyReviewFacts({ ceremony }: { ceremony: CAKeyCeremony }) {
  const { t } = useTranslation();
  const lifetime = useLifetimeText();
  const review = ceremony.review;
  if (!review) return <p className="text-caption text-muted-foreground">{t("ceremonyReview.missing")}</p>;
  const creates = Boolean(review.common_name);
  const rows: [string, string][] = [
    [t("ceremonyReview.name"), review.common_name || review.authority || ""],
    [t("ceremonyReview.authority"), review.common_name ? (review.authority ?? "") : ""],
    [t("ceremonyReview.parent"), review.parent || (review.operation === "create_root" ? t("ceremonyReview.noParent") : "")],
    [t("ceremonyReview.algorithm"), review.key_algorithm?.toUpperCase() ?? ""],
    [t("ceremonyReview.lifetime"), review.ttl_seconds ? lifetime(review.ttl_seconds) : ""],
    [t("ceremonyReview.names"), creates ? review.permitted_dns_domains.join(", ") || t("ceremonyReview.anyName") : ""],
    [t("ceremonyReview.pathLength"), creates && review.max_path_len !== undefined ? String(review.max_path_len) : ""],
    [t("ceremonyReview.usages"), review.extended_key_usages.join(", ")],
    [t("ceremonyReview.reason"), review.reason || t("ceremonyReview.noReason")],
    [t("ceremonyReview.requester"), ceremony.opener || t("ceremonyReview.unknownRequester")],
  ];
  return (
    <dl className="grid min-w-0 gap-2 sm:grid-cols-2">
      {rows
        .filter(([, value]) => value !== "")
        .map(([label, value]) => (
          <div key={label} className="min-w-0 wrap-anywhere">
            <dt className="text-caption font-medium text-muted-foreground">{label}</dt>
            <dd className="mt-1 text-sm">
              <bdi>{value}</bdi>
            </dd>
          </div>
        ))}
    </dl>
  );
}
