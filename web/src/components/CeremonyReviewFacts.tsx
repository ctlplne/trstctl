import { useLifetimeText } from "@/components/issuance/Lifetime";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CAKeyCeremony } from "@/lib/api";

/** What the person who opened a key ceremony asked for, so an approver does not decide on a digest. */
export function CeremonyReviewFacts({ ceremony }: { ceremony: CAKeyCeremony }) {
  const { t, formatDateTime } = useTranslation();
  const lifetime = useLifetimeText();
  const review = ceremony.review;
  if (!review) return <p className="text-caption text-muted-foreground">{t("ceremonyReview.missing")}</p>;
  const creates = Boolean(review.common_name);
  const depth = review.max_path_len;
  const limits = (values: string[] | undefined, none: string) => (values ?? []).join(", ") || none;
  const rows: [string, string][] = [
    [t("ceremonyReview.name"), review.common_name || review.authority || ""],
    [t("ceremonyReview.organization"), review.organization ?? ""],
    [t("ceremonyReview.authority"), review.common_name ? (review.authority ?? "") : ""],
    [t("ceremonyReview.parent"), review.parent || (review.operation === "create_root" ? t("ceremonyReview.noParent") : "")],
    [t("ceremonyReview.outside"), review.outside_key ? t("ceremonyReview.outsideKey") : ""],
    [t("ceremonyReview.algorithm"), review.key_algorithm?.toUpperCase() ?? ""],
    [t("ceremonyReview.certificate"), review.certificate_sha256 ?? ""],
    [t("ceremonyReview.publicKey"), review.public_key_sha256 ?? ""],
    [t("ceremonyReview.lifetime"), review.ttl_seconds ? lifetime(review.ttl_seconds) : ""],
    [t("ceremonyReview.validUntil"), review.not_after ? formatDateTime(review.not_after) : ""],
    [t("ceremonyReview.names"), creates ? limits(review.permitted_dns_domains, t("ceremonyReview.anyName")) : ""],
    [t("ceremonyReview.otherNames"), limits(review.other_permitted_names, "")],
    [t("ceremonyReview.excludedNames"), limits(review.excluded_names, "")],
    [t("ceremonyReview.pathLength"), creates && depth !== undefined ? (depth < 0 ? t("ceremonyReview.noLimit") : String(depth)) : ""],
    [t("ceremonyReview.usages"), creates ? limits(review.extended_key_usages, t("ceremonyReview.anyUsage")) : ""],
    [t("ceremonyReview.principal"), review.principal ?? ""],
    [t("ceremonyReview.trustDomain"), review.trust_domain ?? ""],
    [t("ceremonyReview.validFor"), review.valid_for_seconds ? lifetime(review.valid_for_seconds) : ""],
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
