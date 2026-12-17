import type { ReactNode } from "react";
import { Num } from "@/components/typography";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CertificateSigningReview, IssuanceRequest } from "@/lib/api-types.gen";

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-caption text-muted-foreground">{label}</dt>
      <dd className="wrap-anywhere">{children}</dd>
    </div>
  );
}

// Show an exact integral duration. Rounding to days can hide a policy limit.
function Lifetime({ seconds, preferHours = false }: { seconds?: number; preferHours?: boolean }) {
  const { t, formatNumber } = useTranslation();
  if (!seconds || !Number.isSafeInteger(seconds) || seconds < 1) return <>{t("issuance.review.unknown")}</>;
  const [divisor, unit] =
    !preferHours && seconds % 86400 === 0
      ? ([86400, "day"] as const)
      : seconds % 3600 === 0
        ? ([3600, "hour"] as const)
        : seconds % 60 === 0
          ? ([60, "minute"] as const)
          : ([1, "second"] as const);
  return <Num>{formatNumber(seconds / divisor, undefined, { style: "unit", unit, unitDisplay: "long" })}</Num>;
}

export function CertificateReview({ review, inactiveReasonId }: { review: IssuanceRequest | CertificateSigningReview; inactiveReasonId?: string }) {
  const { t, formatNumber } = useTranslation();
  const csr = review.csr_identifiers;
  const signing = "effective_ttl_seconds" in review ? review : null;
  const intake = "status" in review ? review : null;
  const title = intake?.status === "approved" ? t("issuance.review.approved") : t("issuance.review.identifiers");
  const limited = intake?.profile_limited_ttl_seconds;
  const inactive = intake?.profile_inactive && !intake.issuance_status;
  const showLifetime =
    !!signing || review.requested_ttl_seconds !== undefined || ("status" in review && (review.status === "requested" || review.status === "approved"));
  const names = (values: string[]) =>
    values.length
      ? values.map((v, index) => (
          <Num className="block" key={`${index}:${v}`}>
            {v}
          </Num>
        ))
      : t("issuance.review.none");
  return (
    <section className="min-w-0 space-y-3 rounded-control border border-border p-3 text-sm" aria-label={title}>
      <h3 className="font-semibold">{title}</h3>
      {inactive && (
        <p id={inactiveReasonId} className="font-medium">
          {t("issuance.review.inactive")}
        </p>
      )}
      {showLifetime && (
        <>
          <dl className="grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2">
            <Fact label={t("issuance.review.requested")}>
              <Lifetime seconds={review.requested_ttl_seconds} />
            </Fact>
            {limited !== undefined && (
              <Fact label={t("issuance.review.limited")}>
                <Lifetime seconds={limited} preferHours={limited < (review.requested_ttl_seconds ?? 0)} />
              </Fact>
            )}
            {signing && (
              <Fact label={t("issuance.review.effective")}>
                <Lifetime seconds={signing.effective_ttl_seconds} />
              </Fact>
            )}
            {signing?.issuance_request_id && (
              <Fact label={t("issuance.review.original")}>
                <Num>{signing.issuance_request_id}</Num>
              </Fact>
            )}
            {signing?.profile && (
              <Fact label={t("source.profile.d696a35bdd")}>
                <Num>
                  {signing.profile}:{signing.profile_version}
                </Num>
              </Fact>
            )}
            {signing?.issuer_source && (
              <Fact label={t("request.wizard.issuerLabel")}>
                <Num>{[signing.issuer_source, signing.issuer_id].filter(Boolean).join(":")}</Num>
              </Fact>
            )}
          </dl>
          <p className="text-caption text-muted-foreground">
            {signing || limited !== undefined ? t("issuance.review.policy") : t("issuance.review.beforePolicy")}
          </p>
        </>
      )}
      {csr ? (
        <dl className="grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2">
          <Fact label={t("issuance.review.commonName")}>
            <Num>{csr.common_name || t("issuance.review.none")}</Num>
          </Fact>
          <Fact label={t("issuance.review.dnsNames")}>{names(csr.dns_names)}</Fact>
          <Fact label={t("issuance.review.ipAddresses")}>{names(csr.ip_addresses)}</Fact>
          <Fact label={t("issuance.review.emailAddresses")}>{names(csr.email_addresses)}</Fact>
          <Fact label={t("issuance.review.uris")}>{names(csr.uris)}</Fact>
          <Fact label={t("issuance.review.usages")}>{names(csr.requested_ekus)}</Fact>
          <Fact label={t("issuance.review.key")}>
            <Num>
              {csr.key_algorithm}
              {csr.key_bits ? " · " + formatNumber(csr.key_bits, undefined, { style: "unit", unit: "bit", unitDisplay: "long", useGrouping: false }) : null}
            </Num>
          </Fact>
          <Fact label={t("issuance.review.fingerprint")}>
            <Num className="break-all text-xs">{csr.spki_sha256}</Num>
          </Fact>
          <Fact label={t("issuance.review.csrDigest")}>
            <Num className="break-all text-xs">{csr.csr_sha256}</Num>
          </Fact>
        </dl>
      ) : (
        <p className="text-caption text-muted-foreground">{review.csr_supplied === false ? t("issuance.review.noCSR") : t("issuance.review.incomplete")}</p>
      )}
    </section>
  );
}
