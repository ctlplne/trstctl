import { useState } from "react";
import { CredentialChip } from "@/components/CredentialChip";
import { useTranslation } from "@/i18n/I18nProvider";
import type { ApplicationCatalogComparison } from "@/lib/api";

type AssetCheck = NonNullable<ApplicationCatalogComparison["services"][number]["asset_checks"]>[number];
export const assetReasons = {
  asset_source_missing: "posture.assets.asset_source_missing",
  asset_time_conflict: "posture.assets.asset_time_conflict",
  asset_source_failed: "posture.assets.asset_source_failed",
  asset_source_partial: "posture.assets.asset_source_partial",
  asset_unobserved: "posture.assets.asset_unobserved",
  asset_stale: "posture.assets.asset_stale",
  storage_encryption_unconfirmed: "posture.assets.storage_encryption_unconfirmed",
  storage_key_mismatch: "posture.assets.storage_key_mismatch",
  key_unconfirmed: "posture.assets.key_unconfirmed",
  device_revision_mismatch: "posture.assets.device_revision_mismatch",
  supplier_evidence_missing: "posture.assets.supplier_evidence_missing",
  directory_unlinked: "posture.assets.directory_unlinked",
  unexpected_asset: "posture.assets.unexpected_asset",
  asset_conflict: "posture.assets.asset_conflict",
} as const;
const kinds = {
  volume: "posture.assets.volume",
  database: "posture.assets.database",
  supplier_device: "posture.assets.supplier_device",
  kms_key: "posture.assets.kms_key",
  directory: "posture.assets.directory",
} as const;
const statuses = {
  failed: "posture.assets.failed",
  partial: "posture.assets.partial",
  succeeded: "posture.assets.succeeded",
  missing: "posture.assets.missing",
} as const;
function reportLabel(reason: string | undefined) {
  return reason && Object.prototype.hasOwnProperty.call(assetReasons, reason)
    ? assetReasons[reason as keyof typeof assetReasons]
    : "posture.assets.unconfirmed";
}
function AssetRecord({ check }: { check: AssetCheck }) {
  const { t, formatDateTime } = useTranslation();
  const { asset, observation, reported_at, source_status, state, reason } = check;
  const status = Object.prototype.hasOwnProperty.call(statuses, source_status)
    ? statuses[source_status as keyof typeof statuses]
    : "posture.assets.unconfirmed";
  return (
    <li className="grid min-w-0 gap-1 py-2 wrap-anywhere">
      <h5 className="font-medium">
        {t(kinds[asset.kind])} · {asset.id} · {asset.source}
      </h5>
      <p className={state === "reported" ? "text-muted-foreground" : "font-medium"}>
        {t(state === "reported" ? "posture.assets.reported" : reportLabel(reason))}
      </p>
      <p className="text-caption text-muted-foreground">
        {t(status)}
        {reported_at && (
          <>
            {" "}
            · {t("posture.assets.attempt")} · <time dateTime={reported_at}>{formatDateTime(reported_at)}</time>
          </>
        )}
      </p>
      {asset.key_id && (
        <p>
          {t("posture.assets.expectedKey")} · {asset.key_id}
        </p>
      )}
      {asset.revision && (
        <p>
          {t("posture.assets.expectedFirmware")} · {asset.revision}
        </p>
      )}
      {observation && (
        <>
          <p>
            {t("posture.assets.observed")} · <time dateTime={observation.observed_at}>{formatDateTime(observation.observed_at)}</time>
          </p>
          <p>{[observation.state, observation.algorithm].filter(Boolean).join(" · ")}</p>
          {observation.key_id && (
            <p>
              {t("posture.assets.reportedKey")} · {observation.key_id}
            </p>
          )}
          {observation.revision && (
            <p>
              {t("posture.assets.reportedFirmware")} · {observation.revision}
            </p>
          )}
          {observation.digest && (
            <>
              <span>{t("posture.assets.digest")}</span>
              <CredentialChip value={observation.digest} label={t("posture.assets.digest")} fullValue />
            </>
          )}
        </>
      )}
    </li>
  );
}

export function ServiceAssets({ checks }: { checks: AssetCheck[] }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  if (!checks.length) return <p className="text-caption text-muted-foreground">{t("posture.assets.absent")}</p>;
  const count = checks.filter((check) => check.state === "reported").length;
  return (
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer font-medium">{t("posture.assets.summary", { count, total: checks.length })}</summary>
      {open && (
        <div className="mt-2 grid min-w-0 gap-2 rounded-control border border-border p-3">
          <p className="text-caption text-muted-foreground">{t("posture.assets.scope")}</p>
          <ul className="divide-y divide-border">
            {checks.map((check) => (
              <AssetRecord key={JSON.stringify([check.asset.kind, check.asset.id, check.asset.source])} check={check} />
            ))}
          </ul>
        </div>
      )}
    </details>
  );
}
