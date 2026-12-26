import { useTranslation } from "@/i18n/I18nProvider";
import type { Certificate } from "@/lib/api";

/** Every place that serves a certificate: the findings that carry its fingerprint and the endpoints where it was seen in use. */
export function CertificatePlaces({ places, notShown = 0 }: { places?: NonNullable<Certificate["places"]>; notShown?: number }) {
  const { t, formatDateTime } = useTranslation();
  if (!places?.length) return null;
  return (
    <div>
      <dt className="font-medium text-muted-foreground">{t("certificates.places.title", { count: String(places.length + notShown) })}</dt>
      {places.map((place) => (
        <dd key={`${place.source}:${place.address}:${place.server ?? ""}`}>
          <span className="font-medium">{place.address}</span>
          {place.server ? <> · {place.server}</> : null} · {t(place.source === "verified" ? "certificates.places.verified" : "certificates.places.found")}{" "}
          {formatDateTime(place.seen_at)} · {t(place.managed ? "certificates.places.managed" : "certificates.places.unmanaged")}
        </dd>
      ))}
      {notShown > 0 ? <dd className="text-xs text-muted-foreground">{t("certificates.places.notShown", { count: String(notShown) })}</dd> : null}
    </div>
  );
}
