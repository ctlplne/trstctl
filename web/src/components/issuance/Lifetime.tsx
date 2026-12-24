import { Num } from "@/components/typography";
import { useTranslation } from "@/i18n/I18nProvider";

// The largest whole unit that holds an exact integral duration. Rounding to days
// can hide a policy limit.
function lifetimeParts(seconds: number, preferHours: boolean) {
  return !preferHours && seconds % 86400 === 0
    ? ([86400, "day"] as const)
    : seconds % 3600 === 0
      ? ([3600, "hour"] as const)
      : seconds % 60 === 0
        ? ([60, "minute"] as const)
        : ([1, "second"] as const);
}

function validSeconds(seconds?: number): seconds is number {
  return !!seconds && Number.isSafeInteger(seconds) && seconds >= 1;
}

// Returns a function that writes a lifetime in plain words, for use inside a sentence.
export function useLifetimeText() {
  const { t, formatNumber } = useTranslation();
  return (seconds?: number) => {
    if (!validSeconds(seconds)) return t("issuance.review.unknown");
    const [divisor, unit] = lifetimeParts(seconds, false);
    return formatNumber(seconds / divisor, undefined, { style: "unit", unit, unitDisplay: "long" });
  };
}

export function Lifetime({ seconds, preferHours = false }: { seconds?: number; preferHours?: boolean }) {
  const { t, formatNumber } = useTranslation();
  if (!validSeconds(seconds)) return <>{t("issuance.review.unknown")}</>;
  const [divisor, unit] = lifetimeParts(seconds, preferHours);
  return <Num>{formatNumber(seconds / divisor, undefined, { style: "unit", unit, unitDisplay: "long" })}</Num>;
}
