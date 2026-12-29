import { defaultLocale, defaultTimeZone, type Locale } from "@/i18n/messages";

export interface FormatPolicy {
  locale: Locale;
  timeZone: string;
}

const defaultPolicy: FormatPolicy = { locale: defaultLocale, timeZone: defaultTimeZone };
let activePolicy: FormatPolicy = defaultPolicy;

/**
 * Sets the policy that a time formatter uses when its caller names none, so that a page
 * which imports the formatter shows the same zone as one that reads it from the provider.
 * Without a provider, or after it unmounts, the default policy applies.
 */
export function setActiveFormatPolicy(policy: FormatPolicy | null): void {
  activePolicy = policy ?? defaultPolicy;
}

export function browserTimeZone(): string {
  return Intl.DateTimeFormat().resolvedOptions().timeZone || defaultTimeZone;
}

export function normalizeTimeZone(value?: string | null): string {
  if (!value) return defaultTimeZone;
  try {
    new Intl.DateTimeFormat(defaultLocale, { timeZone: value }).format(new Date(0));
    return value;
  } catch {
    return defaultTimeZone;
  }
}

export function formatDateTime(
  value: Date | number | string | undefined,
  policy: FormatPolicy = activePolicy,
  options: Intl.DateTimeFormatOptions = {},
): string {
  if (value == null || value === "") return "-";
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  // Go's zero time is serialized as year 0001. It means "not recorded", not a
  // real operator date, so never render it as the confidence-breaking Jan 1, 1.
  if (date.getUTCFullYear() <= 1) return "-";
  // A time of day means little without its zone. The fixed styles cannot name one, so the
  // plain form of a moment spells out its parts.
  const shape: Intl.DateTimeFormatOptions = Object.keys(options).length === 0 ? momentWithZone : { dateStyle: "medium", timeStyle: "short", ...options };
  return new Intl.DateTimeFormat(policy.locale, { ...shape, timeZone: normalizeTimeZone(policy.timeZone) }).format(date);
}

const momentWithZone: Intl.DateTimeFormatOptions = {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "numeric",
  minute: "2-digit",
  timeZoneName: "short",
};

export function formatDate(value: Date | number | string | undefined, policy: FormatPolicy = activePolicy, options: Intl.DateTimeFormatOptions = {}): string {
  return formatDateTime(value, policy, { dateStyle: "medium", timeStyle: undefined, ...options });
}

export function formatShortDate(
  value: Date | number | string | undefined,
  policy: FormatPolicy = activePolicy,
  options: Intl.DateTimeFormatOptions = {},
): string {
  if (value == null || value === "") return "-";
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  if (date.getUTCFullYear() <= 1) return "-";
  return new Intl.DateTimeFormat(policy.locale, {
    month: "short",
    day: "numeric",
    timeZone: normalizeTimeZone(policy.timeZone),
    ...options,
  }).format(date);
}

const dayMilliseconds = 86_400_000;

/** Numbers the calendar days of a time zone: the day a moment falls on there. */
export function calendarDays(timeZone: string): (time: number) => number {
  const format = new Intl.DateTimeFormat("en-CA", { timeZone: normalizeTimeZone(timeZone), year: "numeric", month: "2-digit", day: "2-digit" });
  return (time) => {
    const parts = format.formatToParts(time);
    const part = (type: string) => Number(parts.find((p) => p.type === type)?.value);
    return Math.round(Date.UTC(part("year"), part("month") - 1, part("day")) / dayMilliseconds);
  };
}

/** The days from first to last, numbered by calendarDays, such as "Dec 17 – 23". */
export function formatDayRange(first: number, last: number, locale: Locale): string {
  return new Intl.DateTimeFormat(locale, { month: "short", day: "numeric", timeZone: "UTC" }).formatRange(first * dayMilliseconds, last * dayMilliseconds);
}

export function formatNumber(
  value: number,
  policy: FormatPolicy = { locale: defaultLocale, timeZone: defaultTimeZone },
  options: Intl.NumberFormatOptions = {},
): string {
  return new Intl.NumberFormat(policy.locale, options).format(value);
}

/** A length of time as its largest whole unit: "40 minutes", "3 hours", "2 days". */
export function formatSpan(milliseconds: number, policy: FormatPolicy = activePolicy): string {
  const minutes = Math.max(1, Math.floor(milliseconds / 60_000));
  const [value, unit] = minutes < 60 ? [minutes, "minute"] : minutes < 2880 ? [Math.floor(minutes / 60), "hour"] : [Math.floor(minutes / 1440), "day"];
  return formatNumber(value, policy, { style: "unit", unit, unitDisplay: "long" });
}

export function formatCurrency(
  value: number,
  policy: FormatPolicy = { locale: defaultLocale, timeZone: defaultTimeZone },
  options: Intl.NumberFormatOptions = {},
): string {
  return formatNumber(value, policy, { style: "currency", currency: "USD", ...options });
}

export function formatPlural(
  value: number,
  forms: Partial<Record<Intl.LDMLPluralRule, string>> & { other: string },
  policy: FormatPolicy = { locale: defaultLocale, timeZone: defaultTimeZone },
): string {
  const rule = new Intl.PluralRules(policy.locale).select(value);
  return forms[rule] ?? forms.other;
}
