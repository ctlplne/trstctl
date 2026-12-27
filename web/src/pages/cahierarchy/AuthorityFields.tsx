import { useState } from "react";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { CASpec } from "@/lib/api-types.gen";
import { durationField, durationSeconds } from "@/lib/duration";

const keyKinds: [string, MessageKey][] = [
  ["ECDSA-P256", "authority.key.ecdsa"],
  ["ML-DSA-44", "authority.key.mldsa44"],
  ["ML-DSA-65", "authority.key.mldsa65"],
  ["ML-DSA-87", "authority.key.mldsa87"],
];

type Typed = { name: string; organization: string; key: string; life: string; names: string; pathLength: string };

const namesOf = (text: string) => text.split(/[\s,]+/).filter(Boolean);

function typedFrom(spec: Partial<CASpec>): Typed {
  return {
    name: spec.common_name ?? "",
    organization: spec.organization ?? "",
    key: (spec.signature_algorithm || "ECDSA-P256").toUpperCase(),
    life: spec.ttl_seconds ? durationField(spec.ttl_seconds) : "",
    names: (spec.permitted_dns_domains ?? []).join(", "),
    pathLength: String(spec.max_path_len ?? 0),
  };
}

// The order of the keys is that of the defaults, so that the expert view reads like them.
function specFrom(typed: Typed, rest: Partial<CASpec>): CASpec {
  const spec: CASpec = {
    ...rest,
    common_name: typed.name.trim(),
    max_path_len: Number(typed.pathLength) || 0,
    signature_algorithm: typed.key,
    ttl_seconds: durationSeconds(typed.life) ?? 0,
  };
  delete spec.organization;
  delete spec.permitted_dns_domains;
  if (typed.organization.trim()) spec.organization = typed.organization.trim();
  if (namesOf(typed.names).length) spec.permitted_dns_domains = namesOf(typed.names);
  return spec;
}

/** The settings of a new CA as fields, with the same settings as JSON for who wants it. spec() is
 * the settings, or the sentence that says what to correct. */
export function useAuthorityDraft(initial: Partial<CASpec>) {
  const { t } = useTranslation();
  const [typed, setTyped] = useState(() => typedFrom(initial));
  const [json, setJSON] = useState(() => JSON.stringify(initial, null, 2));
  // What was written in the expert view is taken as it stands; the server says what it refuses.
  const [expert, setExpert] = useState(false);

  function change(patch: Partial<Typed>) {
    const next = { ...typed, ...patch };
    setExpert(false);
    setTyped(next);
    setJSON((current) => JSON.stringify(specFrom(next, parsed(current) ?? {}), null, 2));
  }

  function changeJSON(text: string) {
    setJSON(text);
    setExpert(true);
    const spec = parsed(text);
    if (spec) setTyped(typedFrom(spec));
  }

  function problem(): string | null {
    if (!typed.name.trim()) return t("authority.field.nameRequired");
    if (!(Number(durationSeconds(typed.life)) > 0)) return t("authority.field.lifeInvalid");
    if (!/^\d+$/.test(typed.pathLength.trim())) return t("authority.field.pathInvalid");
    return null;
  }

  function spec(): CASpec | string {
    const value = parsed(json);
    if (!value) return t("authority.json.invalid");
    return (expert ? null : problem()) ?? value;
  }

  return { typed, json, change, changeJSON, spec };
}

function parsed(text: string): CASpec | null {
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? (value as CASpec) : null;
  } catch {
    return null;
  }
}

export type AuthorityDraft = ReturnType<typeof useAuthorityDraft>;

export function AuthorityFields({ draft, brief = false }: { draft: AuthorityDraft; brief?: boolean }) {
  const { t } = useTranslation();
  const { typed, change } = draft;
  const label = "grid gap-1 text-sm font-medium";
  const hint = "text-caption font-normal text-muted-foreground";
  return (
    <div className="grid gap-3">
      <label className={label}>
        {t("authority.field.name")}
        <Input value={typed.name} onChange={(event) => change({ name: event.target.value })} autoComplete="off" />
      </label>
      {brief ? null : (
        <label className={label}>
          {t("authority.field.organization")}
          <Input value={typed.organization} onChange={(event) => change({ organization: event.target.value })} autoComplete="organization" />
        </label>
      )}
      {brief ? null : (
        <label className={label}>
          {t("authority.field.key")}
          <Select value={typed.key} onChange={(event) => change({ key: event.target.value })}>
            {keyKinds.map(([value, key]) => (
              <option key={value} value={value}>
                {t(key)}
              </option>
            ))}
          </Select>
        </label>
      )}
      <label className={label}>
        {t("authority.field.life")}
        <Input value={typed.life} onChange={(event) => change({ life: event.target.value })} autoComplete="off" />
        <span className={hint}>{t("authority.field.lifeHelp")}</span>
      </label>
      {brief ? null : (
        <>
          <label className={label}>
            {t("authority.field.names")}
            <Input value={typed.names} onChange={(event) => change({ names: event.target.value })} autoComplete="off" />
            <span className={hint}>{t("authority.field.namesHelp")}</span>
          </label>
          <label className={label}>
            {t("authority.field.pathLength")}
            <Input type="number" min={0} value={typed.pathLength} onChange={(event) => change({ pathLength: event.target.value })} />
            <span className={hint}>{t("authority.field.pathLengthHelp")}</span>
          </label>
          <details>
            <summary className="cursor-pointer text-sm">{t("authority.json.summary")}</summary>
            <label className={`${label} mt-2`}>
              {t("authority.json.label")}
              <textarea
                className="ui-input min-h-32 font-mono text-xs"
                rows={8}
                value={draft.json}
                onChange={(event) => draft.changeJSON(event.target.value)}
              />
            </label>
          </details>
        </>
      )}
      <PlannedCertificate draft={draft} />
    </div>
  );
}

/** The certificate that the request will ask for, before anything is asked. */
function PlannedCertificate({ draft }: { draft: AuthorityDraft }) {
  const { t, formatDate } = useTranslation();
  const [now] = useState(() => Date.now());
  const spec = draft.spec();
  if (typeof spec === "string") return <p className="text-sm text-muted-foreground">{spec}</p>;
  const keyName = (algorithm = "ECDSA-P256") => {
    const known = keyKinds.find(([value]) => value === algorithm.toUpperCase());
    return known ? t(known[1]) : algorithm;
  };
  const rows: [MessageKey, string][] = [
    ["authority.plan.subject", [`CN=${spec.common_name}`, spec.organization ? `O=${spec.organization}` : ""].filter(Boolean).join(", ")],
    ["authority.field.key", keyName(spec.signature_algorithm)],
    ["authority.plan.until", formatDate(new Date(now + (spec.ttl_seconds ?? 0) * 1000).toISOString())],
    ["authority.field.names", spec.permitted_dns_domains?.join(", ") || t("ceremonyReview.anyName")],
    ["authority.field.pathLength", String(spec.max_path_len ?? 0)],
    ["authority.plan.use", t("authority.plan.useValue")],
  ];
  return (
    <section aria-label={t("authority.plan.heading")} className="rounded-control border border-border bg-muted/40 p-3">
      <h4 className="text-sm font-semibold">{t("authority.plan.heading")}</h4>
      <dl className="mt-2 grid gap-2 text-sm sm:grid-cols-2">
        {rows.map(([key, value]) => (
          <div key={key} className="min-w-0 wrap-anywhere">
            <dt className="text-caption text-muted-foreground">{t(key)}</dt>
            <dd>
              <bdi>{value}</bdi>
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
