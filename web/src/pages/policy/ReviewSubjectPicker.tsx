import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type NHIReviewItemRequest } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { readRows } from "@/lib/countAcrossPages";

const shownMatches = 8;

/** Everything a person can put into a review by searching for it: members, access keys and
 * machine identities. A list the caller may not read is simply left out. */
async function reviewable(): Promise<NHIReviewItemRequest[]> {
  const readable = <T,>(read: Promise<T>, none: T) => read.catch(() => none);
  const [members, keys, identities] = await Promise.all([
    // The server gives at most a hundred rows a page.
    readable(readRows(api.members), { items: [], more: false }),
    readable(readRows(api.apiTokens), { items: [], more: false }),
    readable(api.identities(), []),
  ]);
  return [
    ...members.items.map((member) => ({
      nhi_id: `member:${member.subject}`,
      nhi_kind: "person",
      display_name: member.display_name || member.subject,
      resource: "this organization",
      entitlement: `roles ${member.roles.join(", ") || "none"}`,
    })),
    ...keys.items.map((key) => ({
      nhi_id: `token:${key.id}`,
      nhi_kind: "access_key",
      display_name: `access key of ${key.subject}`,
      resource: `access key ${key.id}`,
      entitlement: `scopes ${key.scopes.join(", ")}`,
    })),
    ...identities.map((identity) => ({
      nhi_id: `id:${identity.id}`,
      nhi_kind: identity.kind,
      display_name: identity.name,
      resource: identity.name,
      entitlement: identity.status,
    })),
  ];
}

export function ReviewSubjectPicker({ items, onChange }: { items: NHIReviewItemRequest[]; onChange: (items: NHIReviewItemRequest[]) => void }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState("");
  const query = useApiQuery(["access-review", "reviewable"], reviewable, { enabled: search.trim() !== "" });
  const wanted = search.trim().toLowerCase();
  const chosen = new Set(items.map((item) => item.nhi_id));
  const matches = wanted
    ? (query.data ?? []).filter((item) => !chosen.has(item.nhi_id) && `${item.display_name} ${item.nhi_id}`.toLowerCase().includes(wanted))
    : [];
  return (
    <div className="grid gap-2 lg:col-span-6">
      <Field label={t("policy.nhiReview.picker.search")}>
        {(control) => <Input {...control} type="search" value={search} onChange={(event) => setSearch(event.target.value)} />}
      </Field>
      {matches.length ? (
        <ul className="grid gap-1" aria-label={t("policy.nhiReview.picker.matches")}>
          {matches.slice(0, shownMatches).map((item) => (
            <li key={item.nhi_id}>
              <Button type="button" size="sm" variant="outline" onClick={() => onChange([...items, item])}>
                {t("policy.nhiReview.picker.add", { name: item.display_name ?? item.nhi_id, kind: item.nhi_kind })}
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
      {wanted && query.data && !matches.length ? <p className="text-muted-foreground">{t("policy.nhiReview.picker.none")}</p> : null}
      {items.length ? (
        <ul className="grid gap-1" aria-label={t("policy.nhiReview.picker.chosen")}>
          {items.map((item) => (
            <li key={item.nhi_id} className="flex flex-wrap items-center justify-between gap-2">
              <span className="wrap-anywhere">
                {item.display_name} · {item.entitlement}
              </span>
              <Button type="button" size="sm" variant="ghost" onClick={() => onChange(items.filter((other) => other.nhi_id !== item.nhi_id))}>
                {t("policy.nhiReview.picker.remove", { name: item.display_name ?? item.nhi_id })}
              </Button>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
