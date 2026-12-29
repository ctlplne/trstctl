// SPDX-License-Identifier: BUSL-1.1
import { useTranslation } from "@/i18n/I18nProvider";
import type { Role } from "@/lib/api";

/** Every permission the named roles grant together. */
export function permissionsOf(catalog: Role[], names: string[]): Set<string> {
  return new Set(catalog.filter((role) => names.includes(role.name)).flatMap((role) => role.permissions));
}

const difference = (after: Iterable<string>, before: ReadonlySet<string>) => [...after].filter((value) => !before.has(value)).sort();

function Lines({ before, after }: { before: Set<string>; after: Set<string> }) {
  const { t } = useTranslation();
  const gained = difference(after, before);
  const lost = difference(before, after);
  if (gained.length === 0 && lost.length === 0) return <p>{t("admin.access.roleDiff.same")}</p>;
  return (
    <>
      {gained.length > 0 ? <p className="wrap-anywhere">{t("admin.access.roleDiff.gained", { list: gained.join(", ") })}</p> : null}
      {lost.length > 0 ? <p className="wrap-anywhere">{t("admin.access.roleDiff.lost", { list: lost.join(", ") })}</p> : null}
    </>
  );
}

/** What saving the permissions of an existing custom role does, and to how many people. */
export function RoleChangeSummary({ role, permissions }: { role: Role; permissions: string[] }) {
  const { t } = useTranslation();
  const holders = role.holders;
  return (
    <section aria-labelledby="role-change-heading" aria-live="polite" className="grid gap-1 rounded-control border border-border p-3 text-sm">
      <h3 id="role-change-heading" className="font-semibold">
        {t("admin.access.roleDiff.heading")}
      </h3>
      {holders === undefined ? null : (
        <p>
          {holders === 0
            ? t("admin.access.roleDiff.nobody")
            : holders === 1
              ? t("admin.access.roleDiff.holderOne")
              : t("admin.access.roleDiff.holders", { count: String(holders) })}
        </p>
      )}
      <Lines before={new Set(role.permissions)} after={new Set(permissions)} />
      <p className="text-caption text-muted-foreground">{t("admin.access.roleDiff.judged")}</p>
    </section>
  );
}

/** What saving a person's roles adds to and takes from what they may do. */
export function MemberRoleSummary({ catalog, subject, before, after }: { catalog: Role[]; subject: string; before: string[]; after: string[] }) {
  const { t } = useTranslation();
  if ([...before].sort().join() === [...after].sort().join()) return null;
  return (
    <section aria-labelledby="member-change-heading" aria-live="polite" className="grid gap-1 rounded-control border border-border p-3 text-sm">
      <h3 id="member-change-heading" className="font-semibold wrap-anywhere">
        {t("admin.access.roleDiff.member", { subject })}
      </h3>
      <Lines before={permissionsOf(catalog, before)} after={permissionsOf(catalog, after)} />
      {difference(permissionsOf(catalog, before), permissionsOf(catalog, after)).length > 0 ? (
        <p className="text-caption text-muted-foreground">{t("admin.access.roleDiff.memberKeys")}</p>
      ) : null}
    </section>
  );
}
