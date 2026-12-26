// SPDX-License-Identifier: BUSL-1.1

import { useMemo } from "react";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Identity } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

type Row = { id: string; name: string; attributes?: Identity["attributes"] };

/** Names identities in a list of choices. One certificate installed on several servers gives
 * several identities with the same name, so each of those also says where it is installed.
 * Nothing is read while every name is different, and a failed read leaves the plain names. */
export function useIdentityNames(rows: Row[]): (id: string, name: string) => string {
  const { t } = useTranslation();
  const counts = new Map<string, number>();
  for (const row of rows) counts.set(row.name, (counts.get(row.name) ?? 0) + 1);
  const shared = rows.filter((row) => (counts.get(row.name) ?? 0) > 1);
  const needRecords = shared.some((row) => !row.attributes);
  const records = useApiQuery(["identity-names", "identities"], () => api.identities(), {
    enabled: needRecords && typeof api.identities === "function",
    retry: false,
  });
  const targets = useApiQuery(["identity-names", "targets"], () => api.connectorTargets(), {
    enabled: shared.length > 0 && typeof api.connectorTargets === "function",
    retry: false,
  });
  const destinations = useMemo(() => new Map((targets.data?.items ?? []).map((target) => [target.id, target.name])), [targets.data]);
  return (id, name) => {
    if ((counts.get(name) ?? 0) < 2) return name;
    const row = rows.find((item) => item.id === id);
    const attributes = row?.attributes ?? records.data?.find((item) => item.id === id)?.attributes;
    const destination = destinations.get(String(attributes?.deployment_target_id ?? ""));
    return destination ? t("identities.nameAtDestination", { name, destination }) : name;
  };
}
