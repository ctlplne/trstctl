// SPDX-License-Identifier: BUSL-1.1

import { api, type FeatureMode } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

/** What this installation's license allows for one feature of internal/license, or null while that is being
 * read. An answer that cannot be read, or that does not list the feature, counts as enabled: the server
 * decides every request, so the console must not take a feature away because a read failed. */
export function useFeatureMode(feature: string): FeatureMode | null {
  const editions = useApiQuery(["deployment-edition"], () => api.editions(), { retry: false });
  if (editions.data) return editions.data.features?.find((item) => item.name === feature)?.mode ?? "enabled";
  return editions.error ? "enabled" : null;
}
