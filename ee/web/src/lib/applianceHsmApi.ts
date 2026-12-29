// SPDX-License-Identifier: LicenseRef-trstctl-EE

import type { ApplianceHSMKey, ApplianceHSMKeyList } from "@/lib/api-types.gen";
import { mutate, req } from "@/lib/apiTransport";

const base = "/api/v1/appliance-hsm";

export const applianceHsmApi = {
  keys: () => req<ApplianceHSMKeyList>(`${base}/keys`),
  markRemoved: (target_id: string, key_object: string) => mutate<ApplianceHSMKey>("POST", `${base}/keys/mark-removed`, { target_id, key_object }),
};
