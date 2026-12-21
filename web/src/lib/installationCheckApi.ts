// SPDX-License-Identifier: BUSL-1.1

import { mutate, req } from "./apiTransport";
import type { InstallationCheck, InstallationCheckPreview, InstallationCheckRequest } from "./api-types.gen";

// Installation checks: the destination's enrolled host agent confirms that a
// certificate the requester installed is in place with its own key and is
// served. Split out of the main client by workflow, like the other operation modules.

export type InstallationRenewalKey = InstallationCheckRequest["renewal_key"];

/** Review the read-only check and the renewal key choice. Nothing changes. */
export const previewInstallationCheck = (identityId: string, targetId: string, renewalKey: InstallationRenewalKey) =>
  req<InstallationCheckPreview>(
    `/api/v1/identities/${encodeURIComponent(identityId)}/installation-check/preview?target_id=${encodeURIComponent(targetId)}&renewal_key=${encodeURIComponent(renewalKey)}`,
  );

/** Queue the reviewed check on the destination's enrolled host. */
export const requestInstallationCheck = (identityId: string, input: InstallationCheckRequest, idempotencyKey?: string) =>
  mutate<InstallationCheck>("POST", `/api/v1/identities/${encodeURIComponent(identityId)}/installation-check`, input, idempotencyKey);

/** Read the certificate's latest installation check and the host's answer. */
export const getInstallationCheck = (identityId: string) => req<InstallationCheck>(`/api/v1/identities/${encodeURIComponent(identityId)}/installation-check`);
