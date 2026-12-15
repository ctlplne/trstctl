// SPDX-License-Identifier: BUSL-1.1

import { useCapabilities, useRuntimeOperationExecution } from "./capabilities";

type ProtocolReadOrRotation = "getSSHStatus" | "getSSHFleet" | "getSSHKRLFleet" | "getOIDCIssuer" | "listWorkloadJWTKeys" | "rotateWorkloadJWTKey";

// A failed refresh can leave the last successful catalog in the query cache.
// Do not start a protocol read or show cached keys on that stale decision.
export function useProtocolOperation(id: ProtocolReadOrRotation) {
  const { error } = useCapabilities();
  const access = useRuntimeOperationExecution(id);
  if (!error && !access.checking) return access;
  return { ...access, state: "unknown" as const, runnable: false, unavailable: null, operation: null };
}
