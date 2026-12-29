import { useEffect, useMemo } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { useCan } from "@/components/rbac";
import { api } from "@/lib/api";
import { useCapabilities, useRuntimeOperationExecution } from "@/lib/capabilities";
import { useApiQuery, useQueryClient } from "@/lib/query";

// The native store can be disabled while scanning and sync remain available.
// A denied or removed operation must hide its last snapshot immediately.
function useReport<T>(id: string, read: () => Promise<T>, permission = "secrets:read") {
  const { user } = useAuth();
  const canRead = useCan(permission);
  const { error: capabilityError } = useCapabilities();
  const operation = useRuntimeOperationExecution(id);
  const enabled = !capabilityError && canRead && operation.runnable && typeof read === "function";
  const client = useQueryClient();
  const query = useApiQuery(["secret-posture", user?.tenant_id, user?.subject, id, enabled, operation.state], () => read(), {
    enabled,
    gcTime: 0,
    retry: false,
  });
  useEffect(() => {
    // gcTime schedules cleanup. Access can return before that timer fires,
    // so discard the previously authorized snapshot at the permission boundary.
    if (!enabled) client.removeQueries({ queryKey: ["secret-posture", user?.tenant_id, user?.subject, id, true], type: "inactive" });
  }, [client, enabled, user?.tenant_id, user?.subject, id]);
  return enabled && !query.errorValue ? query.data : null;
}

export function useSecretPosture() {
  const ownerRows = useReport("listOwners", api.owners, "owners:read");
  const owners = useMemo(() => [...(ownerRows ?? [])].sort((left, right) => left.name.localeCompare(right.name)), [ownerRows]);
  const repoScanPosture = useReport("getSecretRepositoryScanning", api.secretRepositoryScanning);
  const thirdPartyPosture = useReport("getThirdPartySecretScanning", api.thirdPartySecretScanning);
  const cloudManagers = useReport("getCloudSecretManagerIntegration", api.cloudSecretManagers);
  const operatorPosture = useReport("getKubernetesSecretOperator", api.kubernetesSecretOperator);
  const workloadInjection = useReport("getSecretWorkloadInjection", api.secretWorkloadInjection);
  const unvaultedPosture = useReport("getUnvaultedSecretPosture", api.unvaultedSecrets);
  const syncCatalog = useReport("listSecretSyncTargets", api.secretSyncTargets);
  return {
    owners,
    ownersAvailable: ownerRows !== null,
    repoScanPosture,
    thirdPartyPosture,
    cloudManagers,
    operatorPosture,
    workloadInjection,
    unvaultedPosture,
    syncCatalog,
  };
}
