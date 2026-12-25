import { translateNow } from "@/i18n/I18nProvider";
import type { SSHStatus } from "@/lib/api";

export type SSHRevocationReach = NonNullable<SSHStatus["revocation_reach"]>;

/**
 * What a revocation reached: a host refuses a revoked SSH certificate only when
 * it holds the revocation list that names it.
 */
export function sshReachMessage(reach: SSHRevocationReach): string {
  if (reach.no_agent_keeps_list) {
    return translateNow("sshTrust.reach.noAgent");
  }
  if (reach.hosts_without_list.length === 0) {
    return translateNow("sshTrust.reach.all", { count: reach.hosts_with_list });
  }
  return translateNow("sshTrust.reach.some", {
    count: reach.hosts_with_list,
    hosts: reach.hosts_without_list.join(", "),
  });
}
