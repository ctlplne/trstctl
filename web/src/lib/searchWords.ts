import type { MessageKey } from "@/i18n/messages";

/** The everyday words for each page, in each language of the console. Search matches a page by
 * what a person calls it or asks, not only by its title. */
export const pageWords: Record<string, MessageKey> = {
  "/": "search.words.home",
  "/journeys": "search.words.journeys",
  "/trust-operations": "search.words.trustOperations",
  "/certificates": "search.words.certificates",
  "/identities": "search.words.identities",
  "/identities/all": "search.words.allIdentities",
  "/owners": "search.words.owners",
  "/agents": "search.words.agents",
  "/discovery": "search.words.discovery",
  "/profiles": "search.words.profiles",
  "/request": "search.words.request",
  "/ca-hierarchy": "search.words.caHierarchy",
  "/move-certificates": "search.words.moveCertificates",
  "/ca-compromise": "search.words.caCompromise",
  "/workloads": "search.words.workloads",
  "/protocols": "search.words.protocols",
  "/ssh": "search.words.ssh",
  "/codesign": "search.words.codesign",
  "/secrets": "search.words.secrets",
  "/secrets/projects": "search.words.secretProjects",
  "/secrets/access": "search.words.machineAccess",
  "/secrets/developer": "search.words.secretDeveloper",
  "/secrets/sharing": "search.words.secretSharing",
  "/secrets/engines": "search.words.secretEngines",
  "/secrets/scanning": "search.words.secretScanning",
  "/secrets/sync": "search.words.secretSync",
  "/connectors": "search.words.connectors",
  "/ordered-rollouts": "search.words.orderedRollouts",
  "/policy": "search.words.policy",
  "/changes": "search.words.changes",
  "/risk": "search.words.risk",
  "/incidents": "search.words.incidents",
  "/approvals": "search.words.approvals",
  "/operations": "search.words.operations",
  "/notifications": "search.words.notifications",
  "/posture": "search.words.posture",
  "/graph": "search.words.graph",
  "/adcs-forests": "search.words.adcsForests",
  "/cmdb-sync": "search.words.cmdbSync",
  "/estate": "search.words.estate",
  "/migration": "search.words.migration",
  "/audit": "search.words.audit",
  "/privacy": "search.words.privacy",
  "/integrate": "search.words.integrate",
  "/integrate/api": "search.words.apiExplorer",
  "/assistant": "search.words.assistant",
  "/wizard": "search.words.wizard",
  "/admin/access": "search.words.access",
  "/admin/privileged-access": "search.words.privileged",
  "/admin/agent-access": "search.words.agentAccess",
  "/admin/system": "search.words.system",
  "/admin/editions": "search.words.editions",
};

/** The tabs and views of pages, and the lists that answer a common question. */
export const searchPlaces: Array<{ to: string; labelKey: MessageKey; wordsKey: MessageKey }> = [
  { to: "/certificates?expiry=30d", labelKey: "nav.task.expiringSoon.label", wordsKey: "search.words.expiring" },
  { to: "/identities?attention=failed", labelKey: "search.place.failedRenewals", wordsKey: "search.words.failedRenewals" },
  { to: "/certificates?tab=health", labelKey: "certificates.tabs.health", wordsKey: "search.words.certificateHealth" },
  { to: "/certificates?tab=crlct", labelKey: "certificates.tabs.crlct", wordsKey: "search.words.revocation" },
  { to: "/certificates?tab=renewal", labelKey: "certificates.tabs.renewal", wordsKey: "search.words.readiness" },
  { to: "/discovery?tab=sources", labelKey: "discovery.tabs.sources", wordsKey: "search.words.scanSources" },
  { to: "/discovery?tab=schedules", labelKey: "discovery.tabs.schedules", wordsKey: "search.words.scanSchedules" },
  { to: "/discovery?tab=runs", labelKey: "discovery.tabs.runs", wordsKey: "search.words.scanRuns" },
  { to: "/ca-hierarchy?tab=authorities", labelKey: "caHierarchy.workspace.tabs.authorities", wordsKey: "search.words.authorities" },
  { to: "/ca-hierarchy?tab=lifecycle", labelKey: "caHierarchy.workspace.tabs.lifecycle", wordsKey: "search.words.caLifecycle" },
  { to: "/ca-hierarchy?tab=imports", labelKey: "caHierarchy.workspace.tabs.imports", wordsKey: "search.words.caImports" },
  { to: "/incidents?tab=execute", labelKey: "incidents.workspace.tabs.execute", wordsKey: "search.words.incidentRun" },
  { to: "/incidents?tab=remediation", labelKey: "incidents.workspace.tabs.remediation", wordsKey: "search.words.remediation" },
  { to: "/incidents?tab=integrations", labelKey: "incidents.workspace.tabs.integrations", wordsKey: "search.words.incidentTools" },
  { to: "/incidents?tab=fleet", labelKey: "incidents.workspace.tabs.fleet", wordsKey: "search.words.reissue" },
  { to: "/incidents?tab=rehearsals", labelKey: "incidents.workspace.tabs.rehearsals", wordsKey: "search.words.rehearsals" },
  { to: "/notifications?view=channels", labelKey: "search.place.alertChannels", wordsKey: "search.words.channels" },
  { to: "/notifications?view=routing", labelKey: "search.place.alertRoutes", wordsKey: "search.words.routing" },
  { to: "/notifications?view=failures", labelKey: "search.place.alertFailures", wordsKey: "search.words.alertFailures" },
  { to: "/notifications?view=history", labelKey: "search.place.alertHistory", wordsKey: "search.words.alertHistory" },
  { to: "/admin/access?task=keys", labelKey: "admin.access.keysSummary", wordsKey: "search.words.accessKeys" },
];

// Words that a question has and a page does not need to have.
const filler = new Set(["a", "an", "the", "i", "my", "our", "how", "do", "does", "where", "can", "to", "of", "is", "are", "see", "find", "for", "me", "we"]);

/** Whether every telling word of the query is somewhere in the texts. */
export function answers(query: string, texts: readonly string[]): boolean {
  const haystack = texts.join(" \n ").toLowerCase();
  const needle = query.trim().toLowerCase();
  if (haystack.includes(needle)) return true;
  const words = needle.split(/[^\p{L}\p{N}]+/u).filter((word) => word && !filler.has(word));
  return words.length > 0 && words.every((word) => haystack.includes(word));
}
