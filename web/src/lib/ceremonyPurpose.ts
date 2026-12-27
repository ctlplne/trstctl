import type { MessageKey } from "@/i18n/messages";

/** What a key ceremony is for, in words. The server names the purpose with a prefix and a digest of
 * the plan; the digest means nothing to a person who has to approve it. */
const purposeMessages: [prefix: string, key: MessageKey][] = [
  ["root:", "caHierarchy.purpose.root"],
  ["intermediate-csr:", "caHierarchy.purpose.intermediateCSR"],
  ["intermediate:", "caHierarchy.purpose.intermediate"],
  ["offline-root-rekey:", "caHierarchy.purpose.offlineRootRekey"],
  ["offline-root:", "caHierarchy.purpose.offlineRoot"],
  ["offline-cross-sign:", "caHierarchy.purpose.offlineCrossSign"],
  ["cross-sign:", "caHierarchy.purpose.crossSign"],
  ["rotation:", "caHierarchy.purpose.rotation"],
  ["prepare-existing-ca:", "caHierarchy.purpose.prepareExisting"],
  ["import-ca-key:", "caHierarchy.purpose.importKey"],
  ["revoke-ca:", "caHierarchy.purpose.revoke"],
  ["last-crl:", "caHierarchy.purpose.lastList"],
  ["upstream-standing:", "caHierarchy.purpose.upstreamStanding"],
];

/** The message key that describes a purpose, or undefined for one this console does not know. */
export function ceremonyPurposeKey(purpose: string | undefined): MessageKey | undefined {
  return purposeMessages.find(([prefix]) => purpose?.startsWith(prefix))?.[1];
}

/** The words for a purpose; a purpose that no message knows reads as a plain key ceremony. */
export function ceremonyPurposeText(t: (key: MessageKey) => string, purpose: string | undefined): string {
  return t(ceremonyPurposeKey(purpose) ?? "caHierarchy.purpose.unknown");
}
