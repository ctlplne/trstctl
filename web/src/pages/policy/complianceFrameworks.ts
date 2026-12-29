// SPDX-License-Identifier: BUSL-1.1

import type { MessageKey } from "@/i18n/messages";
import type { ComplianceEvidencePack } from "@/lib/api";

export type ComplianceFramework = ComplianceEvidencePack["framework"];

export const complianceFrameworks: Array<{ id: ComplianceFramework; labelKey: MessageKey }> = [
  { id: "pci-dss", labelKey: "policy.framework.pciDss" },
  { id: "hipaa", labelKey: "policy.framework.hipaa" },
  { id: "soc2", labelKey: "policy.framework.soc2" },
  { id: "nist-800-53", labelKey: "policy.framework.nist80053" },
  { id: "nist-csf-2.0", labelKey: "policy.framework.nistCsf20" },
  { id: "fedramp", labelKey: "policy.framework.fedramp" },
  { id: "cmmc-2.0", labelKey: "policy.framework.cmmc20" },
  { id: "cnsa-2.0", labelKey: "policy.framework.cnsa20" },
  { id: "fips-140", labelKey: "policy.framework.fips140" },
  { id: "common-criteria", labelKey: "policy.framework.commonCriteria" },
  { id: "cabf-br", labelKey: "policy.framework.cabfBR" },
  { id: "webtrust", labelKey: "policy.framework.webtrust" },
  { id: "etsi", labelKey: "policy.framework.etsi" },
  { id: "eidas", labelKey: "policy.framework.eidas" },
  { id: "nis2", labelKey: "policy.framework.nis2" },
];

export function frameworkLabel(framework: ComplianceFramework, t: (key: MessageKey) => string): string {
  const item = complianceFrameworks.find((candidate) => candidate.id === framework);
  if (!item) return framework;
  return t(item.labelKey);
}
