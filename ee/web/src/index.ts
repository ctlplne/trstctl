// SPDX-License-Identifier: LicenseRef-trstctl-EE
//
// Everything the paid console adds to the Core console. It imports no screen and
// no package: each screen loads when it is first opened.

import type { PaidConsole } from "@/edition/types";

export { messages as paidMessageSources } from "./i18n/messages";

export const paidConsole: PaidConsole = {
  routes: [
    // The provider console is a separate plane: its operator signs in with the
    // provider's own directory, not with a session of one organization.
    {
      path: "/provider",
      plane: "standalone",
      load: () =>
        import("./pages/Provider").then((page) => ({
          default: page.ProviderRoute,
        })),
    },
    {
      path: "/adcs-forests",
      plane: "shell",
      load: () => import("./pages/AdcsForests").then((page) => ({ default: page.AdcsForests })),
    },
    {
      path: "/appliance-hsm-keys",
      plane: "shell",
      load: () => import("./pages/ApplianceHsmKeys").then((page) => ({ default: page.ApplianceHsmKeys })),
    },
    { path: "/cmdb-sync", plane: "shell", load: () => import("./pages/CmdbSync").then((page) => ({ default: page.CmdbSync })) },
    { path: "/admin/privileged-access/cases", plane: "shell", load: () => import("./pages/Cases").then((page) => ({ default: page.Cases })) },
    {
      path: "/access/campaigns",
      plane: "shell",
      load: () => import("./pages/AccessCampaigns").then((page) => ({ default: page.AccessCampaigns })),
    },
    { path: "/central-policy", plane: "shell", load: () => import("./pages/PolicyFleet").then((page) => ({ default: page.PolicyFleet })) },
    { path: "/estate", plane: "shell", load: () => import("./pages/Estate").then((page) => ({ default: page.Estate })) },
  ],
  navigation: [
    {
      space: "platform",
      group: "nav.group.detectRespond",
      item: {
        to: "/adcs-forests",
        under: "/migration",
        labelKey: "nav.item.adcsForests",
        icon: "certificate",
        mode: "real",
        featureIds: ["F6"],
      },
    },
    {
      space: "platform",
      group: "nav.group.infrastructure",
      item: {
        to: "/appliance-hsm-keys",
        under: "/connectors",
        labelKey: "nav.item.applianceHsmKeys",
        icon: "connector",
        mode: "real",
        featureIds: ["F7"],
      },
    },
    {
      space: "platform",
      group: "nav.group.infrastructure",
      item: { to: "/cmdb-sync", under: "/connectors", labelKey: "nav.item.cmdbSync", icon: "connector", mode: "real", featureIds: ["F29"] },
    },
    {
      space: "platform",
      group: "nav.group.adminConsole",
      item: {
        to: "/admin/privileged-access/cases",
        under: "/admin/privileged-access",
        labelKey: "nav.item.accessCases",
        icon: "platform",
        mode: "real",
        featureIds: ["F8"],
      },
    },
    {
      space: "platform",
      group: "nav.group.governAdminister",
      item: { to: "/access/campaigns", under: "/policy", labelKey: "nav.item.accessCampaigns", icon: "approval", mode: "real", featureIds: ["F62"] },
    },
    {
      space: "platform",
      group: "nav.group.governAdminister",
      item: { to: "/central-policy", under: "/policy", labelKey: "nav.item.centralPolicy", icon: "policy", mode: "real", featureIds: ["F29"] },
    },
    {
      space: "platform",
      group: "nav.group.detectRespond",
      item: { to: "/estate", labelKey: "nav.item.estate", icon: "graph", mode: "real", featureIds: ["F52"] },
    },
  ],
  panels: {
    "connectors.applianceHSM": () =>
      import("./pages/appliancehsm/DestinationPanel").then((panel) => ({
        default: panel.DestinationPanel,
      })),
    "platform.providerProvisioning": () =>
      import("./pages/platform/ManagedTenantProvisioning").then((panel) => ({
        default: panel.ManagedTenantProvisioning,
      })),
    "access.recordingSearch": () =>
      import("./pages/PAMRecordingSearchPanel").then((panel) => ({
        default: panel.PAMRecordingSearchPanel,
      })),
    "audit.anchoring": () =>
      import("./pages/audit/AuditAnchoringPanel").then((panel) => ({
        default: panel.AuditAnchoringPanel,
      })),
    "policy.reportSchedule": () =>
      import("./pages/policy/ReportSchedulePanel").then((panel) => ({
        default: panel.ReportSchedulePanel,
      })),
    "policy.reportRunNow": () =>
      import("./pages/policy/ScheduleReportActions").then((panel) => ({
        default: panel.ScheduleRunNow,
      })),
    "policy.reportSigningKey": () =>
      import("./pages/policy/ScheduleReportActions").then((panel) => ({
        default: panel.ReportSigningKeyDownload,
      })),
    "caHierarchy.managedKeys": () =>
      import("./pages/cahierarchy/CAHierarchyCustodyParts").then((panel) => ({
        default: panel.ManagedKeyCustodyWorkspace,
      })),
  },
  messages: () =>
    import("./i18n/catalog.en-US.runtime.gen").then((catalog) => ({
      keys: catalog.orderedMessageKeys,
      values: catalog.defaultMessageValues,
    })),
};
