// SPDX-License-Identifier: BUSL-1.1
//
// What the paid console may add to the Core console. ee/web/src/index.ts exports
// one value of this type, and core.ts is its empty twin. Everything that is
// loaded later is a function, so that reading the value imports no screen.

import type { ComponentType } from "react";
import type { MessageKey } from "@/i18n/messages";
import type { ComplianceReportSchedule } from "@/lib/api-types.gen";
import type { NavItem, SpaceId } from "@/lib/navigation";

export interface PaidRoute {
  /** The address, starting with a slash. */
  path: string;
  /** "shell" is a page behind sign-in in the console frame; "standalone" brings its own. */
  plane: "shell" | "standalone";
  load: () => Promise<{ default: ComponentType }>;
}

export interface PaidNavigationEntry {
  space: SpaceId;
  /** The label key of the group of that space which the entry joins. */
  group: MessageKey;
  item: NavItem;
}

/** The named places on Core pages, each with what the page hands to the panel. */
export interface PaidPanelProps {
  "platform.providerProvisioning": { enabled: boolean };
  "access.recordingSearch": Record<string, never>;
  "audit.anchoring": Record<string, never>;
  "policy.reportSchedule": { onCreated: () => void };
  "policy.reportRunNow": { schedule: ComplianceReportSchedule; onRequested?: (schedule: ComplianceReportSchedule) => void };
  "policy.reportSigningKey": Record<string, never>;
  "caHierarchy.managedKeys": Record<string, never>;
  "connectors.applianceHSM": { config: string; onChange: (value: string) => void };
}

export type PaidPanelPlace = keyof PaidPanelProps;

export type PaidPanels = {
  [Place in PaidPanelPlace]?: () => Promise<{ default: ComponentType<PaidPanelProps[Place]> }>;
};

export interface PaidConsole {
  routes: readonly PaidRoute[];
  navigation: readonly PaidNavigationEntry[];
  panels: PaidPanels;
  /** The runtime catalog that the message generator writes for the paid screens. It loads with the first paid screen. */
  messages: () => Promise<{ keys: readonly string[]; values: readonly string[] }>;
}
