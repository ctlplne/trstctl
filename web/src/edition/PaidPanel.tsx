// SPDX-License-Identifier: BUSL-1.1

import { lazy, Suspense, type ComponentType } from "react";
import { paidConsole } from "@paid-console";
import { withPaidMessages } from "@/edition/paidMessages";
import type { PaidPanelPlace, PaidPanelProps } from "@/edition/types";

function lazyPanel<Props extends object>(load?: () => Promise<{ default: ComponentType<Props> }>) {
  return load && lazy(withPaidMessages(load));
}

const loaded = {
  "platform.providerProvisioning": lazyPanel(paidConsole.panels["platform.providerProvisioning"]),
  "access.recordingSearch": lazyPanel(paidConsole.panels["access.recordingSearch"]),
  "audit.anchoring": lazyPanel(paidConsole.panels["audit.anchoring"]),
  "policy.reportSchedule": lazyPanel(paidConsole.panels["policy.reportSchedule"]),
  "policy.reportRunNow": lazyPanel(paidConsole.panels["policy.reportRunNow"]),
  "policy.reportSigningKey": lazyPanel(paidConsole.panels["policy.reportSigningKey"]),
  "caHierarchy.managedKeys": lazyPanel(paidConsole.panels["caHierarchy.managedKeys"]),
  "connectors.applianceHSM": lazyPanel(paidConsole.panels["connectors.applianceHSM"]),
} satisfies Record<PaidPanelPlace, unknown>;

/** Whether the console has anything for a place, for a page that would otherwise show an empty tab or heading. */
export function hasPaidPanel(place: PaidPanelPlace): boolean {
  return paidConsole.panels[place] !== undefined;
}

/** PaidPanel is a named place on a Core page. It shows nothing without the paid console. */
export function PaidPanel<Place extends PaidPanelPlace>({ place, props }: { place: Place; props: PaidPanelProps[Place] }) {
  const Panel = loaded[place] as unknown as ComponentType<PaidPanelProps[Place]> | undefined;
  if (!Panel) return null;
  return (
    <Suspense fallback={null}>
      <Panel {...props} />
    </Suspense>
  );
}
