// SPDX-License-Identifier: BUSL-1.1

import { lazy, Suspense, type ComponentType } from "react";
import { paidConsole } from "@paid-console";
import type { PaidPanelPlace, PaidPanelProps } from "@/edition/types";

function lazyPanel<Props extends object>(load?: () => Promise<{ default: ComponentType<Props> }>) {
  return load && lazy(load);
}

const loaded = {
  "platform.providerProvisioning": lazyPanel(paidConsole.panels["platform.providerProvisioning"]),
} satisfies Record<PaidPanelPlace, unknown>;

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
