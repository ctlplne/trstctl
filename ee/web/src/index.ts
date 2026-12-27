// SPDX-License-Identifier: LicenseRef-trstctl-EE
//
// Everything the paid console adds to the Core console. It imports no screen and
// no package: each screen loads when it is first opened.

import type { PaidConsole } from "@/edition/types";
import { defaultMessageValues, orderedMessageKeys } from "./i18n/catalog.en-US.runtime.gen";

export { messages as paidMessageSources } from "./i18n/messages";

export const paidConsole: PaidConsole = {
  routes: [
    // The provider console is a separate plane: its operator signs in with the
    // provider's own directory, not with a session of one organization.
    { path: "/provider", plane: "standalone", load: () => import("./pages/Provider").then((page) => ({ default: page.ProviderRoute })) },
  ],
  navigation: [],
  panels: {
    "platform.providerProvisioning": () => import("./pages/platform/ManagedTenantProvisioning").then((panel) => ({ default: panel.ManagedTenantProvisioning })),
  },
  messages: { keys: orderedMessageKeys, values: defaultMessageValues },
};
