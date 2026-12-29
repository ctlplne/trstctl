// SPDX-License-Identifier: BUSL-1.1

import { paidMessageSources } from "@paid-console";
import { messages, type MessageKey } from "@/i18n/messages";

/** Every sentence of the console that is being built, the paid screens' included. */
export const everyMessage = { ...messages, ...paidMessageSources } as Record<MessageKey, { defaultMessage: string; description?: string }>;
