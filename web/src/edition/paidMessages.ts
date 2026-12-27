// SPDX-License-Identifier: BUSL-1.1

import { paidConsole } from "@paid-console";
import { addMessages } from "@/i18n/messages";

let loading: Promise<void> | undefined;

/** Adds the paid screens' sentences to the catalog, once. */
export function loadPaidMessages(): Promise<void> {
  loading ??= paidConsole.messages().then(
    ({ keys, values }) => addMessages(keys, values),
    (error: unknown) => {
      loading = undefined;
      throw error;
    },
  );
  return loading;
}

/** A loader for a paid screen that has its sentences in place before the screen's code runs,
 * so that the first page a browser loads carries none of them. */
export function withPaidMessages<T>(load: () => Promise<T>): () => Promise<T> {
  return () => loadPaidMessages().then(load);
}
