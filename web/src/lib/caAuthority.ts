// SPDX-License-Identifier: BUSL-1.1

import type { CAAuthority } from "@/lib/api";

/** A root whose private key is kept offline: nothing in this installation can sign with it. */
export function isOfflineRoot(authority: CAAuthority): boolean {
  const kind = (authority.kind ?? "").toLowerCase();
  return kind === "offline_root" || (kind === "root" && !authority.signer_handle);
}
