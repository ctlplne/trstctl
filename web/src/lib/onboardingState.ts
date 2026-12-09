export function tenantSetupQueryKey(tenant: string | undefined) {
  return ["tenant-setup-checklist", tenant ?? ""] as const;
}

// Older consoles cached a public identity ID. The current guide requires the
// exact CSR and issuance receipt, so discard the obsolete hint on entry.
export function forgetIssuedIdentity(): void {
  try {
    localStorage.removeItem("trstctl:onboarding-issued-identity");
  } catch {
    // Storage can be unavailable in a restricted browser.
  }
}
