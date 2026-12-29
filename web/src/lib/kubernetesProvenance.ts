// Which kind of Kubernetes object asked for a certificate: a cert-manager CertificateRequest,
// or trstctl's own Certificate. A certificate that both asked for counts as cert-manager's.
export function onlyTrstctlCertificates(provenance?: ReadonlyArray<{ source?: string }>): boolean {
  return Boolean(provenance?.length) && provenance!.every((item) => item.source === "native");
}
