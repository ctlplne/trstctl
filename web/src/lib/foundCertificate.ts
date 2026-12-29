import type { Certificate } from "@/lib/api";
import { safeCSRExampleName } from "@/lib/csrCommand";
import { endpointBindingDefaultsHref } from "@/lib/endpointBindingDefaults";

/** The DNS names of a certificate that trstctl found, its common name first. A
 * replacement has to cover all of them, or some client stops trusting the service. */
export function certificateDNSNames(certificate: Pick<Certificate, "subject" | "sans">): string[] {
  const common = /(?:^|,)\s*CN=([^,+]+)/i.exec(certificate.subject)?.[1] ?? "";
  const names = [common, ...(certificate.sans ?? [])].map((name) => name.trim().toLowerCase());
  return [...new Set(names)].filter((name) => name.includes(".") && !ipv4.test(name) && safeCSRExampleName(name.replace(/^\*\./, "")) !== null);
}

const ipv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const ipv6 = /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}$/;

function certificateAddresses(certificate: Pick<Certificate, "sans">): string[] {
  const values = (certificate.sans ?? []).map((value) => value.trim().toLowerCase());
  return [...new Set(values)].filter((value) => ipv4.test(value) || ipv6.test(value));
}

export function replaceFoundCertificateHref(certificate: Pick<Certificate, "id">): string {
  return `/request?replaces=${encodeURIComponent(certificate.id)}`;
}

/** The destination form that lets an agent install the replacement and renew it. */
export function installReplacementHref(certificate: Pick<Certificate, "id" | "subject" | "sans" | "owner_id">): string {
  const search = { owner_id: certificate.owner_id, identity_name: certificateDNSNames(certificate)[0], certificate_id: certificate.id };
  return endpointBindingDefaultsHref(search) ?? "/connectors";
}

/** An OpenSSL command that makes a key on the host and a request for every name and
 * address of the certificate. Nothing but DNS labels and digits reaches the shell. */
export function certificateRequestCommand(certificate: Pick<Certificate, "subject" | "sans">): string {
  const names = certificateDNSNames(certificate);
  const file = names[0]!.replace(/^\*\./, "");
  const sans = [...names.map((name) => `DNS:${name}`), ...certificateAddresses(certificate).map((address) => `IP:${address}`)].join(",");
  return (
    "(umask 077; openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -nodes " +
    `-keyout ${file}.key -out ${file}.csr -subj "/CN=${names[0]}" -addext "subjectAltName=${sans}")`
  );
}
