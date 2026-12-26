import type { MessageKey } from "@/i18n/messages";

/** One field a person types; the example is made from what they typed. */
export interface ExampleField {
  key: string;
  nameKey: MessageKey;
  placeholder: string;
  /** A file that holds a secret. The example keeps the path, never the value. */
  secretFile?: boolean;
  number?: boolean;
}

export interface CAExample {
  type: string;
  id: string;
  fields: ExampleField[];
  fixed?: Record<string, unknown>;
}

const endpoint = (placeholder: string): ExampleField => ({ key: "endpoint", nameKey: "caExample.endpoint", placeholder });
const file = (key: string, placeholder: string, nameKey: MessageKey): ExampleField => ({ key, nameKey, placeholder, secretFile: true });

/** The settings of each kind of external CA, with the names the server reads. */
export const caExamples: Record<string, CAExample> = {
  ACME: {
    type: "letsencrypt",
    id: "corp-acme",
    fields: [
      { key: "directory_url", nameKey: "caExample.directory", placeholder: "https://acme.corp.example/directory" },
      { key: "caa_issuer_domain", nameKey: "caExample.caaIssuer", placeholder: "acme.corp.example" },
    ],
    fixed: { upstream_dns01: true },
  },
  StepCA: {
    type: "smallstep",
    id: "step-ca",
    fields: [
      endpoint("https://ca.corp.example:9000"),
      { key: "provisioner_name", nameKey: "caExample.provisioner", placeholder: "admin" },
      file("provisioner_key_ref", "/etc/trstctl/stepca-provisioner.jwe", "caExample.provisionerKey"),
      file("provisioner_password_ref", "/etc/trstctl/stepca-provisioner.password", "caExample.provisionerPassword"),
    ],
  },
  DigiCert: {
    type: "digicert",
    id: "digicert",
    fields: [endpoint("https://www.digicert.com/services/v2"), file("api_key_ref", "/etc/trstctl/digicert-api-key", "caExample.apiKey")],
  },
  Sectigo: {
    type: "sectigo",
    id: "sectigo",
    fields: [
      endpoint("https://cert-manager.com/api"),
      { key: "login", nameKey: "caExample.login", placeholder: "api-user" },
      file("password_ref", "/etc/trstctl/sectigo-password", "caExample.password"),
      { key: "customer_uri", nameKey: "caExample.customer", placeholder: "example" },
      { key: "org_id", nameKey: "caExample.orgID", placeholder: "1234", number: true },
      { key: "cert_type", nameKey: "caExample.certType", placeholder: "5678", number: true },
    ],
  },
  GoogleCAS: {
    type: "gcpcas",
    id: "google-cas",
    fields: [
      endpoint("https://privateca.googleapis.com"),
      { key: "ca_pool", nameKey: "caExample.caPool", placeholder: "projects/p/locations/l/caPools/pool" },
      file("bearer_token_ref", "/etc/trstctl/google-token", "caExample.token"),
    ],
  },
  AWSACMPCA: {
    type: "awspca",
    id: "aws-pca",
    fields: [
      endpoint("https://acm-pca.eu-west-1.amazonaws.com"),
      { key: "region", nameKey: "caExample.region", placeholder: "eu-west-1" },
      { key: "certificate_authority_arn", nameKey: "caExample.arn", placeholder: "arn:aws:acm-pca:eu-west-1:123456789012:certificate-authority/ID" },
      { key: "access_key_id", nameKey: "caExample.accessKeyID", placeholder: "ACCESS KEY ID" },
      file("secret_access_key_ref", "/etc/trstctl/aws-secret-key", "caExample.secretKey"),
    ],
  },
  Entrust: {
    type: "entrust",
    id: "entrust",
    fields: [
      endpoint("https://ca-gateway.corp.example"),
      { key: "ca_id", nameKey: "caExample.caID", placeholder: "production-ca" },
      { key: "profile_id", nameKey: "caExample.profile", placeholder: "tls-server" },
    ],
    fixed: {
      entrust_gateway_v1: true,
      network: { client_cert_file: "/etc/trstctl/entrust-client.pem", client_key_file: "/etc/trstctl/entrust-client-key.pem" },
    },
  },
  GlobalSign: {
    type: "globalsign",
    id: "globalsign",
    fields: [
      endpoint("https://emea.api.hvca.globalsign.com:8443/v2"),
      file("api_key_ref", "/etc/trstctl/globalsign-api-key", "caExample.apiKey"),
      file("api_secret_ref", "/etc/trstctl/globalsign-api-secret", "caExample.apiSecret"),
    ],
    fixed: { network: { client_cert_file: "/etc/trstctl/globalsign-client.pem", client_key_file: "/etc/trstctl/globalsign-client-key.pem" } },
  },
  EJBCA: {
    type: "ejbca",
    id: "ejbca",
    fields: [
      endpoint("https://ejbca.corp.example"),
      { key: "ca_name", nameKey: "caExample.caName", placeholder: "IssuingCA" },
      { key: "certificate_profile", nameKey: "caExample.profile", placeholder: "SERVER" },
      { key: "end_entity_profile", nameKey: "caExample.endEntityProfile", placeholder: "SERVER" },
      file("bearer_token_ref", "/etc/trstctl/ejbca-token", "caExample.token"),
    ],
  },
};

/** The server settings entry for what was typed. An empty field keeps its placeholder. */
export function caExampleSettings(example: CAExample, tenant: string, id: string, values: Record<string, string>): string {
  const entry: Record<string, unknown> = { id, type: example.type, name: id, tenant_id: tenant };
  for (const field of example.fields) {
    const typed = values[field.key]?.trim() || field.placeholder;
    if (field.number) entry[field.key] = Number(typed) || 0;
    else if (field.secretFile) entry[field.key] = `file:${typed.replace(/^file:/, "")}`;
    else entry[field.key] = typed;
  }
  return JSON.stringify({ external_cas: [{ ...entry, ...example.fixed }] }, null, 2);
}
