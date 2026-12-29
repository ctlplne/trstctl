import type { WorkloadAttesterTrustSource, WorkloadAttesterTrustSourceRequest } from "@/lib/api";

const cloudAccountMethods: readonly string[] = ["aws_iid", "azure_imds", "gcp_iit"];

/**
 * A change replaces the whole trust source, so it starts from everything the
 * source says now. A limit left out here would be removed by the change.
 */
export function trustSourceReplacement(source: WorkloadAttesterTrustSource): WorkloadAttesterTrustSourceRequest {
  return {
    name: source.name,
    method: source.method,
    issuer: source.issuer,
    audience: source.audience,
    jwks: source.jwks,
    root_certs_pem: source.root_certs_pem,
    expected_nonce_base64: source.expected_nonce_base64,
    enabled: source.configured_enabled,
    self_authenticating: source.self_authenticating,
    allowed_owners: source.allowed_owners,
    // Both GitHub ID lists, so that a pinned source cannot lose its pins.
    allowed_owner_ids: source.allowed_owner_ids ?? [],
    allowed_repository_ids: source.allowed_repository_ids ?? [],
    ...(cloudAccountMethods.includes(source.method) ? { allowed_accounts: source.allowed_accounts ?? [] } : {}),
    ...(source.method === "k8s_sat"
      ? { allowed_namespaces: source.allowed_namespaces ?? [], allowed_service_accounts: source.allowed_service_accounts ?? [] }
      : {}),
    ...(source.method === "aws_iid" || source.method === "azure_imds" ? { max_age_seconds: source.max_age_seconds } : {}),
  };
}
