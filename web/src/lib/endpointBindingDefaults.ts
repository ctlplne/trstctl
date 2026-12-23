import type { Identity } from "@/lib/api-types.gen";

/** Reusable defaults an application view hands to the destination form
 * (A244): an existing certificate's owner, profile and CA travel in the link,
 * so the next certificate starts from the same choices. A certificate that trstctl
 * found and does not manage yet hands over its name and its own ID instead. */
export type EndpointBindingDefaults = {
  owner_id?: string;
  profile_name?: string;
  issuer_key?: string;
  identity_name?: string;
  certificate_id?: string;
  /** The identity whose place on its destination the new certificate takes. */
  replace_identity_id?: string;
  /** The destination the new certificate is for. */
  target_id?: string;
};

const searchKeys = {
  owner_id: "bind_owner",
  profile_name: "bind_profile",
  issuer_key: "bind_issuer",
  identity_name: "bind_name",
  certificate_id: "bind_certificate",
  replace_identity_id: "bind_replace",
  target_id: "bind_target",
} as const;

export function endpointBindingDefaultsHref(defaults: {
  owner_id?: string;
  profile_name?: string;
  issuer_source?: string;
  issuer_id?: string;
  identity_name?: string;
  certificate_id?: string;
  replace_identity_id?: string;
  target_id?: string;
}): string | null {
  const search = new URLSearchParams();
  if (defaults.owner_id) search.set(searchKeys.owner_id, defaults.owner_id);
  if (defaults.profile_name) search.set(searchKeys.profile_name, defaults.profile_name);
  if (defaults.issuer_source && defaults.issuer_id) search.set(searchKeys.issuer_key, `${defaults.issuer_source}:${defaults.issuer_id}`);
  if (defaults.identity_name) search.set(searchKeys.identity_name, defaults.identity_name);
  if (defaults.certificate_id) search.set(searchKeys.certificate_id, defaults.certificate_id);
  if (defaults.replace_identity_id) search.set(searchKeys.replace_identity_id, defaults.replace_identity_id);
  if (defaults.target_id) search.set(searchKeys.target_id, defaults.target_id);
  const query = search.toString();
  return query ? `/connectors?${query}` : null;
}

/** The destination form for a new certificate in the place of this identity's one. */
export function replacementBindingHref(identity: Pick<Identity, "id" | "owner_id" | "attributes">): string {
  const attribute = (name: string) => (typeof identity.attributes?.[name] === "string" ? (identity.attributes[name] as string) : undefined);
  return (
    endpointBindingDefaultsHref({
      replace_identity_id: identity.id,
      owner_id: identity.owner_id,
      profile_name: attribute("profile_name"),
      issuer_source: attribute("issuing_authority_source"),
      issuer_id: attribute("issuing_authority_id"),
    }) ?? "/connectors"
  );
}

export function endpointBindingDefaultsFromSearch(search: URLSearchParams): EndpointBindingDefaults | undefined {
  const defaults: EndpointBindingDefaults = {};
  for (const field of Object.keys(searchKeys) as (keyof EndpointBindingDefaults)[]) {
    const value = search.get(searchKeys[field])?.trim();
    if (value) defaults[field] = value;
  }
  return Object.keys(defaults).length > 0 ? defaults : undefined;
}

const activeStatuses = new Set(["issued", "deployed", "renewing", "renewal_failed"]);

/** Whether an identity of the list already takes this one's place on its destination. */
export function hasActiveReplacement(identity: Pick<Identity, "id">, all: readonly Pick<Identity, "status" | "attributes">[]): boolean {
  return all.some((other) => other.attributes?.endpoint_replaces_identity_id === identity.id && activeStatuses.has(other.status));
}

/** The destination form for an identity that was set up but never issued: same name, owner,
 * authority and destination, so that its review continues with the identity that exists. */
export function continueBindingHref(identity: Pick<Identity, "name" | "owner_id" | "attributes">): string | null {
  const attribute = (name: string) => (typeof identity.attributes?.[name] === "string" ? (identity.attributes[name] as string) : undefined);
  const target = attribute("deployment_target_id");
  if (!target) return null;
  return endpointBindingDefaultsHref({
    identity_name: identity.name,
    owner_id: identity.owner_id,
    target_id: target,
    profile_name: attribute("profile_name"),
    issuer_source: attribute("issuing_authority_source"),
    issuer_id: attribute("issuing_authority_id"),
  });
}
