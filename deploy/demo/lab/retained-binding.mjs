import { isDeepStrictEqual } from "node:util";

const labProfileName = "partner-lab-web-90d";

// The ordinary seed's web rule covers demo.trstctl.local. Pebble issues
// 90-day certificates for the lab listeners, which use a different DNS zone.
export async function ensureLabProfile(api) {
  const path = "/api/v1/profiles";
  const spec = { max_validity: "2160h", allowed_dns_suffixes: ["partner-lab.example.com"] };
  const listed = await api("GET", path);
  if (!Array.isArray(listed?.items) || listed.next_cursor) {
    throw new Error("Could not check all certificate rules before configuring the partner lab");
  }
  const named = listed.items.filter((rule) => rule.name === labProfileName);
  const active = named.filter((rule) => rule.active === true);
  if (!named.length) {
    active.push(await api("POST", path, { name: labProfileName, spec }, "partner-lab-profile-web-90d-v1"));
  }
  const rule = active[0];
  if (active.length !== 1 || rule?.name !== labProfileName || !rule.id ||
      rule.active !== true || rule.ended || !Number.isSafeInteger(rule.version) || rule.version < 1 ||
      !isDeepStrictEqual(rule.spec, spec)) {
    throw new Error(`Review the certificate rule ${labProfileName}. The lab needs one active version with the expected DNS zone and lifetime.`);
  }
  return rule;
}

export async function previewLabBinding(api, profile, details) {
  const issuer = { source: "external", id: "local-pebble" };
  const plan = { ...details, issuer, profile_name: profile.name };
  const preview = await api("POST", "/api/v1/lifecycle/endpoint-bindings/preview", plan);
  const issuance = preview.issuance;
  if (preview.ready !== true || preview.effect_free !== true || !preview.request_fingerprint ||
      preview.approval_required !== false || preview.issuer?.source !== issuer.source || preview.issuer.id !== issuer.id ||
      issuance?.profile_name !== profile.name || issuance.profile_id !== profile.id || issuance.profile_version !== profile.version) {
    throw new Error("Endpoint binding preview must be ready, have no side effects, and confirm the selected certificate rule and Pebble CA without a pending approval");
  }
  return { plan, preview };
}

// A persisted lab binding is reusable only when it still points at the exact
// actor, certificate rule, issuer, agent, and listener paths that the operator intended.
export function validateRetainedBinding(identity, bindingTarget, expected) {
  const attributes = identity.attributes ?? {};
  if (identity.kind !== "x509_certificate" || identity.status !== "deployed" ||
      identity.owner_id !== expected.owner || attributes.issuing_authority_source !== "external" ||
      attributes.issuing_authority_id !== "local-pebble" || attributes.profile_name !== labProfileName ||
      attributes.deployment_connector !== expected.connector || !attributes.deployment_target_id) {
    throw new Error(`${expected.connector} retained identity does not match the expected deployed owner, certificate rule, issuer, and connector`);
  }
  if (bindingTarget.id !== attributes.deployment_target_id ||
      bindingTarget.name !== attributes.deployment_target ||
      bindingTarget.connector !== expected.connector || !bindingTarget.enabled ||
      Object.entries(expected.config).some(([key, value]) => bindingTarget.config?.[key] !== value)) {
    throw new Error(`${expected.connector} retained target does not match the expected agent, paths, or verifier configuration`);
  }
}
