// SPDX-License-Identifier: BUSL-1.1

/** The organization that this sign-in address names, or "" for the installation's own. */
export function organizationFromLocation(search: string = window.location.search): string {
  return new URLSearchParams(search).get("organization") ?? "";
}

/** path with the organization that the sign-in address names. */
export function withOrganization(path: string, organization: string = organizationFromLocation()): string {
  if (!organization) return path;
  return `${path}${path.includes("?") ? "&" : "?"}organization=${encodeURIComponent(organization)}`;
}
