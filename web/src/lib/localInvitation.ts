import { z } from "zod";
import { translateNow as t } from "@/i18n/I18nProvider";

export const invitationRoles = ["viewer", "auditor", "ra-officer", "secrets-reader", "secrets-developer", "operator", "admin"] as const;
export type LocalInvitationRole = (typeof invitationRoles)[number];

// What the issuing installation says a link grants. A workspace's own role comes
// with what it allows, since its name alone does not say that.
export const invitationOffer = z
  .object({
    role: z.string().min(1),
    description: z.string().optional(),
    permissions: z.array(z.string()).optional(),
    email: z.string().optional(),
  })
  .refine((offer) => builtIn(offer.role) || (offer.permissions ?? []).length > 0);
export type InvitationOffer = z.infer<typeof invitationOffer>;

const roleLabels = {
  viewer: "auth.invite.viewer",
  auditor: "auth.invite.auditor",
  "ra-officer": "auth.invite.ra",
  "secrets-reader": "auth.invite.secretsReader",
  "secrets-developer": "auth.invite.secretsDeveloper",
  operator: "auth.invite.operator",
  admin: "auth.invite.admin",
} as const;

const roleDescriptions = {
  viewer: "auth.invite.viewerInfo",
  auditor: "auth.invite.auditorInfo",
  "ra-officer": "auth.invite.raInfo",
  "secrets-reader": "auth.invite.secretsReaderInfo",
  "secrets-developer": "auth.invite.secretsDeveloperInfo",
  operator: "auth.invite.operatorInfo",
  admin: "auth.invite.adminInfo",
} as const;

function builtIn(role: string): role is LocalInvitationRole {
  return (invitationRoles as readonly string[]).includes(role);
}

export function roleLabel(role: string) {
  return builtIn(role) ? t(roleLabels[role]) : role;
}

export function roleDescription(offer: Omit<InvitationOffer, "email">) {
  if (builtIn(offer.role)) return t(roleDescriptions[offer.role]);
  const allows = t("auth.invite.ownRoleAllows", { permissions: (offer.permissions ?? []).join(", ") });
  return offer.description ? `${offer.description}. ${allows}` : allows;
}

export function invitationSummary(username: string, role: string) {
  return t("auth.invite.summary", { username, role: roleLabel(role) });
}
