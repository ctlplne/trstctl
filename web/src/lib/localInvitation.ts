import { z } from "zod";
import { translateNow as t } from "@/i18n/I18nProvider";

export const invitationRoles = ["viewer", "auditor", "ra-officer", "operator", "admin"] as const;
export const invitationRole = z.enum(invitationRoles);
export type LocalInvitationRole = z.infer<typeof invitationRole>;

const roleLabels = {
  viewer: "auth.invite.viewer",
  auditor: "auth.invite.auditor",
  "ra-officer": "auth.invite.ra",
  operator: "auth.invite.operator",
  admin: "auth.invite.admin",
} as const;

export function roleLabel(role: LocalInvitationRole) {
  return t(roleLabels[role]);
}

const roleDescriptions = {
  viewer: "auth.invite.viewerInfo",
  auditor: "auth.invite.auditorInfo",
  "ra-officer": "auth.invite.raInfo",
  operator: "auth.invite.operatorInfo",
  admin: "auth.invite.adminInfo",
} as const;

export function roleDescription(role: LocalInvitationRole) {
  return t(roleDescriptions[role]);
}

export function invitationSummary(username: string, role: LocalInvitationRole) {
  return t("auth.invite.summary", { username, role: roleLabel(role) });
}
