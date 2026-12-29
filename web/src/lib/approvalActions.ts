// SPDX-License-Identifier: BUSL-1.1

import type { MessageKey } from "@/i18n/messages";
import type { ApprovalActionKind, ApprovalQueueRow } from "@/lib/approvalQueue";

type ApprovalText = readonly [summary: MessageKey, consequence: MessageKey];
type Operation = Pick<ApprovalQueueRow, "resource_kind" | "action">;
type ByResource = Partial<Record<Operation["resource_kind"], ApprovalText>>;

// A verb alone is ambiguous. Applying an SSH rollout and applying a secret
// sync require different explanations. Cover every generated action at build
// time and handle a newer server at runtime without guessing its meaning.
const descriptions: Record<ApprovalActionKind, ByResource> = {
  issue: {
    identity: ["approvals.design.action.issue", "approvals.design.consequence.issue"],
    ca_authority: ["approvals.design.action.issue", "approvals.design.consequence.issue"],
    ephemeral: ["approvals.design.action.issue", "approvals.design.consequence.issue"],
    pki_engine: ["approvals.design.action.issue", "approvals.design.consequence.issue"],
  },
  create: {
    secret: ["approvals.design.action.createSecret", "approvals.design.consequence.createSecret"],
  },
  rotate: {
    identity: ["approvals.design.action.rotate", "approvals.design.consequence.rotate"],
    secret: ["approvals.design.action.rotateSecret", "approvals.design.consequence.rotateSecret"],
  },
  "managedkey:rotate": {
    managed_key: ["approvals.design.action.rotate", "approvals.design.consequence.rotate"],
  },
  revoke: {
    identity: ["approvals.design.action.revoke", "approvals.design.consequence.revoke"],
  },
  "managedkey:revoke": {
    managed_key: ["approvals.design.action.revoke", "approvals.design.consequence.revoke"],
  },
  sign: {
    identity: ["approvals.design.action.sign", "approvals.design.consequence.sign"],
    code_signing: ["approvals.design.action.sign", "approvals.design.consequence.sign"],
  },
  recover: {
    secret: ["approvals.design.action.recoverSecret", "approvals.design.consequence.recoverSecret"],
  },
  delete: {
    secret: ["approvals.design.action.deleteSecret", "approvals.design.consequence.deleteSecret"],
  },
  undelete: {
    secret: ["approvals.design.action.undeleteSecret", "approvals.design.consequence.undeleteSecret"],
  },
  "managedkey:zeroize": {
    managed_key: ["caHierarchy.custody.actions.zeroize.label", "approvals.design.consequence.managedKeyDelete"],
  },
  reconcile: {
    pam_service_reconcile: ["admin.access.rotation.approveSummary", "admin.access.rotation.reconcileHelp"],
  },
  replace_key: {
    cloud_machine: ["discovery.machine.approveReplace", "discovery.machine.replacementHelp"],
  },
  revoke_key: {
    cloud_machine: ["discovery.machine.approveRevoke", "discovery.machine.effectHelp"],
  },
  tighten_policy: {
    cloud_machine: ["discovery.machine.approveTighten", "discovery.machine.effectHelp"],
  },
  csr: {
    code_signing: ["approvals.design.action.codeSigningCSR", "approvals.design.consequence.codeSigningCSR"],
  },
  issue_certificate: {
    code_signing: ["approvals.design.action.codeSigningIssue", "approvals.design.consequence.codeSigningIssue"],
  },
  attach_certificate: {
    code_signing: ["approvals.design.action.codeSigningAttach", "approvals.design.consequence.codeSigningAttach"],
  },
  detach_certificate: {
    code_signing: ["approvals.design.action.codeSigningDetach", "approvals.design.consequence.codeSigningDetach"],
  },
  create_key: {
    code_signing: ["approvals.design.action.codeSigningCreate", "approvals.design.consequence.codeSigningCreate"],
  },
  exchange_key: {
    code_signing: ["approvals.design.action.codeSigningExchange", "approvals.design.consequence.codeSigningExchange"],
  },
  disable_key: {
    code_signing: ["approvals.design.action.codeSigningDisable", "approvals.design.consequence.codeSigningDisable"],
  },
  enable_key: {
    code_signing: ["approvals.design.action.codeSigningEnable", "approvals.design.consequence.codeSigningEnable"],
  },
  activate: {
    pam: ["approvals.design.action.activate", "approvals.design.consequence.activate"],
    policy_version: ["approvals.design.action.activateRule", "approvals.design.consequence.activateRule"],
  },
  execute: {
    mcp_tool: ["approvals.design.action.mcpReview", "approvals.design.consequence.mcpReview"],
    pam_command: ["approvals.design.action.execute", "approvals.design.consequence.execute"],
  },
  reveal: {
    pam_checkout: ["approvals.design.action.reveal", "approvals.design.consequence.reveal"],
  },
  import: {
    pam_import: ["approvals.design.action.import", "approvals.design.consequence.import"],
  },
  reassign: {
    pam_account: ["approvals.design.action.reassign", "approvals.design.consequence.reassign"],
  },
  rotate_disable: {
    pam_account: ["approvals.design.action.rotateDisable", "approvals.design.consequence.rotateDisable"],
  },
  apply: {
    ssh_trust_rollout: ["approvals.design.action.applySshTrustRollout", "approvals.design.consequence.applySshTrustRollout"],
    secret_scoped_sync: ["approvals.design.action.applySecretScopedSync", "approvals.design.consequence.applySecretScopedSync"],
  },
  change: {
    identity_profile: ["approvals.design.action.changeIdentityProfile", "approvals.design.consequence.changeIdentityProfile"],
    profile_edit: ["approvals.design.action.changeRule", "approvals.design.consequence.changeRule"],
    broker_agent: ["approvals.design.action.changeAgent", "approvals.design.consequence.changeAgent"],
    deployment_target: ["approvals.design.action.changeDestination", "approvals.design.consequence.changeDestination"],
  },
  adopt: {
    ssh_krl_adoption: ["approvals.design.action.adopt", "approvals.design.consequence.adopt"],
  },
  publish: {
    policy_release: ["approvals.design.action.publishPolicyRelease", "approvals.design.consequence.publishPolicyRelease"],
  },
  advance: {
    policy_rollout: ["approvals.design.action.advancePolicyRollout", "approvals.design.consequence.advancePolicyRollout"],
  },
  resume: {
    policy_rollout: ["approvals.design.action.resumePolicyRollout", "approvals.design.consequence.resumePolicyRollout"],
  },
  enable: {
    cmdb_sync_instance: ["approvals.design.action.enableCmdbSync", "approvals.design.consequence.enableCmdbSync"],
  },
  allow: {
    software_key_permission: ["approvals.design.action.allowSoftwareKey", "approvals.design.consequence.allowSoftwareKey"],
  },
  release: {
    uncertain_delivery: ["approvals.design.action.release", "approvals.design.consequence.release"],
    legal_hold: ["approvals.design.action.releaseHold", "approvals.design.consequence.releaseHold"],
    broker_agent: ["approvals.design.action.releaseAgent", "approvals.design.consequence.releaseAgent"],
  },
  rollback: {
    policy_version: ["approvals.design.action.rollbackRule", "approvals.design.consequence.rollbackRule"],
  },
  assign: {
    member_role: ["approvals.design.action.assignRole", "approvals.design.consequence.assignRole"],
  },
  erase: {
    privacy_subject: ["approvals.design.action.erasePerson", "approvals.design.consequence.erasePerson"],
  },
  redirect: {
    audit_feed: ["approvals.design.action.redirectFeed", "approvals.design.consequence.redirectFeed"],
  },
  register: {
    broker_agent: ["approvals.design.action.registerAgent", "approvals.design.consequence.registerAgent"],
  },
  withdraw: {
    broker_agent: ["approvals.design.action.withdrawAgent", "approvals.design.consequence.withdrawAgent"],
  },
  approve: {
    adcs_request: ["approvals.design.action.approve", "approvals.design.consequence.approve"],
    ordered_rollout: ["approvals.design.action.approveRollout", "approvals.design.consequence.approveRollout"],
  },
  deny: {
    adcs_request: ["approvals.design.action.deny", "approvals.design.consequence.deny"],
  },
  check_in: {
    mdm_device: ["approvals.design.action.checkInMdmDevice", "approvals.design.consequence.checkInMdmDevice"],
    mdm_check_in_wave: ["approvals.design.action.checkInMdmCheckInWave", "approvals.design.consequence.checkInMdmCheckInWave"],
  },
  start: {
    migration_run: ["approvals.design.action.startMigrationRun", "approvals.design.consequence.startMigrationRun"],
    pqc_migration_run: ["approvals.design.action.startPqcMigrationRun", "approvals.design.consequence.startPqcMigrationRun"],
  },
  revoke_certificates: {
    revocation_set: ["approvals.design.action.revoke", "approvals.design.consequence.revoke"],
  },
  revoke_ca_certificates: {
    revocation_set: ["approvals.design.action.revoke", "approvals.design.consequence.revoke"],
  },
  revoke_identities: {
    revocation_set: ["approvals.design.action.revoke", "approvals.design.consequence.revoke"],
  },
  hand_over_identities: {
    revocation_set: ["approvals.design.action.handOver", "approvals.design.consequence.handOver"],
  },
  promote: {
    secret_promotion: ["approvals.design.action.promote", "approvals.design.consequence.promote"],
  },
};

export function approvalActionText({ resource_kind: kind, action }: Operation): ApprovalText | undefined {
  if (!Object.prototype.hasOwnProperty.call(descriptions, action)) return undefined;
  const byResource = descriptions[action];
  return Object.prototype.hasOwnProperty.call(byResource, kind) ? byResource[kind] : undefined;
}
