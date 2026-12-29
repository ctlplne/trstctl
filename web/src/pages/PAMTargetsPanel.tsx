/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table overflow region needs keyboard focus for horizontal scrolling. */
import { useEffect, useMemo, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm, useWatch } from "react-hook-form";
import { z } from "zod";
import { api, type PAMAccessTemplate, type PAMTarget, type PAMTargetRequest } from "@/lib/api";
import { useRetryKey } from "@/lib/useRetryKey";
import { PAMTargetReadiness } from "@/pages/PAMTargetReadiness";
import { PAMTemplateDialog, useTemplateSummary } from "@/pages/PAMTemplates";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { formatDateTime, type FormatPolicy } from "@/i18n/format";
import type { MessageKey } from "@/i18n/messages";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Dialog } from "@/components/Dialog";
import { ErrorState, LoadingState, UnavailableState } from "@/components/StatePrimitives";

// The binding decides delivery. A personal sign-in only changes who can request it.
function postgresConnection(agent?: string, address?: string): "direct" | "gateway" | "incomplete" {
  const hasAgent = Boolean(agent?.trim());
  const hasAddress = Boolean(address?.trim());
  if (hasAgent !== hasAddress) return "incomplete";
  return hasAgent ? "gateway" : "direct";
}

const postgresConnectionKey = {
  direct: "admin.access.postgresDirect",
  gateway: "admin.access.postgresGateway",
  incomplete: "admin.access.postgresIncomplete",
} as const;

function sshHostFingerprints(text: string) {
  return text
    .split(/\r?\n/)
    .map((pin) => pin.trim())
    .filter(Boolean);
}

const targetSchema = z
  .object({
    account_secret: z.string().trim(),
    allow_personal_sessions: z.boolean(),
    folder: z.string().trim(),
    id: z
      .string()
      .trim()
      .regex(/^[a-z0-9_-]{1,64}$/),
    target_type: z.enum([
      "postgres",
      "ssh",
      "snowflake",
      "aws",
      "gcp",
      "azure",
      "aws-console",
      "rdp",
      "netdevice",
      "webconsole",
      "windows_local",
      "account",
      "breakglass",
    ]),
    provider_id: z.string().trim(),
    gateway_agent_id: z.string().trim(),
    gateway_address: z.string().trim(),
    allowed_roles: z.string().trim(),
    host: z.string().trim(),
    port: z.string().trim(),
    principals: z.string().trim(),
    host_key_fingerprints: z.string().trim(),
    web_url: z.string().trim(),
    web_ca_pem: z.string().trim(),
    web_server_name: z.string().trim(),
    web_sign_in_url: z.string().trim(),
    web_sign_in_ca_pem: z.string().trim(),
  })
  .superRefine((value, ctx) => {
    if (value.target_type === "webconsole") {
      // A273: a web console's vaulted account and route; no provider.
      if (splitList(value.allowed_roles).length !== 1)
        ctx.addIssue({ code: "custom", path: ["allowed_roles"], message: translateNow("admin.access.webconsole.oneAccount") });
      // A273-O3: an origin, or the path the console lives under (no dot segments).
      if (!/^https:\/\/[^\s/?#@]+(?:\/(?!\.{1,2}(?:\/|$))[^\s/?#\\]+)*\/?$/.test(value.web_url))
        ctx.addIssue({ code: "custom", path: ["web_url"], message: translateNow("admin.access.webconsole.urlHelp") });
      // A273-O1: the identity provider is an origin of its own.
      if (value.web_sign_in_url && !/^https:\/\/[^\s/?#@]+\/?$/.test(value.web_sign_in_url))
        ctx.addIssue({ code: "custom", path: ["web_sign_in_url"], message: translateNow("admin.access.webconsole.signInURLHelp") });
      if (!value.gateway_agent_id) ctx.addIssue({ code: "custom", path: ["gateway_agent_id"], message: translateNow("admin.access.gatewayRequired") });
      if (!value.gateway_address) ctx.addIssue({ code: "custom", path: ["gateway_address"], message: translateNow("admin.access.gatewayRequired") });
    } else if (value.target_type !== "ssh") {
      if (!value.provider_id) ctx.addIssue({ code: "custom", path: ["provider_id"], message: translateNow("admin.access.providerRequired") });
      const roles = splitList(value.allowed_roles);
      if ((value.target_type === "rdp" || value.target_type === "netdevice" || isCheckoutAccount(value.target_type)) && roles.length !== 1)
        ctx.addIssue({ code: "custom", path: ["allowed_roles"], message: translateNow("admin.access.desktop.oneAccount") });
      if (roles.length === 0 || (value.target_type === "postgres" && roles.some((role) => role !== "reader" && role !== "readonly" && role !== "writer")))
        ctx.addIssue({
          code: "custom",
          path: ["allowed_roles"],
          message: translateNow(value.target_type === "postgres" ? "admin.access.rolesHelp" : "admin.access.providerRolesRequired"),
        });
      if (value.target_type === "postgres" && postgresConnection(value.gateway_agent_id, value.gateway_address) === "incomplete") {
        ctx.addIssue({
          code: "custom",
          path: [value.gateway_agent_id ? "gateway_address" : "gateway_agent_id"],
          message: translateNow("admin.access.postgresPairRequired"),
        });
      }
      if (
        value.target_type === "snowflake" ||
        value.target_type === "aws" ||
        value.target_type === "gcp" ||
        value.target_type === "azure" ||
        value.target_type === "aws-console" ||
        value.target_type === "rdp" ||
        value.target_type === "netdevice"
      ) {
        if (!value.gateway_agent_id) ctx.addIssue({ code: "custom", path: ["gateway_agent_id"], message: translateNow("admin.access.gatewayRequired") });
        if (!value.gateway_address) ctx.addIssue({ code: "custom", path: ["gateway_address"], message: translateNow("admin.access.gatewayRequired") });
      }
    } else {
      if (!value.host || /[\s/@]/.test(value.host)) ctx.addIssue({ code: "custom", path: ["host"], message: translateNow("admin.access.hostRequired") });
      const port = Number(value.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) ctx.addIssue({ code: "custom", path: ["port"], message: translateNow("admin.access.portHelp") });
      if (splitList(value.principals).length === 0)
        ctx.addIssue({ code: "custom", path: ["principals"], message: translateNow("admin.access.principalsRequired") });
      if (value.gateway_agent_id && value.gateway_address) {
        const pins = sshHostFingerprints(value.host_key_fingerprints);
        // Match validateSSHGatewayPins and config.ValidSSHHostKeyFingerprint.
        if (pins.length < 1 || pins.length > 8 || pins.some((pin) => !/^SHA256:[A-Za-z0-9+/]{43}$/.test(pin)))
          ctx.addIssue({ code: "custom", path: ["host_key_fingerprints"], message: translateNow("admin.access.sshPinsRequired") });
      } else if (value.gateway_agent_id || value.gateway_address) {
        ctx.addIssue({
          code: "custom",
          path: [value.gateway_agent_id ? "gateway_address" : "gateway_agent_id"],
          message: translateNow("admin.access.gatewayRequired"),
        });
      }
    }
  });
type TargetForm = z.infer<typeof targetSchema>;
const emptyTarget: TargetForm = {
  account_secret: "",
  allow_personal_sessions: false,
  folder: "",
  id: "",
  target_type: "postgres",
  provider_id: "",
  gateway_agent_id: "",
  gateway_address: "",
  allowed_roles: "readonly",
  host: "",
  port: "22",
  principals: "",
  host_key_fingerprints: "",
  web_url: "",
  web_ca_pem: "",
  web_server_name: "",
  web_sign_in_url: "",
  web_sign_in_ca_pem: "",
};
// Check-out accounts (A268 windows_local, A271 account) are vaulted accounts a
// provider rotates in place: checked out, never a session, so they name no
// gateway.
const CHECKOUT_PROVIDER_TYPES: Record<string, string[]> = {
  windows_local: ["windows"],
  account: ["esxi", "vcenter-sso", "redfish", "iosxe", "junos", "eos", "fortigate", "bigip"],
  // A272: released only through emergency access.
  breakglass: ["okta-user", "entra-user", "google-workspace-user"],
};
// A258: each status of a brokered account's last credential check. A258-L1:
// lockout_risk is a directory account one short of its lockout threshold,
// which the check signed in with nothing.
type HealthStatus = NonNullable<PAMTarget["health"]>["status"];
const healthKey: Record<HealthStatus, MessageKey> = {
  healthy: "admin.access.health.healthy",
  rejected: "admin.access.health.rejected",
  expired: "admin.access.health.expired",
  locked: "admin.access.health.locked",
  unreachable: "admin.access.health.unreachable",
  untrusted: "admin.access.health.untrusted",
  error: "admin.access.health.error",
  not_supported: "admin.access.health.notSupported",
  lockout_risk: "admin.access.health.lockoutRisk",
};
function isCheckoutAccount(targetType: string): boolean {
  return targetType in CHECKOUT_PROVIDER_TYPES;
}
// The form holding a registered target's current settings, for a change.
function formOf(target: PAMTarget): TargetForm {
  return {
    ...emptyTarget,
    account_secret: target.account_secret ?? "",
    allow_personal_sessions: !!target.allow_personal_sessions,
    folder: target.folder ?? "",
    id: target.id,
    target_type: target.target_type as TargetForm["target_type"],
    provider_id: target.provider_id ?? "",
    gateway_agent_id: target.gateway_agent_id ?? "",
    gateway_address: target.gateway_address ?? "",
    allowed_roles: (target.allowed_roles ?? []).join(", "),
    host: target.host ?? "",
    port: String(target.port || 22),
    principals: (target.principals ?? []).join(", "),
    host_key_fingerprints: (target.host_key_fingerprints ?? []).join("\n"),
    web_url: target.web?.url ?? "",
    web_ca_pem: target.web?.ca_pem ?? "",
    web_server_name: target.web?.server_name ?? "",
    web_sign_in_url: target.web?.sign_in_url ?? "",
    web_sign_in_ca_pem: target.web?.sign_in_ca_pem ?? "",
  };
}
const rowID = (target: { target_type: string; id: string }) => `pam-target-${target.target_type}-${target.id}`;
function splitList(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}
function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Tenant target registration is separate from the requester form. A caller
 * with access:write can request a session but cannot change its destination. */
export function PAMTargetsPanel({
  canManage,
  canAssignOwner = false,
  canReadOwners = false,
  canReadProviders = false,
}: {
  canManage: boolean;
  canAssignOwner?: boolean;
  canReadOwners?: boolean;
  canReadProviders?: boolean;
}) {
  const allowAssignment = canReadOwners && canAssignOwner;
  const { locale, timeZone, t } = useTranslation();
  const policy = useMemo<FormatPolicy>(() => ({ locale, timeZone }), [locale, timeZone]);
  const [formOpen, setFormOpen] = useState(false);
  const query = useApiQuery(["pam-targets"], api.pamTargets, { retry: false });
  // A276: every brokered account has an accountable owner, assigned to its
  // inventory record pam-account/<type>/<id>.
  const owners = useApiQuery(["owners"], api.owners, { enabled: canReadOwners && !!query.data?.items.length, retry: false });
  const directory = canReadOwners ? owners.data : null;
  const ownerName = (id?: string) => (id ? (directory?.find((owner) => owner.id === id)?.name ?? id) : "");
  const [ownerTarget, setOwnerTarget] = useState<PAMTarget | null>(null);
  const [ownerChoice, setOwnerChoice] = useState({ owner: "", reason: "" });
  const [editing, setEditing] = useState<PAMTarget | null>(null);
  const [makingTemplate, setMakingTemplate] = useState(false);
  const [shown, setShown] = useState<string | null>(null);
  const templateSummary = useTemplateSummary();
  const folders = useApiQuery(["pam-folders"], api.pamFolders, { enabled: formOpen, retry: false });
  const templates = useApiQuery(["pam-templates"], api.pamTemplates, { enabled: formOpen, retry: false });
  const providers = useApiQuery(["dynamic-secret-providers"], api.dynamicSecretProviders, { enabled: formOpen && canReadProviders, retry: false });
  const availableProviders = canReadProviders && !providers.error ? providers.data?.configured_providers : undefined;
  const pgRoles = useMemo(
    () => new Map(availableProviders?.filter((p) => p.type === "postgresql" && p.ready).map((p) => [p.id, p.allowed_roles] as const)),
    [availableProviders],
  );
  const registrationSchema = useMemo(
    () =>
      targetSchema.superRefine((value, ctx) => {
        if (value.target_type !== "postgres") return;
        const roles = pgRoles.get(value.provider_id);
        if (roles && splitList(value.allowed_roles).some((role) => !roles.includes(role)))
          ctx.addIssue({ code: "custom", path: ["allowed_roles"], message: translateNow("admin.access.providerRoleMismatch") });
      }),
    [pgRoles],
  );
  const queryClient = useQueryClient();
  const [disableTarget, setDisableTarget] = useState<PAMTarget | null>(null);
  const [disableReason, setDisableReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [checking, setChecking] = useState<string | null>(null);
  const [checkError, setCheckError] = useState<string | null>(null);
  const submitKey = useRetryKey();
  const disableKey = useRetryKey();
  const folderKey = useRetryKey();
  const {
    register,
    control,
    handleSubmit,
    setValue,
    reset,
    formState: { errors },
  } = useForm<TargetForm>({
    resolver: zodResolver(registrationSchema),
    defaultValues: emptyTarget,
  });
  const targetType = useWatch({ control, name: "target_type" });
  const chosenFolder = useWatch({ control, name: "folder" });
  const chosenTemplate = templates.data?.items.find((item) => item.id === folders.data?.items.find((folder) => folder.name === chosenFolder)?.template_id);
  const providerID = useWatch({ control, name: "provider_id" });
  const [gatewayAgent, gatewayAddress] = useWatch({ control, name: ["gateway_agent_id", "gateway_address"] });
  const gatewayError = targetType === "postgres" ? t("admin.access.postgresPairRequired") : t("admin.access.gatewayRequired");

  const optionalGateway = targetType === "postgres" || targetType === "ssh";

  // A prior host's approval cannot be reused after changing the destination.
  function resetPins() {
    if (targetType === "ssh") setValue("host_key_fingerprints", "");
  }

  function openForm(target: PAMTarget | null) {
    setError(null);
    setEditing(target);
    reset(target ? formOf(target) : emptyTarget);
    setFormOpen(true);
  }

  function closeForm() {
    if (busy) return;
    setFormOpen(false);
    setEditing(null);
    reset(emptyTarget);
  }

  // Once a saved target is on the page, bring the person to it.
  useEffect(() => {
    if (!shown || formOpen) return;
    const row = document.getElementById(shown);
    row?.scrollIntoView?.({ block: "nearest" });
    row?.focus();
  }, [shown, formOpen, query.data]);

  // A target takes a template through a folder, so a template made here gets
  // a folder of the same name and the target goes into it.
  async function adoptTemplate(template: PAMAccessTemplate) {
    setMakingTemplate(false);
    setError(null);
    try {
      const input = { template_id: template.id, revision: 0, description: "" };
      await api.savePAMFolder(template.name, input, folderKey.keyFor([template.name, input]));
      folderKey.finish();
      await Promise.all([["pam-folders"], ["pam-templates"]].map((queryKey) => queryClient.invalidateQueries({ queryKey })));
      setValue("folder", template.name, { shouldDirty: true });
    } catch (err) {
      await queryClient.invalidateQueries({ queryKey: ["pam-templates"] });
      setError(t("admin.access.templates.folderFailed", { name: template.name, reason: errorMessage(err) }));
    }
  }

  async function createTarget(form: TargetForm) {
    const input: PAMTargetRequest =
      form.target_type === "webconsole"
        ? {
            id: form.id,
            target_type: "webconsole",
            allowed_roles: splitList(form.allowed_roles),
            // A273-O4: an in-place account provider rotates the account after each session.
            ...(form.provider_id ? { provider_id: form.provider_id } : {}),
            web: {
              url: form.web_url,
              ...(form.web_ca_pem ? { ca_pem: form.web_ca_pem } : {}),
              ...(form.web_server_name ? { server_name: form.web_server_name } : {}),
              ...(form.web_sign_in_url ? { sign_in_url: form.web_sign_in_url } : {}),
              ...(form.web_sign_in_ca_pem ? { sign_in_ca_pem: form.web_sign_in_ca_pem } : {}),
            },
          }
        : form.target_type !== "ssh"
          ? { id: form.id, target_type: form.target_type, provider_id: form.provider_id, allowed_roles: splitList(form.allowed_roles) }
          : { id: form.id, target_type: "ssh", host: form.host, port: Number(form.port), principals: splitList(form.principals) };
    if (form.target_type === "rdp" || form.target_type === "netdevice" || form.target_type === "webconsole" || isCheckoutAccount(form.target_type))
      input.account_secret = splitList(form.allowed_roles)[0];
    else if (form.target_type !== "ssh" && form.account_secret) input.account_secret = form.account_secret;
    // A change keeps the parts of a web route that this form does not show.
    if (editing?.web?.sign_in_server_name && input.web?.sign_in_url) input.web.sign_in_server_name = editing.web.sign_in_server_name;
    if (form.allow_personal_sessions && !isCheckoutAccount(form.target_type)) input.allow_personal_sessions = true;
    if (form.folder) input.folder = form.folder;
    if (form.target_type === "ssh" && form.gateway_agent_id && form.gateway_address) {
      input.host_key_fingerprints = sshHostFingerprints(form.host_key_fingerprints);
    }
    if (form.gateway_agent_id && !isCheckoutAccount(form.target_type)) input.gateway_agent_id = form.gateway_agent_id;
    if (form.gateway_address && !isCheckoutAccount(form.target_type)) input.gateway_address = form.gateway_address;
    setBusy(true);
    setError(null);
    try {
      const saved = editing ? await change(editing, input) : await api.registerPAMTarget(input, submitKey.keyFor(input));
      submitKey.finish();
      // Close first: the person sees the saved target while the list reloads.
      setFormOpen(false);
      setEditing(null);
      reset(emptyTarget);
      setNotice(t(editing ? "admin.access.targetChanged" : "admin.access.targetRegistered", { id: saved.id }));
      setShown(rowID(saved));
      await queryClient.invalidateQueries({ queryKey: ["pam-targets"] });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function change(target: PAMTarget, input: PAMTargetRequest) {
    const { id, target_type, ...settings } = input;
    const update = { ...settings, revision: target.revision ?? 1, edit_revision: target.edit_revision };
    return api.updatePAMTarget(target_type, id, update, submitKey.keyFor([target_type, id, update]));
  }

  async function assignOwner() {
    if (!allowAssignment || !ownerTarget || !ownerChoice.owner || !ownerChoice.reason.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await api.assignOwnership({
        owner_id: ownerChoice.owner,
        inventory_ids: [`pam-account/${ownerTarget.target_type}/${ownerTarget.id}`],
        reason: ownerChoice.reason.trim(),
      });
      await queryClient.invalidateQueries({ queryKey: ["pam-targets"] });
      setNotice(t("admin.access.targetOwnerAssigned", { id: ownerTarget.id, owner: ownerName(ownerChoice.owner) }));
      setOwnerTarget(null);
      setOwnerChoice({ owner: "", reason: "" });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  // A258: an operator's check signs in once now with the stored credential;
  // a directory account one short of lockout is still never signed in.
  async function checkHealth(target: PAMTarget) {
    const key = `${target.target_type}:${target.id}`;
    setChecking(key);
    setCheckError(null);
    try {
      const checked = await api.checkPAMTargetHealth(target.target_type, target.id, crypto.randomUUID());
      await queryClient.invalidateQueries({ queryKey: ["pam-targets"] });
      setNotice(t("admin.access.healthChecked", { id: checked.id, status: checked.health ? t(healthKey[checked.health.status]) : "" }));
    } catch (err) {
      setCheckError(errorMessage(err));
    } finally {
      setChecking(null);
    }
  }

  async function disable() {
    if (!disableTarget || !disableReason.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await api.disablePAMTarget(
        disableTarget.target_type,
        disableTarget.id,
        disableReason.trim(),
        disableKey.keyFor([disableTarget.target_type, disableTarget.id, disableReason.trim()]),
      );
      await queryClient.invalidateQueries({ queryKey: ["pam-targets"] });
      setNotice(t("admin.access.targetDisabled", { id: updated.id }));
      setDisableTarget(null);
      setDisableReason("");
      disableKey.finish();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="pam-targets-heading" className="grid gap-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id="pam-targets-heading" className="text-body font-semibold">
          {t("admin.access.targetsHeading")}
        </h3>
        {canManage ? (
          <Button type="button" size="sm" variant="outline" onClick={() => openForm(null)}>
            {t("admin.access.registerTarget")}
          </Button>
        ) : null}
      </div>
      <p className="text-caption text-muted-foreground">{t("admin.access.targetsHelp")}</p>
      {notice ? (
        <p role="status" className="text-sm">
          {notice}
        </p>
      ) : null}
      {checkError ? (
        <ErrorState title={t("admin.access.healthCheckFailed")}>
          <p>{checkError}</p>
        </ErrorState>
      ) : null}
      {query.loading ? <LoadingState>{t("admin.access.targetsHeading")}</LoadingState> : null}
      {query.error ? (
        <ErrorState title={t("admin.access.targetsLoadFailed")}>
          <Button type="button" variant="outline" size="sm" onClick={() => query.refetch()}>
            {t("admin.access.retry")}
          </Button>
        </ErrorState>
      ) : null}
      {query.data?.items.length === 0 ? <UnavailableState title={t("admin.access.noTargets")} /> : null}
      {query.data?.items.length ? <PAMTargetReadiness targets={query.data.items} canManage={canManage} onEdit={openForm} /> : null}
      {query.data?.items.length ? (
        <div role="region" aria-label={t("admin.access.targetsTable")} tabIndex={0} className="max-w-full overflow-x-auto rounded-panel border border-border">
          <table className="ui-table min-w-184">
            <thead>
              <tr>
                <th scope="col">{t("admin.access.target")}</th>
                <th scope="col">{t("admin.access.destination")}</th>
                <th scope="col">{t("admin.access.allowedRoles")}</th>
                <th scope="col">{t("admin.access.targetSource")}</th>
                <th scope="col">{t("admin.access.targetStatus")}</th>
                <th scope="col">{t("admin.access.targetOwner")}</th>
                <th scope="col">{t("admin.access.targetAction")}</th>
              </tr>
            </thead>
            <tbody>
              {query.data.items.map((target) => (
                <tr
                  key={`${target.target_type}:${target.id}`}
                  id={rowID(target)}
                  tabIndex={-1}
                  aria-current={shown === rowID(target) ? "true" : undefined}
                  className={shown === rowID(target) ? "bg-muted" : undefined}
                >
                  <td className="font-mono text-xs">
                    {target.target_type}/{target.id}
                    {target.allow_personal_sessions ? <p className="font-sans text-xs text-muted-foreground">{t("admin.access.personal.enabled")}</p> : null}
                  </td>
                  <td className="font-mono text-xs">
                    {target.target_type === "ssh" ? t("admin.access.hostPort", { host: target.host ?? "", port: target.port ?? 0 }) : target.provider_id}
                    {target.target_type === "postgres" ? (
                      <p className="font-sans text-xs text-muted-foreground">
                        {t(postgresConnectionKey[postgresConnection(target.gateway_agent_id, target.gateway_address)])}
                      </p>
                    ) : null}
                  </td>
                  <td>{target.target_type === "ssh" ? target.principals?.join(", ") : target.allowed_roles?.join(", ")}</td>
                  <td>{target.source === "tenant" ? t("admin.access.sourceTenant") : t("admin.access.sourceOperator")}</td>
                  <td>
                    {target.enabled ? t("admin.access.targetEnabled") : t("admin.access.targetDisabledStatus")}
                    {target.health ? (
                      <p className={`text-caption ${target.health.status === "healthy" ? "text-muted-foreground" : "text-status-warning"}`}>
                        {t(healthKey[target.health.status])}
                        <span className="block text-muted-foreground">
                          {t("admin.access.health.checkedAt", { at: formatDateTime(target.health.checked_at, policy) })}
                        </span>
                        {target.health.status === "untrusted" ? (
                          <span className="block text-muted-foreground">{t("admin.access.health.untrustedHelp")}</span>
                        ) : null}
                        {target.health.status === "lockout_risk" ? (
                          <span className="block text-muted-foreground">{t("admin.access.health.lockoutRiskHelp")}</span>
                        ) : null}
                        {target.health.not_retried ? <span className="block text-muted-foreground">{t("admin.access.health.notRetried")}</span> : null}
                      </p>
                    ) : null}
                  </td>
                  <td>{target.owner_id ? ownerName(target.owner_id) : <span className="text-status-warning">{t("admin.access.targetNoOwner")}</span>}</td>
                  <td className="flex flex-wrap gap-2">
                    {allowAssignment ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        aria-label={t("admin.access.assignTargetOwnerFor", { id: target.id })}
                        onClick={() => {
                          setError(null);
                          setOwnerChoice({ owner: target.owner_id ?? "", reason: "" });
                          setOwnerTarget(target);
                        }}
                      >
                        {t("admin.access.assignTargetOwner")}
                      </Button>
                    ) : null}
                    {canManage && target.enabled && target.target_type !== "ssh" && target.provider_id ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={checking === `${target.target_type}:${target.id}`}
                        aria-label={t("admin.access.checkHealthFor", { id: target.id })}
                        onClick={() => void checkHealth(target)}
                      >
                        {t("admin.access.checkHealth")}
                      </Button>
                    ) : null}
                    {canManage && target.source === "tenant" && target.enabled ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        aria-label={t("admin.access.editTargetFor", { id: target.id })}
                        onClick={() => openForm(target)}
                      >
                        {t("admin.access.editTarget")}
                      </Button>
                    ) : null}
                    {canManage && target.source === "tenant" && target.enabled ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => {
                          setError(null);
                          setDisableTarget(target);
                        }}
                      >
                        {t("admin.access.disableTarget")}
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <Dialog
        open={formOpen}
        onClose={closeForm}
        titleId="pam-register-target-heading"
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-xl overflow-y-auto rounded-panel border border-border bg-card p-5 shadow-elevation2"
      >
        <h2 id="pam-register-target-heading" className="text-title font-semibold">
          {editing ? t("admin.access.editTargetFor", { id: editing.id }) : t("admin.access.registerTarget")}
        </h2>
        <p className="mt-2 text-sm text-muted-foreground">{t(editing ? "admin.access.editTargetHelp" : "admin.access.targetImmutableHelp")}</p>
        <form
          className="mt-4 grid gap-3"
          onSubmit={(event) => {
            void handleSubmit(createTarget)(event);
          }}
        >
          {error ? (
            <ErrorState title={t("admin.access.targetSaveFailed")}>
              <p>{error}</p>
            </ErrorState>
          ) : null}
          <label className="grid gap-1 text-sm">
            {t("admin.access.targetId")}
            <Input {...register("id", { onChange: resetPins })} aria-invalid={!!errors.id} readOnly={!!editing} />
            {errors.id ? <span role="alert">{t("admin.access.targetIdHelp")}</span> : null}
          </label>
          <label className="grid gap-1 text-sm">
            {t("admin.access.targetType")}
            <Select {...register("target_type", { onChange: resetPins })} disabled={!!editing}>
              <option value="postgres">{t("admin.access.postgresql")}</option>
              <option value="ssh">{t("admin.access.ssh")}</option>
              <option value="snowflake">{t("admin.access.snowflake")}</option>
              <option value="aws">{t("admin.access.awsAPI")}</option>
              <option value="aws-console">{t("admin.access.awsConsole")}</option>
              <option value="rdp">{t("admin.access.desktop.target")}</option>
              <option value="netdevice">{t("admin.access.netdevice.target")}</option>
              <option value="webconsole">{t("admin.access.webconsole.target")}</option>
              <option value="windows_local">{t("admin.access.windowsLocal.target")}</option>
              <option value="account">{t("admin.access.inPlaceAccount.target")}</option>
              <option value="breakglass">{t("admin.access.breakglass.target")}</option>
              <option value="gcp">{t("admin.access.gcpAPI")}</option>
              <option value="azure">{t("admin.access.azureAPI")}</option>
            </Select>
          </label>
          {!isCheckoutAccount(targetType) ? (
            <div className="grid gap-1 text-sm">
              <label className="flex items-center gap-2">
                <Checkbox {...register("allow_personal_sessions")} aria-describedby="personal-target-note" />
                {t("admin.access.personal.allow")}
              </label>
              <p id="personal-target-note" className="text-xs text-muted-foreground">
                {t("admin.access.personal.allowHelp")}
              </p>
            </div>
          ) : null}
          <label className="grid gap-1 text-sm">
            {t("admin.access.folders.name")}
            <Select {...register("folder")} disabled={!!folders.error}>
              <option value="">{t("admin.access.folders.none")}</option>
              {folders.data?.items.map((folder) => (
                <option key={folder.name} value={folder.name}>
                  {folder.name}
                </option>
              ))}
            </Select>
          </label>
          <div className="grid justify-items-start gap-1">
            <p className="text-caption text-muted-foreground">
              {chosenTemplate
                ? t("admin.access.templates.applies", { name: chosenTemplate.name, rules: templateSummary(chosenTemplate) })
                : t("admin.access.templates.noneChosen")}
            </p>
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => setMakingTemplate(true)}>
              {t("admin.access.templates.make")}
            </Button>
          </div>
          {targetType === "webconsole" ? (
            <>
              <label className="grid gap-1 text-sm">
                {t("admin.access.desktop.accountSecret")}
                <Input {...register("allowed_roles")} aria-invalid={!!errors.allowed_roles} />
                {errors.allowed_roles ? <span role="alert">{t("admin.access.webconsole.oneAccount")}</span> : null}
              </label>
              <label className="grid gap-1 text-sm">
                {t("admin.access.webconsole.url")}
                <Input {...register("web_url")} aria-invalid={!!errors.web_url} />
                {errors.web_url ? <span role="alert">{t("admin.access.webconsole.urlHelp")}</span> : null}
              </label>
              <label className="grid gap-1 text-sm">
                {t("admin.access.webconsole.caPEM")}
                <Textarea className="min-h-20 font-mono text-caption" {...register("web_ca_pem")} />
              </label>
              <label className="grid gap-1 text-sm">
                {t("admin.access.webconsole.serverName")}
                <Input {...register("web_server_name")} />
              </label>
              <label className="grid gap-1 text-sm">
                {t("admin.access.webconsole.rotationProvider")}
                <Input {...register("provider_id")} list="pam-webconsole-rotation-providers" />
              </label>
              <p className="text-caption text-muted-foreground">{t("admin.access.webconsole.rotationProviderHelp")}</p>
              <datalist id="pam-webconsole-rotation-providers">
                {availableProviders
                  ?.filter((provider) => (CHECKOUT_PROVIDER_TYPES.account ?? []).includes(provider.type) && provider.ready)
                  .map((provider) => (
                    <option key={provider.id} value={provider.id}>
                      {provider.label}
                    </option>
                  ))}
              </datalist>
              <label className="grid gap-1 text-sm">
                {t("admin.access.webconsole.signInURL")}
                <Input {...register("web_sign_in_url")} aria-invalid={!!errors.web_sign_in_url} />
                {errors.web_sign_in_url ? <span role="alert">{t("admin.access.webconsole.signInURLHelp")}</span> : null}
              </label>
              <label className="grid gap-1 text-sm">
                {t("admin.access.webconsole.signInCAPEM")}
                <Textarea className="min-h-20 font-mono text-caption" {...register("web_sign_in_ca_pem")} />
              </label>
            </>
          ) : targetType !== "ssh" ? (
            <>
              <label className="grid gap-1 text-sm">
                {t(targetType !== "postgres" ? "admin.access.accountProviderId" : "admin.access.providerId")}
                <Input {...register("provider_id")} list="pam-postgres-providers" aria-invalid={!!errors.provider_id} />
                {errors.provider_id ? <span role="alert">{t("admin.access.providerRequired")}</span> : null}
              </label>
              <datalist id="pam-postgres-providers">
                {availableProviders
                  ?.filter(
                    (provider) =>
                      (targetType === "rdp"
                        ? ["unix", "windows", "ldap"].includes(provider.type)
                        : isCheckoutAccount(targetType)
                          ? (CHECKOUT_PROVIDER_TYPES[targetType] ?? []).includes(provider.type)
                          : targetType === "netdevice"
                            ? ["iosxe", "junos", "eos", "fortigate", "bigip"].includes(provider.type)
                            : provider.type ===
                              (targetType === "postgres"
                                ? "postgresql"
                                : targetType === "snowflake"
                                  ? "snowflake"
                                  : targetType === "gcp"
                                    ? "gcp-iam"
                                    : targetType === "azure"
                                      ? "azure-entra"
                                      : "aws-sts")) && provider.ready,
                  )
                  .map((provider) => (
                    <option key={provider.id} value={provider.id}>
                      {provider.label}
                    </option>
                  ))}
              </datalist>
              <label className="grid gap-1 text-sm">
                {t(
                  targetType === "rdp" || targetType === "netdevice" || isCheckoutAccount(targetType)
                    ? "admin.access.desktop.accountSecret"
                    : "admin.access.allowedRoles",
                )}
                <Input
                  list={targetType === "rdp" || targetType === "netdevice" || isCheckoutAccount(targetType) ? "pam-desktop-accounts" : undefined}
                  {...register("allowed_roles")}
                  aria-describedby={targetType === "postgres" ? "pam-postgres-role-guide" : undefined}
                  aria-invalid={!!errors.allowed_roles}
                />
                {errors.allowed_roles ? <span role="alert">{errors.allowed_roles.message}</span> : null}
              </label>
              {targetType === "postgres" ? (
                <div className="grid justify-items-start gap-1">
                  <p id="pam-postgres-role-guide" className="text-sm">
                    {t("admin.access.postgresRoleGuide")}
                  </p>
                  {pgRoles.get(providerID.trim())?.includes("reader") ? (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onClick={() => setValue("allowed_roles", "reader", { shouldDirty: true, shouldValidate: true })}
                    >
                      {t("admin.access.useReader")}
                    </Button>
                  ) : null}
                </div>
              ) : null}
              {targetType === "rdp" || targetType === "netdevice" || isCheckoutAccount(targetType) ? (
                <datalist id="pam-desktop-accounts">
                  {availableProviders
                    ?.find((p) => p.id === providerID)
                    ?.allowed_roles.map((role) => (
                      <option key={role} value={role} />
                    ))}
                </datalist>
              ) : null}
            </>
          ) : (
            <>
              <label className="grid gap-1 text-sm">
                {t("admin.access.sshHost")}
                <Input {...register("host", { onChange: resetPins })} aria-invalid={!!errors.host} />
                {errors.host ? <span role="alert">{t("admin.access.hostRequired")}</span> : null}
              </label>
              <label className="grid gap-1 text-sm">
                {t("admin.access.sshPort")}
                <Input {...register("port", { onChange: resetPins })} aria-invalid={!!errors.port} />
                {errors.port ? <span role="alert">{t("admin.access.portHelp")}</span> : null}
              </label>
              <label className="grid gap-1 text-sm">
                {t("admin.access.sshPrincipals")}
                <Input {...register("principals")} aria-invalid={!!errors.principals} />
                {errors.principals ? <span role="alert">{t("admin.access.principalsRequired")}</span> : null}
              </label>
            </>
          )}
          {targetType === "postgres" ? (
            <Field label={t("admin.access.vaultedSecret")} description={t("admin.access.vaultedSecretHelp")}>
              {(control) => <Input {...control} {...register("account_secret")} />}
            </Field>
          ) : null}
          {targetType === "rdp" ? <p>{t("admin.access.desktop.proof")}</p> : null}
          {targetType === "netdevice" ? <p>{t("admin.access.netdevice.proof")}</p> : null}
          {targetType === "webconsole" ? <p>{t("admin.access.webconsole.proof")}</p> : null}
          {targetType === "windows_local" ? <p>{t("admin.access.windowsLocal.proof")}</p> : null}
          {targetType === "account" ? <p>{t("admin.access.inPlaceAccount.proof")}</p> : null}
          {targetType === "breakglass" ? <p>{t("admin.access.breakglass.proof")}</p> : null}
          {targetType === "postgres" ? <p>{t("admin.access.postgresTLSProof")}</p> : null}
          {targetType === "ssh" ? <p className="text-sm">{t("admin.access.sshGatewayHelp")}</p> : null}
          {targetType === "snowflake" ? <p>{t("admin.access.snowflakeProof")}</p> : null}
          {targetType === "aws" ? <p>{t("admin.access.awsAPIProof")}</p> : null}
          {targetType === "aws-console" ? <p>{t("admin.access.awsConsoleProof")}</p> : null}
          {targetType === "gcp" ? <p>{t("admin.access.gcpAPIProof")}</p> : null}
          {targetType === "azure" ? <p>{t("admin.access.azureAPIProof")}</p> : null}
          {isCheckoutAccount(targetType) ? null : (
            <>
              <Field
                label={t("admin.access.gatewayAgent")}
                description={targetType === "postgres" ? t("admin.access.postgresDirectHelp") : undefined}
                required={
                  targetType === "snowflake" ||
                  targetType === "aws" ||
                  targetType === "gcp" ||
                  targetType === "azure" ||
                  targetType === "aws-console" ||
                  targetType === "rdp"
                }
                error={errors.gateway_agent_id ? gatewayError : undefined}
              >
                {(control) => (
                  <Input {...control} {...register("gateway_agent_id", { deps: optionalGateway ? "gateway_address" : undefined, onChange: resetPins })} />
                )}
              </Field>
              <Field
                label={t("admin.access.gatewayAddress")}
                description={targetType === "postgres" ? t("admin.access.postgresGatewayHelp") : undefined}
                required={
                  targetType === "snowflake" ||
                  targetType === "aws" ||
                  targetType === "gcp" ||
                  targetType === "azure" ||
                  targetType === "aws-console" ||
                  targetType === "rdp"
                }
                error={errors.gateway_address ? gatewayError : undefined}
              >
                {(control) => (
                  <Input {...control} {...register("gateway_address", { deps: optionalGateway ? "gateway_agent_id" : undefined, onChange: resetPins })} />
                )}
              </Field>
              {targetType === "ssh" && gatewayAgent.trim() && gatewayAddress.trim() ? (
                <Field
                  label={t("admin.access.sshPins")}
                  description={t("admin.access.sshPinsHelp")}
                  required
                  error={errors.host_key_fingerprints ? t("admin.access.sshPinsRequired") : undefined}
                >
                  {(control) => <Textarea {...control} {...register("host_key_fingerprints")} rows={3} spellCheck={false} autoComplete="off" />}
                </Field>
              ) : null}
              {targetType === "postgres" ? (
                <p role="status" className="text-sm font-medium">
                  {t(postgresConnectionKey[postgresConnection(gatewayAgent, gatewayAddress)])}
                </p>
              ) : null}
            </>
          )}
          <p className="text-caption text-muted-foreground">{t(editing ? "admin.access.editRetryHelp" : "admin.access.targetRetryHelp")}</p>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={closeForm}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
            <Button type="submit" disabled={busy}>
              {t(editing ? "admin.access.saveTarget" : "admin.access.registerTarget")}
            </Button>
          </div>
        </form>
      </Dialog>
      {formOpen && makingTemplate ? <PAMTemplateDialog onClose={() => setMakingTemplate(false)} onSaved={adoptTemplate} /> : null}
      <Dialog
        open={allowAssignment && ownerTarget !== null}
        onClose={() => {
          if (!busy) setOwnerTarget(null);
        }}
        titleId="pam-target-owner-heading"
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-xl overflow-y-auto rounded-panel border border-border bg-card p-5 shadow-elevation2"
      >
        <h2 id="pam-target-owner-heading" className="text-title font-semibold">
          {t("admin.access.assignTargetOwnerFor", { id: ownerTarget?.id ?? "" })}
        </h2>
        <p className="mt-2 text-sm">{t("admin.access.assignTargetOwnerHelp")}</p>
        {error ? (
          <ErrorState title={t("admin.access.targetSaveFailed")}>
            <p>{error}</p>
          </ErrorState>
        ) : null}
        <label className="mt-3 grid gap-1 text-sm">
          {t("admin.access.targetOwner")}
          <Select value={ownerChoice.owner} onChange={(event) => setOwnerChoice({ ...ownerChoice, owner: event.target.value })}>
            <option value="">{t("admin.access.chooseTargetOwner")}</option>
            {(directory ?? []).map((owner) => (
              <option key={owner.id} value={owner.id}>
                {owner.name}
              </option>
            ))}
          </Select>
        </label>
        <label className="mt-3 grid gap-1 text-sm">
          {t("admin.access.targetOwnerReason")}
          <Textarea value={ownerChoice.reason} onChange={(event) => setOwnerChoice({ ...ownerChoice, reason: event.target.value })} maxLength={1000} />
        </label>
        <div className="mt-4 flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={() => setOwnerTarget(null)}>
            {translateNow("source.cancel.19766ed6cc")}
          </Button>
          <Button type="button" disabled={busy || !ownerChoice.owner || !ownerChoice.reason.trim()} onClick={() => void assignOwner()}>
            {t("admin.access.assignTargetOwner")}
          </Button>
        </div>
      </Dialog>
      <Dialog
        open={disableTarget !== null}
        onClose={() => {
          if (!busy) setDisableTarget(null);
        }}
        titleId="pam-disable-target-heading"
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-xl overflow-y-auto rounded-panel border border-border bg-card p-5 shadow-elevation2"
      >
        <h2 id="pam-disable-target-heading" className="text-title font-semibold">
          {t("admin.access.disableTarget")}
        </h2>
        <p className="mt-2 text-sm">{t("admin.access.disableTargetHelp", { id: disableTarget?.id ?? "" })}</p>
        {error ? (
          <ErrorState title={t("admin.access.targetSaveFailed")}>
            <p>{error}</p>
          </ErrorState>
        ) : null}
        <label className="mt-3 grid gap-1 text-sm">
          {t("admin.access.disableReason")}
          <Textarea value={disableReason} onChange={(event) => setDisableReason(event.target.value)} maxLength={1000} />
        </label>
        <div className="mt-4 flex justify-end gap-2">
          <Button type="button" variant="ghost" onClick={() => setDisableTarget(null)}>
            {translateNow("source.cancel.19766ed6cc")}
          </Button>
          <Button type="button" variant="destructive" disabled={busy || !disableReason.trim()} onClick={() => void disable()}>
            {t("admin.access.disableTarget")}
          </Button>
        </div>
      </Dialog>
    </section>
  );
}
