import { SecretValue } from "@/components/SecretValue";
import { shellArg } from "@/lib/agentInstall";
import { DesktopReplay } from "@/components/access/DesktopReplay";
import { sshReachMessage } from "@/lib/sshReach";
/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The four named overflow evidence regions must accept keyboard focus so users can scroll them; Route 040 axe tests enforce the resulting behavior. */
import { OpenTerminals } from "@/components/access/OpenTerminals";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode, type SyntheticEvent } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm, useWatch } from "react-hook-form";
import { z } from "zod";
import { ChevronDown, History, KeyRound, Loader2, Pencil, Plus, RefreshCw, ShieldCheck, UserMinus, Users } from "lucide-react";
import { Link, Navigate, useLocation, useSearchParams } from "react-router-dom";
import { AdministratorInvitation } from "@/components/AdministratorInvitation";
import { AccessScopePicker } from "@/components/AccessScopePicker";
import { existingScopes, giveableScopes, sortTypedScopes } from "@/lib/accessScopes";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { AdminHeaderActions } from "@/components/AdminHeaderActions";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { AccessKeyLedger } from "@/components/AccessKeyLedger";
import { KeyStanding } from "@/components/KeyStanding";
import { Dialog } from "@/components/Dialog";
import { PageHeader } from "@/components/PageHeader";
import { ErrorState, LoadingState, UnavailableState } from "@/components/StatePrimitives";
import { ReauthenticationNotice } from "@/components/ReauthenticationNotice";
import { StatusBadge } from "@/components/StatusBadge";
import { Eyebrow, Num } from "@/components/typography";
import { SSHCommandConsole } from "@/components/access/SSHCommandConsole";
import { BrowserTerminal } from "@/components/access/BrowserTerminal";
import { PodTerminal } from "@/components/access/PodTerminal";
import { SqlConsole, type ConsoleEngine } from "@/components/access/SqlConsole";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { formatDateTime, type FormatPolicy } from "@/i18n/format";
import {
  ApiError,
  api,
  type APIToken,
  type Owner,
  type APITokenList,
  type Member,
  type OIDCMappingStatus,
  type PAMApprovalRequest,
  type PAMOwnRequest,
  type PAMSession,
  type PAMSessionRequest,
  type Role,
  type RoleList,
  ReauthenticationRequiredError,
} from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { isAccessDenied } from "@/lib/apiTransport";
import { useCapabilities, useRuntimeOperationExecution } from "@/lib/capabilities";
import { browserGrantState, hasSSHGateway, PAM_BROWSER_TYPES, sessionSummary } from "@/lib/pamSession";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";
import { PAMAutoApprovalPanel } from "@/pages/PAMAutoApprovalPanel";
import { PAMFoldersPanel } from "@/pages/PAMFoldersPanel";
import { PAMGatewayPoolsPanel } from "@/pages/PAMGatewayPoolsPanel";
import { PAMTargetsPanel } from "@/pages/PAMTargetsPanel";
import { PAMTemplatesPanel } from "@/pages/PAMTemplates";
import { PAMDiscoveryPanel } from "@/pages/PAMDiscoveryPanel";
import { PAMCheckoutPanel } from "@/pages/PAMCheckoutPanel";
import { OWN_REQUESTS_KEY, PAMOwnRequestsPanel, type OwnRequestActivation } from "@/pages/PAMOwnRequestsPanel";
import { PAMBreakGlassPanel } from "@/pages/PAMBreakGlassPanel";
import { PAMEmergencyRespondersPanel } from "@/pages/PAMEmergencyRespondersPanel";
import { PAMSignInsPanel } from "@/pages/PAMSignInsPanel";
import { PaidPanel } from "@/edition/PaidPanel";
import { PAMAccountFlagsPanel } from "@/pages/PAMAccountFlagsPanel";
import { CustomRoleDialog } from "@/pages/access/CustomRoleDialog";
import { MemberRoleSummary } from "@/pages/access/RoleChange";
import { holdPAMRecording, releasePAMRecording, terminatePAMSession } from "@/lib/pamControlApi";
import { TenantSignInPanel } from "@/components/TenantSignInPanel";
import { OwnProfileDialog } from "@/pages/access/OwnProfileDialog";
import { PersonalKeyRule } from "@/pages/access/PersonalKeyRule";
import { SignInChecksPanel } from "@/pages/access/SignInChecksPanel";
import { SSOPeoplePanel } from "@/pages/access/SSOPeoplePanel";
import { listSSOPeople } from "@/lib/ssoPeopleApi";
import type { StatusTone } from "@/lib/statusVocab";
import { who } from "@/lib/people";

// Every session type a request may name: the browser opens SSH, PostgreSQL
// and Kubernetes sessions itself (A259); every other type is reached through
// its gateway with the CLI tunnel.
const PAM_SESSION_TYPES = [
  "postgres",
  "ssh",
  "kubernetes",
  "redis",
  "mysql",
  "mongodb",
  "clickhouse",
  "snowflake",
  "aws",
  "gcp",
  "azure",
  "aws-console",
  "rdp",
  "netdevice",
  "webconsole",
] as const;
// A259-L5: the session types with a database console in the browser.
const PAM_CONSOLE_TYPES = new Set<string>(["postgres", "mysql", "mongodb", "redis"]);
// Use the issuer's minimum even if the form is submitted with Enter.
function pamMinimumSeconds(kind: string) {
  if (kind === "kubernetes") return 600;
  if (kind === "aws" || kind === "aws-console") return 900;
  return 1;
}
const pamFormSchema = z
  .object({
    target_type: z.enum(PAM_SESSION_TYPES),
    target_id: z.string().trim().min(1, translateNow("admin.access.fieldRequired")),
    role: z.string().trim().min(1, translateNow("admin.access.fieldRequired")),
    personal: z.boolean(),
    method: z.string().trim(),
    payload_base64: z.string().trim(),
    reason: z.string().trim(),
    ttl_seconds: z
      .string()
      .trim()
      .refine((value) => value === "" || (/^[1-9][0-9]*$/.test(value) && Number.isSafeInteger(Number(value))), translateNow("admin.access.ttlPositiveInteger")),
    ssh_principal: z.string().trim(),
    ssh_public_key: z.string().trim(),
    // A259: a session through a gateway opened for the browser: a terminal
    // on SSH (the gateway makes its own key, so none is sent), a database
    // console on PostgreSQL, a terminal in a pod on Kubernetes.
    browser: z.boolean(),
  })
  .superRefine((value, ctx) => {
    if (value.personal) {
      if (!value.reason) ctx.addIssue({ code: "custom", path: ["reason"], message: translateNow("admin.access.fieldRequired") });
    } else {
      if (!value.method || value.method === "browser_session")
        ctx.addIssue({ code: "custom", path: ["method"], message: translateNow("admin.access.personal.methodHelp") });
      if (!value.payload_base64) ctx.addIssue({ code: "custom", path: ["payload_base64"], message: translateNow("admin.access.fieldRequired") });
    }
    const seconds = pamMinimumSeconds(value.target_type);
    if (seconds > 1 && value.ttl_seconds && Number(value.ttl_seconds) < seconds) {
      ctx.addIssue({ code: "custom", path: ["ttl_seconds"], message: translateNow("admin.access.minimumSessionTTL", { seconds }) });
    }
  });

type PAMSessionFormState = z.infer<typeof pamFormSchema>;

const defaultPAMSessionForm: PAMSessionFormState = {
  target_type: "postgres",
  target_id: "",
  role: "",
  personal: false,
  method: "",
  payload_base64: "",
  reason: "",
  ttl_seconds: "",
  ssh_principal: "",
  ssh_public_key: "",
  browser: false,
};

/** /admin/access — an answer-first access journey. The default page reads only
 * the tenant member roster and served role names. Optional SSO, session, and
 * access-key reads are lazy so an unavailable expert integration cannot turn
 * the first screen into an error wall. */
export function AdminAccess() {
  const { user, loading } = useAuth();
  const { t } = useTranslation();
  // Do not request a roster for an unresolved caller or reuse it across tenants.
  if (!user) return loading ? <LoadingState>{t("admin.access.loadingOverview")}</LoadingState> : <p role="alert">{t("admin.access.loadFailed")}</p>;
  return <PeopleOrPrivileged tenant={user.tenant_id} subject={user.subject} />;
}

/** Links made before privileged access had its own page named it on People and roles. */
function PeopleOrPrivileged({ tenant, subject }: { tenant: string; subject: string }) {
  const [searchParams] = useSearchParams();
  const task = searchParams.get("task");
  if (searchParams.has("session") || task === "pam" || task === "checkout" || task === "break-glass") {
    return <Navigate to={`/admin/privileged-access?${searchParams}`} replace />;
  }
  return <AccessWorkspace key={JSON.stringify([tenant, subject])} view="people" />;
}

/** /admin/privileged-access — the systems, sessions, templates and emergency access. */
export function PrivilegedAccess() {
  const { user, loading } = useAuth();
  const { t } = useTranslation();
  if (!user) return loading ? <LoadingState>{t("admin.access.sessionsLoading")}</LoadingState> : <p role="alert">{t("admin.access.loadFailed")}</p>;
  return <AccessWorkspace key={JSON.stringify([user.tenant_id, user.subject])} view="privileged" />;
}

function validMemberPage(rows: Member[], tenant: string | undefined, previous: Member[], cursor: string | undefined, seen: Set<string>) {
  if (!Array.isArray(rows) || (cursor && (rows.length === 0 || seen.has(cursor)))) return false;
  const names = new Set(previous.map((row) => row.subject));
  for (const row of rows) {
    if (!row?.subject || names.has(row.subject) || (tenant && row.tenant_id !== tenant)) return false;
    names.add(row.subject);
  }
  return true;
}

function AccessWorkspace({ view }: { view: "people" | "privileged" }) {
  const privileged = view === "privileged";
  const { user, oidcAvailable, samlAvailable, ldapAvailable, kerberosAvailable, ntlmAvailable } = useAuth();
  const queryClient = useQueryClient();
  const memberKey = useRetryKey();
  const tokenKey = useRetryKey();
  const offboardKey = useRetryKey();
  const providers = useRuntimeOperationExecution("listDynamicSecretProviders");
  const capabilities = useCapabilities();
  const providerAccess =
    !hasPermission(user, "secrets:read") || providers.state === "denied"
      ? "denied"
      : capabilities.error || providers.checking
        ? "unknown"
        : providers.runnable
          ? "available"
          : providers.state === "unavailable"
            ? "unavailable"
            : "unknown";
  const { locale, timeZone, t } = useTranslation();
  const tRef = useRef(t);
  useEffect(() => {
    tRef.current = t;
  }, [t]);
  const formatPolicy = useMemo<FormatPolicy>(() => ({ locale, timeZone }), [locale, timeZone]);
  const [roles, setRoles] = useState<RoleList | null>(null);
  const [members, setMembers] = useState<Member[]>([]);
  // People who sign in through a provider have no member record and can act all the same.
  const [providerPeople, setProviderPeople] = useState<{ count: number; more: boolean }>({ count: 0, more: false });
  const [memberCursor, setMemberCursor] = useState<string>();
  const [memberSearch, setMemberSearch] = useState("");
  const [rosterShown, setRosterShown] = useState(false);
  const [moreMembersBusy, setMoreMembersBusy] = useState(false);
  const [moreMembersError, setMoreMembersError] = useState<"invalid" | "transport" | null>(null);
  const memberPages = useRef(new Set<string>());
  const rosterGeneration = useRef({ value: 0 });
  const rosterTenant = user?.tenant_id;
  const visibleMembers = useMemo(() => {
    const query = memberSearch.trim().toLowerCase();
    return query
      ? members.filter((person) => [person.subject, person.display_name, person.email].some((value) => value?.toLowerCase().includes(query)))
      : members;
  }, [memberSearch, members]);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [overviewError, setOverviewError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [oidc, setOIDC] = useState<OIDCMappingStatus | null>(null);
  const [ssoLoading, setSSOLoading] = useState(false);
  const [ssoLoaded, setSSOLoaded] = useState(false);
  const [ssoError, setSSOError] = useState<string | null>(null);

  const [tokens, setTokens] = useState<APITokenList>({ items: [] });
  const [pamRows, setPAMRows] = useState<PAMSession[] | null>(null);
  const [pamUnavailable, setPAMUnavailable] = useState<"disabled" | "unavailable" | "page" | null>(null);
  const [pamCursor, setPAMCursor] = useState<string | undefined>(undefined);
  const [sessionDetailsLoading, setSessionDetailsLoading] = useState(false);
  const [sessionDetailsLoaded, setSessionDetailsLoaded] = useState(false);
  const [sessionDetailsError, setSessionDetailsError] = useState<string | null>(null);
  const [pamLoadingMore, setPAMLoadingMore] = useState(false);

  const [addPersonOpen, setAddPersonOpen] = useState(false);
  // How the new person signs in comes first: with a passphrase kept here (an invitation) or through the identity provider.
  const [addPersonWay, setAddPersonWay] = useState<"ask" | "invite" | null>(null);
  // The private link is shown once: only the form's own button closes it, not a stray Escape.
  const [inviteShown, setInviteShown] = useState(false);
  const [editingMember, setEditingMember] = useState<Member | null>(null);
  const [memberTokens, setMemberTokens] = useState<APIToken[]>([]);
  const memberTokensEpoch = useRef(0);
  const [memberTokensCursor, setMemberTokensCursor] = useState<string | undefined>();
  const [memberTokensLoading, setMemberTokensLoading] = useState(false);
  const [memberTokensError, setMemberTokensError] = useState<string | null>(null);
  const editMemberTriggerRef = useRef<HTMLButtonElement | null>(null);
  const customRoleTriggerRef = useRef<HTMLButtonElement | null>(null);
  const [customRoleOpen, setCustomRoleOpen] = useState(false);
  const [editingRole, setEditingRole] = useState<Role | undefined>(undefined);
  const [ownProfileOpen, setOwnProfileOpen] = useState(false);
  const ownProfileTriggerRef = useRef<HTMLButtonElement | null>(null);
  const [roleNotice, setRoleNotice] = useState<string | null>(null);
  const [roleError, setRoleError] = useState<string | null>(null);
  const [accessKeyOpen, setAccessKeyOpen] = useState(false);
  const [offboardOpen, setOffboardOpen] = useState(false);
  const [offboardConfirmed, setOffboardConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [memberFormError, setMemberFormError] = useState<string | null>(null);
  const [tokenFormError, setTokenFormError] = useState<string | null>(null);
  const [offboardFormError, setOffboardFormError] = useState<string | null>(null);
  const [revealedToken, setRevealedToken] = useState<{ id: string; token: string } | null>(null);
  const [memberSubject, setMemberSubject] = useState("");
  const [memberDisplayName, setMemberDisplayName] = useState("");
  const [memberEmail, setMemberEmail] = useState("");
  const [memberReason, setMemberReason] = useState("");
  const [memberRoles, setMemberRoles] = useState<string[]>(["operator"]);
  const tokenSubject = user?.subject ?? "";
  const [tokenScopes, setTokenScopes] = useState("access:read");
  const [forAssistant, setForAssistant] = useState(false);
  const [assistantName, setAssistantName] = useState("");
  const [assistantOwner, setAssistantOwner] = useState("");
  const [assistantOwners, setAssistantOwners] = useState<Owner[]>([]);
  const [offboardSubject, setOffboardSubject] = useState("");
  const [offboardReason, setOffboardReason] = useState("");

  useEffect(() => {
    const epoch = ++memberTokensEpoch.current;
    if (!editingMember) return;
    let current = true;
    setMemberTokens([]);
    setMemberTokensCursor(undefined);
    setMemberTokensError(null);
    setMemberTokensLoading(true);
    api
      .apiTokens({ subject: editingMember.subject, limit: 50 })
      .then((page) => {
        if (!current || memberTokensEpoch.current !== epoch) return;
        setMemberTokens(page.items ?? []);
        setMemberTokensCursor(page.next_cursor);
      })
      .catch((err: unknown) => {
        if (current && memberTokensEpoch.current === epoch) setMemberTokensError(accessProblemMessage(err, tRef.current("admin.access.sessionsFailed")));
      })
      .finally(() => {
        if (current && memberTokensEpoch.current === epoch) setMemberTokensLoading(false);
      });
    return () => {
      current = false;
    };
  }, [editingMember]);

  async function loadMoreMemberTokens() {
    if (!editingMember || !memberTokensCursor || memberTokensLoading) return;
    const epoch = memberTokensEpoch.current;
    setMemberTokensLoading(true);
    setMemberTokensError(null);
    try {
      const page = await api.apiTokens({ subject: editingMember.subject, limit: 50, cursor: memberTokensCursor });
      if (memberTokensEpoch.current !== epoch) return;
      setMemberTokens((current) => [...current, ...(page.items ?? [])]);
      setMemberTokensCursor(page.next_cursor);
    } catch (err) {
      if (memberTokensEpoch.current === epoch) setMemberTokensError(accessProblemMessage(err, t("admin.access.sessionsFailed")));
    } finally {
      if (memberTokensEpoch.current === epoch) setMemberTokensLoading(false);
    }
  }

  const [pamDetail, setPAMDetail] = useState<PAMSession | null>(null);
  // A275: a risk alert links a session's recording as ?session=<id>.
  const [searchParams, setSearchParams] = useSearchParams();
  const linkedSession = searchParams.get("session");
  const { key: locationKey } = useLocation();
  const sessionSection = useRef<HTMLDetailsElement>(null);
  const privilegedSection = useRef<HTMLDivElement>(null);
  const task = linkedSession ? null : searchParams.get("task");
  const taskHeading =
    task === "pam" ? "privileged-sessions-heading" : task === "checkout" ? "pam-checkout-heading" : task === "break-glass" ? "pam-breakglass-heading" : null;
  useEffect(() => {
    const section = privilegedSection.current;
    // A disabled broker replaces checkout and emergency access with its setup instructions.
    if (!taskHeading || !section || !sessionDetailsLoaded) return;
    const heading = section.querySelector<HTMLElement>(`#${taskHeading}`) ?? section.querySelector<HTMLElement>("#privileged-sessions-heading");
    heading?.focus();
    heading?.scrollIntoView?.({ block: "center" });
  }, [locationKey, taskHeading, sessionDetailsLoaded]);
  // Search links straight to the access keys: open their fold.
  useEffect(() => {
    if (task !== "keys" || !sessionSection.current) return;
    sessionSection.current.open = true;
    sessionSection.current.scrollIntoView?.({ block: "start" });
  }, [locationKey, task]);
  const [linkedSessionError, setLinkedSessionError] = useState<string | null>(null);
  useEffect(() => {
    if (!linkedSession) return;
    let current = true;
    setLinkedSessionError(null);
    api
      .pamSession(linkedSession)
      .then((session) => {
        if (current) setPAMDetail(session);
      })
      .catch((err: unknown) => {
        if (current) setLinkedSessionError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      current = false;
    };
  }, [linkedSession]);
  const closePAMDetail = useCallback(() => {
    setPAMDetail(null);
    if (linkedSession) {
      setSearchParams(
        (params) => {
          params.delete("session");
          return params;
        },
        { replace: true },
      );
    }
  }, [linkedSession, setPAMDetail, setSearchParams]);
  const [keySaveCheck, setKeySaveCheck] = useState(false);
  const [pamFormOpen, setPAMFormOpen] = useState(false);
  const [pamBusy, setPAMBusy] = useState(false);
  const [pamFormError, setPAMFormError] = useState<string | null>(null);
  // A277: the step-up challenge of a high-risk template, as its max age.
  const [pamReauth, setPAMReauth] = useState<number | null>(null);
  const [pamRequestID, setPAMRequestID] = useState("");
  const [pamExact, setPAMExact] = useState<PAMSessionRequest | null>(null);
  const [pamPending, setPAMPending] = useState<PAMApprovalRequest | null>(null);
  const [pamCreated, setPAMCreated] = useState<PAMSession | null>(null);
  const [pamBrowser, setPAMBrowser] = useState(false);
  const [pamCopied, setPAMCopied] = useState(false);
  const updatePAMSession = useCallback(
    (next: PAMSession) => {
      setPAMRows((current) => current?.map((item) => (item.id === next.id ? next : item)) ?? null);
      setPAMDetail((current) => (current?.id === next.id ? next : current));
    },
    [setPAMDetail],
  );

  const addPersonTriggerRef = useRef<HTMLButtonElement>(null);
  const accessKeyTriggerRef = useRef<HTMLButtonElement>(null);
  const offboardTriggerRef = useRef<HTMLButtonElement>(null);
  const pamTriggerRef = useRef<HTMLButtonElement>(null);
  const roleRows = useMemo(() => roles?.items ?? [], [roles]);
  const canWriteAccess = hasPermission(user, "access:write");
  const heldScopes = user?.permissions ? [...user.permissions].sort() : null;
  // Both the HTTP route and memberAdmission check the caller. The server
  // additionally checks the target and both sets of roles on every write.
  const membershipScope = JSON.stringify([user?.tenant_id, user?.subject, user?.permissions]);
  const [membershipCheck, setMembershipCheck] = useState<{ scope: string; permissions: string[] | null } | null>(null);
  const membershipPermissions = membershipCheck?.scope === membershipScope ? membershipCheck.permissions : user?.permissions;
  const [checkingMembership, setCheckingMembership] = useState(false);
  const membershipRequest = useRef(0);
  const grants = new Set(membershipPermissions ?? []);
  // Mirror the four narrower permissions included by authz.Role.Allows.
  if (grants.has("access:write")) grants.add("access:sessions.open");
  if (grants.has("certs:issue")) grants.add("certs:revoke");
  if (grants.has("secrets:read")) grants.add("decoys:read");
  if (grants.has("secrets:write")) grants.add("decoys:write");
  const unrestricted = grants.has("*");
  // The scopes that exist are those that roles carry; the person may give the ones they hold.
  const offeredScopes = useMemo(() => existingScopes(roleRows), [roleRows]);
  const giveableTypes = useMemo(
    () => giveableScopes(offeredScopes, (scope) => unrestricted || grants.has(scope)),
    // grants is rebuilt every render from membershipPermissions.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [offeredScopes, unrestricted, membershipPermissions],
  );
  const typedScopes = csvList(tokenScopes);
  const { unknown: unknownTyped, notHeld: notHeldTyped } =
    offeredScopes.length > 0 ? sortTypedScopes(typedScopes, offeredScopes, giveableTypes) : { unknown: [], notHeld: [] };
  const canManageMembers = unrestricted || (grants.has("access:write") && grants.has("access:role.assign"));
  const assignableRoles = roleRows.filter((role) => unrestricted || role.permissions.every((permission) => grants.has(permission)));
  const assignableNames = new Set(assignableRoles.map((role) => role.name));
  const holdsExistingRoles = (member: Member) =>
    member.subject !== user?.subject && (member.roles?.length ? member.roles.every((role) => assignableNames.has(role)) : unrestricted);
  const permittedToOffboard = members.filter((member) => member.status === "active" && holdsExistingRoles(member));
  const ownMember = members.find((member) => member.subject === user?.subject);
  const existingPerson = members.find((member) => member.subject === memberSubject.trim());
  const memberBlocked = memberSubject.trim() === user?.subject || (existingPerson && (!holdsExistingRoles(existingPerson) || existingPerson.source === "scim"));
  const canSaveMember =
    canManageMembers &&
    !checkingMembership &&
    !!memberSubject.trim() &&
    !memberBlocked &&
    memberRoles.length > 0 &&
    memberRoles.every((role) => assignableNames.has(role));
  // AccessWrite includes AccessSessionsOpen on the server. The latter only
  // authorizes withdrawal of requests made by this principal.
  const canRequestSession = canWriteAccess || hasPermission(user, "access:sessions.open");
  const activeMembers = useMemo(() => members.filter((member) => member.status !== "offboarded"), [members]);
  const pamColumns = useMemo<DataGridColumn<PAMSession>[]>(
    () => [
      { id: "started", header: t("admin.access.started"), cell: (session) => formatOptionalDate(session.started_at, formatPolicy) },
      {
        id: "subject",
        header: translateNow("source.subject.6897128384"),
        cell: (session) => <span className="break-all font-mono text-xs">{session.subject}</span>,
      },
      { id: "role", header: translateNow("source.role.14736a2eb9"), cell: (session) => session.role },
      {
        id: "target",
        header: t("admin.access.target"),
        cell: (session) => (
          <div className="grid gap-1">
            <span>{session.target_type}</span>
            <span className="break-all font-mono text-xs text-muted-foreground">{session.target_id}</span>
          </div>
        ),
      },
      {
        id: "status",
        header: translateNow("source.status.920e413c7d"),
        cell: (session) => <PAMSessionStatus session={session} />,
      },
      { id: "expires", header: t("admin.access.expires"), cell: (session) => formatOptionalDate(session.expires_at, formatPolicy) },
    ],
    [formatPolicy, t],
  );

  const loadOverview = useCallback(async () => {
    // A new overview supersedes any outstanding continuation, including a
    // page requested before a successful role change or offboarding.
    const generation = ++rosterGeneration.current.value;
    memberPages.current.clear();
    setMemberCursor(undefined);
    setMoreMembersError(null);
    setMoreMembersBusy(false);
    setOverviewLoading(true);
    setOverviewError(null);
    try {
      const [roleCatalog, page, provider] = await Promise.all([
        api.accessRoles(),
        api.members({ includeOffboarded: true, limit: 50 }),
        // The list below says why it cannot be read; the count then shows member records alone.
        Promise.resolve()
          .then(() => listSSOPeople({ limit: 50 }))
          .catch(() => null),
      ]);
      if (generation !== rosterGeneration.current.value) return;
      if (!validMemberPage(page.items, rosterTenant, [], page.next_cursor, memberPages.current)) throw new Error("Invalid member page");
      if (page.next_cursor) memberPages.current.add(page.next_cursor);
      setRoles(roleCatalog);
      setMembers(page.items);
      setProviderPeople({
        count: provider?.items?.filter((person) => !person.access_removed).length ?? 0,
        more: Boolean(provider?.next_cursor),
      });
      setMemberCursor(page.next_cursor);
    } catch (err) {
      if (generation !== rosterGeneration.current.value) return;
      setMembers([]);
      setRoles(null);
      setOverviewError(accessProblemMessage(err, tRef.current("admin.access.loadFailed")));
    } finally {
      if (generation === rosterGeneration.current.value) setOverviewLoading(false);
    }
  }, [rosterTenant]);

  useEffect(() => {
    const generation = rosterGeneration.current;
    if (!privileged) void loadOverview();
    return () => {
      generation.value++;
    };
  }, [loadOverview, privileged]);

  async function loadMoreMembers() {
    if (!memberCursor || overviewLoading || moreMembersBusy || moreMembersError === "invalid") return;
    const generation = rosterGeneration.current.value;
    setMoreMembersBusy(true);
    setMoreMembersError(null);
    try {
      const page = await api.members({ includeOffboarded: true, limit: 50, cursor: memberCursor });
      if (generation !== rosterGeneration.current.value) return;
      if (!validMemberPage(page.items, rosterTenant, members, page.next_cursor, memberPages.current)) {
        setMoreMembersError("invalid");
        return;
      }
      if (page.next_cursor) memberPages.current.add(page.next_cursor);
      setMembers([...members, ...page.items]);
      setMemberCursor(page.next_cursor);
    } catch {
      if (generation === rosterGeneration.current.value) setMoreMembersError("transport");
    } finally {
      if (generation === rosterGeneration.current.value) setMoreMembersBusy(false);
    }
  }

  async function refreshAccess() {
    const request = ++membershipRequest.current;
    setCheckingMembership(true);
    const overview = loadOverview();
    try {
      const current = await api.me();
      if (request !== membershipRequest.current) return;
      const sameCaller = user && current.tenant_id === user.tenant_id && current.subject === user.subject;
      setMembershipCheck({
        scope: membershipScope,
        permissions: sameCaller ? (current.permissions ?? []) : null,
      });
      capabilities.refetch();
    } catch {
      if (request === membershipRequest.current) setMembershipCheck({ scope: membershipScope, permissions: null });
    } finally {
      await overview;
      if (request === membershipRequest.current) setCheckingMembership(false);
    }
  }

  async function deleteCustomRole(name: string) {
    setRoleNotice(null);
    setRoleError(null);
    try {
      await api.deleteTenantCustomRole(name);
      setRoleNotice(t("admin.access.customRoleDeleted", { name }));
      await loadOverview();
    } catch (err) {
      setRoleError(accessProblemMessage(err, t("admin.access.customRoleFailed")));
    }
  }

  async function loadSSODetails(force = false) {
    if (ssoLoading || (ssoLoaded && !force)) return;
    setSSOLoading(true);
    setSSOError(null);
    try {
      setOIDC(await api.oidcMappingStatus());
      setSSOLoaded(true);
    } catch (err) {
      setSSOError(accessProblemMessage(err, t("admin.access.ssoFailed")));
    } finally {
      setSSOLoading(false);
    }
  }

  async function loadSessionDetails(force = false) {
    if (sessionDetailsLoading || (sessionDetailsLoaded && !force)) return;
    setSessionDetailsLoading(true);
    setSessionDetailsError(null);
    setPAMUnavailable(null);
    if (privileged) {
      try {
        const page = await api.pamSessions({ limit: 20 });
        setPAMRows(page.items ?? []);
        setPAMCursor(page.next_cursor);
      } catch (err) {
        setPAMRows(null);
        setPAMUnavailable(disabledPAMBroker(err) ? "disabled" : "unavailable");
        setPAMCursor(undefined);
      }
    } else {
      try {
        const page = await api.apiTokens({ includeRevoked: true, limit: 50 });
        setTokens({ ...page, items: page.items ?? [] });
      } catch (err) {
        setTokens({ items: [] });
        setSessionDetailsError(accessProblemMessage(err, t("admin.access.sessionsFailed")));
      }
    }
    setSessionDetailsLoaded(true);
    setSessionDetailsLoading(false);
  }

  // The page of privileged access is its sessions: it reads them at once.
  useEffect(() => {
    if (privileged) void loadSessionDetails();
    // loadSessionDetails reads state that changes while it runs.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [privileged]);

  function loadSSOWhenOpened(event: SyntheticEvent<HTMLDetailsElement>) {
    setRosterShown(event.currentTarget.open);
    if (event.currentTarget.open) void loadSSODetails();
  }

  function loadSessionsWhenOpened(event: SyntheticEvent<HTMLDetailsElement>) {
    if (event.currentTarget.open) void loadSessionDetails();
  }

  async function loadMorePAMSessions() {
    if (!pamCursor) return;
    setPAMLoadingMore(true);
    setPAMUnavailable(null);
    try {
      const page = await api.pamSessions({ limit: 20, cursor: pamCursor });
      setPAMRows((current) => [...(current ?? []), ...(page.items ?? [])]);
      setPAMCursor(page.next_cursor);
    } catch {
      setPAMUnavailable("page");
    } finally {
      setPAMLoadingMore(false);
    }
  }

  async function onboardMember(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canSaveMember || busy) return;
    setBusy(true);
    setMemberFormError(null);
    setNotice(null);
    const subject = memberSubject.trim();
    try {
      const body = {
        edit_revision: editingMember?.edit_revision,
        display_name: memberDisplayName.trim(),
        email: memberEmail.trim(),
        roles: memberRoles,
        // A contact or role edit does not convert a local membership into a manual grant.
        source: editingMember?.source === "local" ? ("local" as const) : ("manual" as const),
        ...(memberReason.trim() ? { reason: memberReason.trim() } : {}),
      };
      await api.upsertMember(subject, body, memberKey.keyFor({ subject, body }));
      memberKey.finish();
      await loadOverview();
      setNotice(t(editingMember ? "admin.access.rolesSavedNotice" : "admin.access.addedNotice", { subject }));
      setMemberSubject("");
      setMemberDisplayName("");
      setMemberEmail("");
      setMemberReason("");
      setAddPersonOpen(false);
      setEditingMember(null);
    } catch (err) {
      setMemberFormError(isAccessDenied(err) ? t("admin.access.membershipDenied") : accessProblemMessage(err, t("admin.access.changeFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function mintToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setTokenFormError(null);
    setNotice(null);
    setRevealedToken(null);
    try {
      const tokenRequest = forAssistant
        ? { subject: assistantName.trim(), scopes: csvList(tokenScopes), assistant: true, owner_id: assistantOwner || undefined }
        : { subject: tokenSubject.trim(), scopes: csvList(tokenScopes) };
      const created = await api.createAPIToken(tokenRequest, tokenKey.keyFor(tokenRequest));
      tokenKey.finish();
      setRevealedToken({ id: created.id, token: created.token });
      const tokenPage = await api.apiTokens({ includeRevoked: true, limit: 50 });
      setTokens({ ...tokenPage, items: tokenPage.items ?? [] });
      setNotice(t("admin.access.keyCreatedNotice", { subject: created.subject }));
    } catch (err) {
      setTokenFormError(keyProblemMessage(err, t("admin.access.createKeyFailed")));
    } finally {
      setBusy(false);
    }
  }

  // A key for an assistant starts with the read scopes; the person may take any away.
  function chooseAssistant(on: boolean) {
    setForAssistant(on);
    // Only what this person may give is filled in.
    const readable = offeredScopes.length > 0 ? assistantReadScopes.filter((scope) => giveableTypes.includes(scope)) : assistantReadScopes;
    setTokenScopes(on ? readable.join(", ") : "access:read");
    if (on) {
      api
        .owners()
        .then(setAssistantOwners)
        .catch(() => setAssistantOwners([]));
    }
  }

  async function offboardMember(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManageMembers || checkingMembership || !offboardConfirmed || !permittedToOffboard.some((member) => member.subject === offboardSubject)) return;
    setBusy(true);
    setOffboardFormError(null);
    setNotice(null);
    const subject = offboardSubject.trim();
    try {
      const offboardRequest = { reason: offboardReason.trim() };
      const result = await api.offboardMember(subject, offboardRequest, offboardKey.keyFor({ subject, offboardRequest }));
      offboardKey.finish();
      await loadOverview();
      if (sessionDetailsLoaded) await loadSessionDetails(true);
      const ended = t("admin.access.offboardedNotice", {
        subject: result.member.subject,
        count: result.revoked_token_count,
        sessions: result.ended.pam_sessions,
        certificates: result.ended.ssh_certificates,
        requests: result.ended.approval_requests,
        responders: result.ended.emergency_responders,
        projects: result.ended.secret_projects,
      });
      const canceled = result.ended.certificate_requests ?? [];
      const notes = [
        ended,
        canceled.length > 0 ? t("admin.access.offboardedRequests", { names: canceled.map((request) => request.subject).join(", ") }) : "",
        result.ended.ssh_reach ? sshReachMessage(result.ended.ssh_reach) : "",
      ];
      setNotice(notes.filter(Boolean).join(" "));
      setOffboardSubject("");
      setOffboardReason("");
      setOffboardConfirmed(false);
      setOffboardOpen(false);
    } catch (err) {
      setOffboardFormError(isAccessDenied(err) ? t("admin.access.membershipDenied") : accessProblemMessage(err, t("admin.access.changeFailed")));
    } finally {
      setBusy(false);
    }
  }

  function closeAddPersonDialog() {
    setAddPersonOpen(false);
    setEditingMember(null);
    setMemberFormError(null);
  }

  const providerSignIn = oidcAvailable || samlAvailable || ldapAvailable || kerberosAvailable || ntlmAvailable;
  const canInvite = Boolean(user?.can_invite_administrator);
  function startAddPerson() {
    if (!canInvite) openAddPersonDialog();
    else setAddPersonWay(providerSignIn ? "ask" : "invite");
  }

  function openAddPersonDialog() {
    setEditingMember(null);
    setMemberSubject("");
    setMemberDisplayName("");
    setMemberEmail("");
    // A new person never inherits a previous editor's roles or the first
    // catalog entry, which may be an administrator.
    setMemberFormError(null);
    setMemberRoles(assignableNames.has("operator") ? ["operator"] : []);
    setAddPersonOpen(true);
  }

  function openEditMemberDialog(member: Member, trigger: HTMLButtonElement) {
    editMemberTriggerRef.current = trigger;
    setEditingMember(member);
    setMemberSubject(member.subject);
    setMemberDisplayName(member.display_name ?? "");
    setMemberEmail(member.email ?? "");
    setMemberRoles(member.roles ?? []);
    setMemberFormError(null);
    setAddPersonOpen(true);
  }

  function closeAccessKeyDialog() {
    setAccessKeyOpen(false);
    setTokenFormError(null);
    setRevealedToken(null);
    setKeySaveCheck(false);
  }

  // The key is shown once, so closing its window asks first.
  function requestAccessKeyClose() {
    if (revealedToken) setKeySaveCheck(true);
    else closeAccessKeyDialog();
  }

  function closeOffboardDialog() {
    setOffboardOpen(false);
    setOffboardSubject("");
    setOffboardReason("");
    setOffboardFormError(null);
    setOffboardConfirmed(false);
  }

  // A response can arrive after Escape and even after another form opens.
  // Retain the existence of a grant, but never send its credential to a different dialog.
  const pamDialogEpoch = useRef(0);
  function closePAMDialog() {
    pamDialogEpoch.current++;
    void queryClient.invalidateQueries({ queryKey: OWN_REQUESTS_KEY });
    setPAMBusy(false);
    setPAMFormOpen(false);
    setPAMFormError(null);
    setPAMReauth(null);
    setPAMRequestID("");
    setPAMExact(null);
    setPAMPending(null);
    setPAMCreated(null);
    setPAMBrowser(false);
    setPAMCopied(false);
  }

  function recordPAMActivation(created: PAMSession, epoch: number) {
    const summary = sessionSummary(created);
    setPAMRows((current) => [summary, ...(current ?? []).filter((item) => item.id !== summary.id)]);
    if (epoch === pamDialogEpoch.current) return true;
    setNotice(t("admin.access.grantAfterClose", { id: summary.id }));
    return false;
  }

  async function requestPrivilegedSession(form: PAMSessionFormState) {
    const epoch = pamDialogEpoch.current;
    let sentRequestID = "";
    setPAMBusy(true);
    setPAMFormError(null);
    try {
      setPAMReauth(null);
      const ttl = Number(form.ttl_seconds);
      const requestID = pamRequestID || crypto.randomUUID();
      setPAMRequestID(requestID);
      const input: PAMSessionRequest = pamExact ?? {
        request_id: requestID,
        method: form.personal ? "browser_session" : form.method,
        payload_base64: form.personal ? "" : form.payload_base64,
        role: form.role,
        target_id: form.target_id,
        target_type: form.target_type,
        ...(form.reason ? { reason: form.reason } : {}),
        ...(form.ttl_seconds ? { ttl_seconds: ttl } : {}),
        ...(form.target_type === "ssh" && form.ssh_principal ? { ssh_principal: form.ssh_principal } : {}),
        ...(form.target_type === "ssh" && !form.browser && form.ssh_public_key ? { ssh_public_key: form.ssh_public_key } : {}),
      };
      if (!pamExact) setPAMBrowser(form.browser && PAM_BROWSER_TYPES.has(form.target_type));
      setPAMExact(input);
      sentRequestID = input.request_id;
      const pending = await api.requestPAMSession(input, `pam-request-${requestID}`);
      void queryClient.invalidateQueries({ queryKey: OWN_REQUESTS_KEY });
      if (epoch === pamDialogEpoch.current) setPAMPending(pending);
    } catch (err) {
      if (epoch !== pamDialogEpoch.current) return;
      if (err instanceof ReauthenticationRequiredError) {
        setPAMReauth(err.maxAgeSeconds);
      } else if (answerLost(err)) {
        await recoverLostRequest(sentRequestID, err, epoch);
      } else {
        setPAMFormError(accessProblemMessage(err, t("admin.access.sessionOpenFailed")));
      }
    } finally {
      if (epoch === pamDialogEpoch.current) setPAMBusy(false);
    }
  }

  // A request the server recorded can still look failed to the browser: the
  // answer was lost or the server was slow. Before offering a retry, ask the
  // server whether the request exists, and continue with it if it does.
  async function recoverLostRequest(requestID: string, cause: unknown, epoch: number) {
    try {
      const page = await api.pamOwnRequests({ limit: 20 });
      const found = page.items.find((item) => item.request_id === requestID && item.status !== "superseded" && item.status !== "withdrawn");
      if (found) {
        setPAMPending(approvalFromOwnRequest(found, user?.subject ?? ""));
        setPAMFormError(null);
        void queryClient.invalidateQueries({ queryKey: OWN_REQUESTS_KEY });
        return;
      }
      setPAMFormError(accessProblemMessage(cause, t("admin.access.sessionOpenFailed")));
    } catch {
      if (epoch === pamDialogEpoch.current) setPAMFormError(t("admin.access.myRequests.lookupFailed"));
    }
  }

  // An approved request is activated from the list of one's own requests.
  // The dialog continues the same path: the exact request, its approval and,
  // where the server asks for one, a fresh sign-in.
  function resumeOwnRequest(row: PAMOwnRequest, activation: OwnRequestActivation) {
    const exact: PAMSessionRequest = {
      request_id: row.request_id,
      method: "browser_session",
      payload_base64: "",
      role: row.role,
      target_id: row.target_id,
      target_type: row.target_type as PAMSessionRequest["target_type"],
      ...(row.reason ? { reason: row.reason } : {}),
      ...(row.ttl_seconds ? { ttl_seconds: row.ttl_seconds } : {}),
      ...(row.target_type === "ssh" && row.ssh_principal ? { ssh_principal: row.ssh_principal } : {}),
      ...(row.target_type === "ssh" && activation.sshPublicKey ? { ssh_public_key: activation.sshPublicKey } : {}),
    };
    pamDialogEpoch.current++;
    setPAMRequestID(row.request_id);
    setPAMExact(exact);
    setPAMBrowser(!!activation.browser);
    setPAMPending(approvalFromOwnRequest(row, user?.subject ?? ""));
    setPAMCreated(null);
    setPAMFormError(null);
    setPAMReauth(null);
    setPAMFormOpen(true);
  }

  // A258: a named responder opens a session at once, without review; every
  // approver is notified and the session needs a post-incident review.
  const emergencyKey = useRef(crypto.randomUUID());
  async function openEmergencySession(form: PAMSessionFormState) {
    if (!form.reason) {
      setPAMFormError(t("admin.access.emergency.reasonRequired"));
      return;
    }
    if (form.browser && PAM_BROWSER_TYPES.has(form.target_type)) {
      setPAMFormError(t("admin.access.emergency.noBrowser"));
      return;
    }
    const epoch = pamDialogEpoch.current;
    setPAMBusy(true);
    setPAMFormError(null);
    setPAMReauth(null);
    try {
      const created = await api.openPAMEmergencySession(
        {
          target_type: form.target_type,
          target_id: form.target_id,
          role: form.role,
          reason: form.reason,
          method: form.method,
          payload_base64: form.payload_base64,
          ...(form.ttl_seconds ? { ttl_seconds: Number(form.ttl_seconds) } : {}),
          ...(form.target_type === "ssh" && form.ssh_principal ? { ssh_principal: form.ssh_principal } : {}),
          ...(form.target_type === "ssh" && form.ssh_public_key ? { ssh_public_key: form.ssh_public_key } : {}),
        },
        emergencyKey.current,
      );
      emergencyKey.current = crypto.randomUUID();
      if (recordPAMActivation(created, epoch)) setPAMCreated(created);
    } catch (err) {
      if (epoch !== pamDialogEpoch.current) return;
      if (err instanceof ReauthenticationRequiredError) setPAMReauth(err.maxAgeSeconds);
      else setPAMFormError(accessProblemMessage(err, t("admin.access.sessionOpenFailed")));
    } finally {
      if (epoch === pamDialogEpoch.current) setPAMBusy(false);
    }
  }

  async function activatePrivilegedSession() {
    if (!pamPending || !pamExact) return;
    const epoch = pamDialogEpoch.current;
    setPAMBusy(true);
    setPAMFormError(null);
    setPAMReauth(null);
    try {
      const created = await api.openPAMSession(
        {
          ...pamExact,
          approval_request_id: pamPending.approval_request_id,
          intent_digest: pamPending.intent_digest,
          ...(pamBrowser ? { browser: true } : {}),
        },
        `pam-activate-${pamExact.request_id}`,
      );
      void queryClient.invalidateQueries({ queryKey: OWN_REQUESTS_KEY });
      if (!recordPAMActivation(created, epoch)) return;
      setPAMCreated(pamBrowser ? sessionSummary(created) : created);
      setPAMExact(null);
    } catch (err) {
      if (epoch !== pamDialogEpoch.current) return;
      if (err instanceof ReauthenticationRequiredError) setPAMReauth(err.maxAgeSeconds);
      else setPAMFormError(accessProblemMessage(err, t("admin.access.sessionOpenFailed")));
    } finally {
      if (epoch === pamDialogEpoch.current) setPAMBusy(false);
    }
  }

  async function copyPAMSessionID(id: string) {
    try {
      await navigator.clipboard.writeText(id);
      setPAMCopied(true);
    } catch {
      setPAMCopied(false);
    }
  }

  const privilegedContent = (
    <div ref={privilegedSection} className="grid gap-5">
      {sessionDetailsLoading ? <LoadingState>{t("admin.access.sessionsLoading")}</LoadingState> : null}
      {sessionDetailsLoaded ? (
        <>
          <section aria-labelledby="privileged-sessions-heading" className="grid gap-2">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 id="privileged-sessions-heading" tabIndex={-1} className="text-body font-semibold">
                {t("admin.access.privilegedSessions")}
              </h3>
              {pamRows && canRequestSession ? (
                <Button ref={pamTriggerRef} type="button" size="sm" variant="outline" onClick={() => setPAMFormOpen(true)}>
                  <KeyRound className="h-4 w-4" aria-hidden="true" />
                  {t("admin.access.openSession")}
                </Button>
              ) : null}
            </div>
            {pamRows && !canRequestSession ? <p className="text-sm text-muted-foreground">{t("admin.access.pamReadOnly")}</p> : null}
            {pamRows?.length ? (
              <DataGrid
                ariaLabel={t("admin.access.privilegedSessions")}
                rows={pamRows}
                columns={pamColumns}
                getRowId={(session) => session.id}
                onRowOpen={(session) => setPAMDetail(session)}
                rowActionLabel={() => t("admin.access.details")}
                pagination={
                  pamCursor ? (
                    <Button type="button" size="sm" variant="outline" disabled={pamLoadingMore} onClick={() => void loadMorePAMSessions()}>
                      {pamLoadingMore ? translateNow("source.loading.more.sessions.25d47273c8") : translateNow("source.load.more.sessions.e04b242241")}
                    </Button>
                  ) : undefined
                }
              />
            ) : null}
            {pamRows && pamRows.length === 0 ? <UnavailableState title={t("admin.access.noSessions")} /> : null}
            {pamUnavailable ? (
              <UnavailableState title={t("admin.access.pamUnavailableTitle")}>
                {pamUnavailable === "disabled" ? (
                  <div className="grid gap-2 text-left">
                    <p>{t("admin.access.pamUnavailableBody")}</p>
                    <p>{t("admin.access.pamSetup")}</p>
                    <pre className="whitespace-pre-wrap break-words rounded-control bg-muted p-2 text-xs">
                      <code>{JSON.stringify({ pam: { enabled: true, allow_empty_targets: true, required_approvals: 2 } }, null, 2)}</code>
                    </pre>
                    <p>{t("admin.access.pamValidate")}</p>
                    <pre className="whitespace-pre-wrap break-words rounded-control bg-muted p-2 text-xs">
                      <code>{"TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config"}</code>
                    </pre>
                    <p>{t("admin.access.pamRestart")}</p>
                  </div>
                ) : (
                  <p>{t(pamUnavailable === "page" ? "admin.access.pamPageError" : "admin.access.pamReadFailure")}</p>
                )}
                {pamUnavailable !== "page" ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="mt-2"
                    disabled={sessionDetailsLoading}
                    onClick={() => void loadSessionDetails(true)}
                  >
                    {t("admin.access.pamReload")}
                  </Button>
                ) : null}
              </UnavailableState>
            ) : null}
          </section>
          {pamRows && canRequestSession ? <PAMOwnRequestsPanel onActivate={resumeOwnRequest} /> : null}
          {pamRows ? (
            <>
              {/* CR-001: a rule approves in reviewers' place, so changing one needs access:approve as well as access:write. */}
              <PAMAutoApprovalPanel
                canManage={
                  !!user?.permissions?.includes("*") || (!!user?.permissions?.includes("access:write") && !!user?.permissions?.includes("access:approve"))
                }
              />
              <PAMTemplatesPanel canManage={!!user?.permissions?.some((permission) => permission === "*" || permission === "access:targets.write")} />
              <PAMFoldersPanel canManage={!!user?.permissions?.some((permission) => permission === "*" || permission === "access:targets.write")} />
              <PAMGatewayPoolsPanel canManage={!!user?.permissions?.some((permission) => permission === "*" || permission === "access:targets.write")} />
              <PAMTargetsPanel
                canManage={!!user?.permissions?.some((permission) => permission === "*" || permission === "access:targets.write")}
                canReadProviders={providerAccess === "available"}
                canReadOwners={hasPermission(user, "owners:read")}
                canAssignOwner={hasPermission(user, "owners:write")}
              />
            </>
          ) : null}
          {pamRows ? (
            <PAMDiscoveryPanel
              providerAccess={providerAccess}
              canManage={!!user?.permissions?.some((permission) => permission === "*" || permission === "access:targets.write")}
            />
          ) : null}
          {pamRows ? (
            <PAMCheckoutPanel
              subject={user?.subject ?? ""}
              canRequest={canRequestSession}
              canCheckInAny={!!user?.permissions?.some((permission) => permission === "*" || permission === "access:write")}
            />
          ) : null}
          {pamRows ? (
            <PAMEmergencyRespondersPanel
              canManage={
                !!user?.permissions?.includes("*") ||
                ["access:write", "access:approve", "access:targets.write"].every((permission) => user?.permissions?.includes(permission))
              }
            />
          ) : null}
          {pamRows ? (
            <PAMBreakGlassPanel
              subject={user?.subject ?? ""}
              canRelease={canRequestSession}
              canReview={!!user?.permissions?.some((permission) => permission === "*" || permission === "access:approve")}
            />
          ) : null}
          {pamRows ? <PAMSignInsPanel /> : null}
          {pamRows ? (
            <PAMAccountFlagsPanel canAct={!!user?.permissions?.some((permission) => permission === "*" || permission === "access:targets.write")} />
          ) : null}
          {pamRows && user?.permissions?.some((permission) => permission === "*" || permission === "recordings:read") ? (
            <PaidPanel place="access.recordingSearch" props={{}} />
          ) : null}
        </>
      ) : null}
    </div>
  );

  const peopleContent = (
    <>
      <section aria-labelledby="access-overview-heading" className="ui-panel grid gap-4 p-comfortable">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-3xl">
            <Eyebrow as="p">{t("admin.access.overviewLabel")}</Eyebrow>
            <h2 id="access-overview-heading" className="mt-1 text-title font-semibold">
              {t("admin.access.overviewTitle")}
            </h2>
            <p className="mt-2 text-sm text-muted-foreground">
              {t(
                membershipPermissions === null
                  ? "admin.access.membershipUnknown"
                  : canManageMembers
                    ? "admin.access.overviewBody"
                    : "admin.access.membershipReadOnly",
              )}
            </p>
          </div>
          {canManageMembers ? (
            <Button ref={addPersonTriggerRef} type="button" onClick={startAddPerson} disabled={checkingMembership}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              {t("admin.access.addPerson")}
            </Button>
          ) : null}
        </div>

        {overviewLoading ? <LoadingState>{t("admin.access.loadingOverview")}</LoadingState> : null}
        {overviewError ? (
          <ErrorState title={t("admin.access.loadFailed")}>
            <ProblemDetail message={overviewError} fallback={t("admin.access.loadFailed")} />
            <Button type="button" size="sm" variant="outline" className="mt-2" onClick={() => void loadOverview()}>
              {t("admin.access.retry")}
            </Button>
          </ErrorState>
        ) : null}
        {!overviewLoading && !overviewError ? (
          <dl className="grid gap-3 sm:grid-cols-3">
            <OverviewFact
              icon={<Users className="h-4 w-4" aria-hidden="true" />}
              label={t(memberCursor || providerPeople.more ? "admin.access.loadedPeople" : "admin.access.people")}
              value={<Num>{members.length + providerPeople.count}</Num>}
              detail={
                providerPeople.count > 0
                  ? t("admin.access.peopleSources", { members: activeMembers.length, provider: providerPeople.count })
                  : t("admin.access.activePeople", { count: activeMembers.length })
              }
            />
            <OverviewFact
              icon={<ShieldCheck className="h-4 w-4" aria-hidden="true" />}
              label={t("admin.access.roles")}
              value={<Num>{roleRows.length}</Num>}
              detail={
                roleRows
                  .slice(0, 3)
                  .map((role) => role.name)
                  .join(", ") || "—"
              }
            />
            <OverviewFact
              icon={<KeyRound className="h-4 w-4" aria-hidden="true" />}
              label={t("admin.access.tenantBoundary")}
              value={t("admin.access.currentTenantOnly")}
              detail={t("admin.access.boundaryTechnical")}
            />
          </dl>
        ) : null}
        {!overviewLoading && !overviewError && members.length + providerPeople.count === 0 ? <UnavailableState title={t("admin.access.noPeople")} /> : null}
        {notice ? (
          <p role="status" className="rounded-control border border-status-success/30 bg-status-success/10 px-3 py-2 text-sm text-status-success">
            {notice}
          </p>
        ) : null}
        <div>
          <Button type="button" size="sm" variant="ghost" onClick={() => void refreshAccess()} disabled={overviewLoading || checkingMembership}>
            <RefreshCw className={`h-4 w-4 ${overviewLoading ? "animate-spin" : ""}`} aria-hidden="true" />
            {t("admin.access.refresh")}
          </Button>
        </div>
      </section>

      <div className="grid gap-3">
        <AccessDisclosure
          title={t("admin.access.ssoSummary")}
          description={t(canManageMembers ? "admin.access.ssoBody" : "admin.access.ssoReadOnly")}
          onToggle={loadSSOWhenOpened}
        >
          {user?.subject ? (
            <div className="rounded-control border border-border bg-background p-3 text-sm">
              <p className="font-medium">{t("admin.access.exactSignInSubject")}</p>
              <code className="mt-1 block break-all text-xs">{user.subject}</code>
              <p className="mt-2 text-muted-foreground">{t("admin.access.scimSubjectBindingHint")}</p>
            </div>
          ) : null}
          {ssoLoading ? <LoadingState>{t("admin.access.ssoLoading")}</LoadingState> : null}
          {ssoError ? (
            <ErrorState title={t("admin.access.ssoFailed")}>
              <ProblemDetail message={ssoError} fallback={t("admin.access.ssoFailed")} />
              <Button type="button" size="sm" variant="outline" className="mt-2" onClick={() => void loadSSODetails(true)}>
                {t("admin.access.retry")}
              </Button>
            </ErrorState>
          ) : null}
          {oidc ? (
            <div className="grid gap-4">
              <dl className="grid gap-3 sm:grid-cols-3">
                <OverviewFact label={t("admin.access.ssoStatus")} value={oidc.enabled ? t("admin.access.enabled") : t("admin.access.disabled")} />
                <OverviewFact label={t("admin.access.tenantClaim")} value={oidc.tenant_claim || t("admin.access.notConfigured")} />
                <OverviewFact label={t("admin.access.groupsClaim")} value={oidc.groups_claim || t("admin.access.notConfigured")} />
              </dl>
              <section aria-labelledby="sso-mappings-heading" className="grid gap-2">
                <h3 id="sso-mappings-heading" className="text-body font-semibold">
                  {t("admin.access.groupMappings")}
                </h3>
                {oidc.tenant_mappings?.length ? (
                  <ul className="grid gap-2 sm:grid-cols-2">
                    {oidc.tenant_mappings.map((mapping, index) => (
                      <li
                        key={`${mapping.tenant_id}-${mapping.group ?? mapping.subject ?? mapping.claim ?? index}`}
                        className="rounded-control border border-border bg-background p-3 text-sm"
                      >
                        <p className="font-medium">{mapping.group || mapping.subject || mapping.claim}</p>
                        <p className="mt-1 text-muted-foreground">
                          {(mapping.roles ?? []).join(", ") || "—"} · <span className="font-mono text-xs">{mapping.tenant_id}</span>
                        </p>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <UnavailableState title={t("admin.access.noGroupMappings")} />
                )}
              </section>
            </div>
          ) : null}

          {rosterShown ? <TenantSignInPanel roles={roleRows.map((role) => role.name)} /> : null}
          {rosterShown ? <SignInChecksPanel canManage={hasPermission(user, "access:write")} formatPolicy={formatPolicy} /> : null}

          <section aria-labelledby="role-catalog-heading" className="grid gap-2">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 id="role-catalog-heading" className="text-body font-semibold">
                {t("admin.access.roleCatalog")}
              </h3>
              {canWriteAccess ? (
                <Button
                  ref={customRoleTriggerRef}
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setRoleNotice(null);
                    setRoleError(null);
                    setEditingRole(undefined);
                    setCustomRoleOpen(true);
                  }}
                >
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  {t("admin.access.defineCustomRole")}
                </Button>
              ) : null}
            </div>
            {roleNotice ? (
              <p role="status" className="text-sm">
                {roleNotice}
              </p>
            ) : null}
            {roleError ? (
              <p role="alert" className="text-sm text-destructive">
                {roleError}
              </p>
            ) : null}
            {/* A named horizontal overflow region needs a keyboard entry point; axe enforces this behavior. */}
            <div
              role="region"
              aria-label={t("admin.access.rolePermissionsRegion")}
              tabIndex={0}
              className="max-w-full overflow-x-auto rounded-panel border border-border focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring"
            >
              <table className="ui-table min-w-176">
                <thead>
                  <tr>
                    <th scope="col">{translateNow("source.role.14736a2eb9")}</th>
                    <th scope="col">{t("admin.access.exactPermissions")}</th>
                    <th scope="col">
                      <span className="sr-only">{t("admin.access.roleActions")}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {roleRows.map((role) => (
                    <tr key={role.name} className="align-top">
                      <td className="font-medium">
                        {role.name}
                        {role.custom ? (
                          <>
                            {" "}
                            <StatusBadge value="custom" label={t("admin.access.customRole")} tone="neutral" />
                            {role.description ? <p className="mt-1 text-xs font-normal text-muted-foreground">{role.description}</p> : null}
                          </>
                        ) : null}
                      </td>
                      <td>
                        <ul className="flex max-w-4xl flex-wrap gap-1.5">
                          {role.permissions.map((permission) => (
                            <li key={permission}>
                              <code className="rounded-sm bg-muted px-1.5 py-0.5 text-xs">{permission}</code>
                            </li>
                          ))}
                        </ul>
                      </td>
                      <td>
                        {role.custom && canWriteAccess ? (
                          <div className="grid justify-items-start gap-1">
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              onClick={() => {
                                setRoleNotice(null);
                                setRoleError(null);
                                setEditingRole(role);
                                setCustomRoleOpen(true);
                              }}
                            >
                              {t("admin.access.changeCustomRole", { name: role.name })}
                            </Button>
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              disabled={(role.holders ?? 0) > 0}
                              aria-describedby={(role.holders ?? 0) > 0 ? `role-held-${role.name}` : undefined}
                              onClick={() => void deleteCustomRole(role.name)}
                            >
                              {t("admin.access.deleteCustomRole", { name: role.name })}
                            </Button>
                            {(role.holders ?? 0) > 0 ? (
                              <p id={`role-held-${role.name}`} className="max-w-56 text-caption text-muted-foreground">
                                {t("admin.access.deleteHeld", { count: String(role.holders) })}
                              </p>
                            ) : null}
                          </div>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section aria-labelledby="member-roster-heading" className="grid gap-2">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 id="member-roster-heading" className="text-body font-semibold">
                {t("admin.access.memberRoster")}
              </h3>
              {canManageMembers ? (
                <Button
                  ref={offboardTriggerRef}
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => setOffboardOpen(true)}
                  disabled={checkingMembership || permittedToOffboard.length === 0}
                >
                  <UserMinus className="h-4 w-4" aria-hidden="true" />
                  {t("admin.access.offboardPerson")}
                </Button>
              ) : null}
            </div>
            {rosterShown ? (
              <>
                <div className="flex flex-wrap items-end gap-2">
                  <label className="grid min-w-0 flex-1 gap-1 text-sm">
                    {t("admin.access.searchPeople")}
                    <Input type="search" value={memberSearch} onChange={(event) => setMemberSearch(event.target.value)} aria-describedby="member-search-help" />
                  </label>
                  {memberCursor && moreMembersError !== "invalid" ? (
                    <Button type="button" size="sm" variant="outline" onClick={() => void loadMoreMembers()} disabled={moreMembersBusy || overviewLoading}>
                      {t(moreMembersBusy ? "admin.access.loadingPeople" : "admin.access.morePeople")}
                    </Button>
                  ) : null}
                </div>
                <p id="member-search-help" className="text-sm text-muted-foreground">
                  {t("admin.access.searchPeopleHint")} {memberCursor ? t("admin.access.peopleLimited") : null}
                </p>
                {moreMembersError ? (
                  <p className="text-sm text-status-danger" role="alert">
                    {t(moreMembersError === "invalid" ? "admin.access.rosterUnverified" : "admin.access.moreFailed")}
                  </p>
                ) : null}
                {memberSearch.trim() && !visibleMembers.length && !moreMembersError && !overviewLoading && !overviewError ? (
                  <p role="status" className="text-sm">
                    {t(memberCursor ? "admin.access.noneLoaded" : "admin.access.noResults")}
                  </p>
                ) : null}
              </>
            ) : null}
            {/* A named horizontal overflow region needs a keyboard entry point; axe enforces this behavior. */}
            <div
              role="region"
              aria-label={t("admin.access.memberRosterRegion")}
              tabIndex={0}
              className="max-w-full overflow-x-auto rounded-panel border border-border focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring"
            >
              <table className="ui-table min-w-176">
                <thead>
                  <tr>
                    <th scope="col">{translateNow("source.subject.6897128384")}</th>
                    <th scope="col">{translateNow("source.roles.c253370554")}</th>
                    <th scope="col">{translateNow("source.status.920e413c7d")}</th>
                    <th scope="col">{translateNow("source.updated.3a5ecca188")}</th>
                    <th scope="col">{t("admin.access.lastSignIn")}</th>
                    <th scope="col">{t("admin.access.memberActions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleMembers.map((member) => (
                    <tr key={member.subject} className="align-top">
                      <td>
                        <span className="font-medium">{member.display_name || member.subject}</span>
                        {member.display_name ? <span className="mt-1 block break-all font-mono text-xs text-muted-foreground">{member.subject}</span> : null}
                        {member.email && member.email !== member.subject ? (
                          <span className="mt-1 block break-all text-xs text-muted-foreground">{member.email}</span>
                        ) : null}
                      </td>
                      <td className="font-mono text-xs">{(member.roles ?? []).join(", ") || "—"}</td>
                      <td>{member.status}</td>
                      <td>{formatOptionalDate(member.updated_at, formatPolicy)}</td>
                      <td>
                        {member.last_sign_in_at ? (
                          <>
                            {formatDateTime(member.last_sign_in_at, formatPolicy)}
                            {member.last_sign_in_network ? (
                              <span className="mt-1 block font-mono text-xs text-muted-foreground">
                                {t("admin.access.lastSignInFrom", { network: member.last_sign_in_network })}
                              </span>
                            ) : null}
                            {member.last_sign_in_seeded ? (
                              <span className="mt-1 block text-xs text-muted-foreground">{t("admin.access.lastSignInSeeded")}</span>
                            ) : null}
                          </>
                        ) : (
                          <span className="text-muted-foreground">{t("admin.access.lastSignInNone")}</span>
                        )}
                      </td>
                      <td>
                        {canManageMembers && member.status === "active" && member.source !== "scim" && holdsExistingRoles(member) ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            aria-label={t("admin.access.editRolesFor", { subject: member.subject })}
                            disabled={checkingMembership}
                            onClick={(event) => openEditMemberDialog(member, event.currentTarget)}
                          >
                            <Pencil className="h-4 w-4" aria-hidden="true" />
                            {t("admin.access.editRoles")}
                          </Button>
                        ) : member.source === "scim" ? (
                          <span className="text-xs text-muted-foreground">{t("admin.access.scimRolesAtIdP")}</span>
                        ) : null}
                        {member.subject === user?.subject && member.status === "active" && member.source !== "scim" ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={(event) => {
                              ownProfileTriggerRef.current = event.currentTarget;
                              setOwnProfileOpen(true);
                            }}
                          >
                            <Pencil className="h-4 w-4" aria-hidden="true" />
                            {t("admin.access.ownProfile.button")}
                          </Button>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <SSOPeoplePanel canManage={canWriteAccess} formatPolicy={formatPolicy} onChanged={() => void loadOverview()} />
          </section>
        </AccessDisclosure>

        <AccessDisclosure
          elementRef={sessionSection}
          title={t("admin.access.keysSummary")}
          description={t("admin.access.keysBody")}
          onToggle={loadSessionsWhenOpened}
        >
          {sessionDetailsLoading ? <LoadingState>{t("admin.access.sessionsLoading")}</LoadingState> : null}
          {sessionDetailsError ? (
            <ErrorState title={t("admin.access.sessionsFailed")}>
              <ProblemDetail message={sessionDetailsError} fallback={t("admin.access.sessionsFailed")} />
              <Button type="button" size="sm" variant="outline" className="mt-2" onClick={() => void loadSessionDetails(true)}>
                {t("admin.access.retry")}
              </Button>
            </ErrorState>
          ) : null}
          {sessionDetailsLoaded ? (
            <div className="grid gap-5">
              <section aria-labelledby="access-keys-heading" className="grid gap-2">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h3 id="access-keys-heading" className="text-body font-semibold">
                    {t("admin.access.accessKeys")}
                  </h3>
                  {canWriteAccess ? (
                    <Button ref={accessKeyTriggerRef} type="button" size="sm" variant="outline" onClick={() => setAccessKeyOpen(true)}>
                      <KeyRound className="h-4 w-4" aria-hidden="true" />
                      {t("admin.access.createAccessKey")}
                    </Button>
                  ) : null}
                </div>
                {tokens.items.length ? (
                  <AccessKeyLedger
                    key={JSON.stringify([user?.tenant_id, user?.subject])}
                    admin
                    page={tokens}
                    renderRegion={(table) => (
                      <div
                        role="region"
                        aria-label={t("admin.access.accessKeysRegion")}
                        tabIndex={0}
                        className="max-w-full overflow-x-auto rounded-panel border border-border focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        {table}
                      </div>
                    )}
                    canRevoke={canWriteAccess}
                    onRefresh={setTokens}
                    onAccepted={(id) => setRevealedToken((old) => (old?.id === id ? null : old))}
                  />
                ) : (
                  <UnavailableState title={t("admin.access.noAccessKeys")} />
                )}
              </section>
            </div>
          ) : null}
        </AccessDisclosure>

        <AccessDisclosure title={t("admin.access.certificationSummary")} description={t("admin.access.certificationBody")}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Link
              to="/policy"
              className="inline-flex min-h-10 items-center justify-center gap-2 rounded-control border border-border bg-background px-3 py-2 text-sm font-medium hover:bg-muted/60"
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              {t("admin.access.openAccessReviews")}
            </Link>
            <Link
              to="/audit"
              className="inline-flex min-h-10 items-center justify-center gap-2 rounded-control border border-border bg-background px-3 py-2 text-sm font-medium hover:bg-muted/60"
            >
              <History className="h-4 w-4" aria-hidden="true" />
              {t("admin.access.openChangeHistory")}
            </Link>
          </div>
        </AccessDisclosure>
      </div>
    </>
  );

  return (
    <section aria-labelledby="admin-access-heading" className="grid gap-4">
      <PageHeader
        titleId="admin-access-heading"
        title={t(privileged ? "nav.item.privilegedAccess" : "platform.tabs.access")}
        description={t(privileged ? "admin.privileged.description" : "admin.access.description")}
        technicalDetails={privileged ? undefined : t("admin.access.technical")}
        actions={<AdminHeaderActions />}
      />
      {linkedSessionError ? <ErrorState title={t("admin.access.linkedSessionUnavailable")}>{linkedSessionError}</ErrorState> : null}
      {privileged ? privilegedContent : peopleContent}

      {customRoleOpen ? (
        <CustomRoleDialog
          roles={roleRows}
          editing={editingRole}
          returnFocusRef={customRoleTriggerRef}
          onClose={() => setCustomRoleOpen(false)}
          onDefined={(role) => {
            setCustomRoleOpen(false);
            setRoleNotice(t("admin.access.customRoleDefined", { name: role.name }));
            void loadOverview();
          }}
        />
      ) : null}
      {addPersonWay === "ask" ? (
        <Dialog
          open
          onClose={() => setAddPersonWay(null)}
          titleId="add-person-way-heading"
          returnFocusRef={addPersonTriggerRef}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 id="add-person-way-heading" className="text-title font-semibold">
              {t("admin.access.addPerson")}
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">{t("admin.access.wayQuestion")}</p>
          </header>
          <div className="grid gap-3 p-5">
            <Button type="button" variant="outline" className="h-auto justify-start whitespace-normal py-3 text-left" onClick={() => setAddPersonWay("invite")}>
              <span className="grid gap-1">
                <span className="font-medium">{t("admin.access.wayInvite")}</span>
                <span className="text-xs font-normal text-muted-foreground">{t("admin.access.wayInviteHelp")}</span>
              </span>
            </Button>
            <Button
              type="button"
              variant="outline"
              className="h-auto justify-start whitespace-normal py-3 text-left"
              onClick={() => {
                setAddPersonWay(null);
                openAddPersonDialog();
              }}
            >
              <span className="grid gap-1">
                <span className="font-medium">{t("admin.access.wayProvider")}</span>
                <span className="text-xs font-normal text-muted-foreground">{t("admin.access.wayProviderHelp")}</span>
              </span>
            </Button>
          </div>
        </Dialog>
      ) : null}
      {addPersonWay === "invite" ? (
        <Dialog
          open
          onClose={() => {
            if (!inviteShown) setAddPersonWay(null);
          }}
          closeOnBackdropClick={false}
          titleId="invite-person-heading"
          returnFocusRef={addPersonTriggerRef}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 id="invite-person-heading" className="text-title font-semibold">
              {t("admin.access.addPerson")}
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">{t("admin.access.wayInviteHelp")}</p>
          </header>
          <div className="p-5">
            <AdministratorInvitation
              open
              onIssued={() => setInviteShown(true)}
              onClose={() => {
                setInviteShown(false);
                setAddPersonWay(null);
              }}
            />
          </div>
        </Dialog>
      ) : null}
      {canManageMembers && addPersonOpen ? (
        <Dialog
          open
          onClose={closeAddPersonDialog}
          titleId="add-person-heading"
          descriptionId="add-person-description"
          returnFocusRef={editingMember ? editMemberTriggerRef : addPersonTriggerRef}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 id="add-person-heading" className="text-title font-semibold">
              {t(editingMember ? "admin.access.editRolesTitle" : "admin.access.addPerson")}
            </h2>
            <p id="add-person-description" className="mt-1 text-sm text-muted-foreground">
              {t(editingMember ? "admin.access.editRolesDescription" : "admin.access.addPersonDescription")}
            </p>
          </header>
          <form onSubmit={(event) => void onboardMember(event)} className="grid gap-3 p-5">
            {memberFormError ? (
              <ErrorState title={t("admin.access.changeFailed")}>
                <ProblemDetail message={memberFormError} fallback={t("admin.access.changeFailed")} />
              </ErrorState>
            ) : null}
            <FormField label={translateNow("source.subject.6897128384")}>
              <Input value={memberSubject} onChange={(event) => setMemberSubject(event.target.value)} disabled={!!editingMember} required />
            </FormField>
            <FormField label={translateNow("source.display.name.2b7f6a84de")}>
              <Input value={memberDisplayName} onChange={(event) => setMemberDisplayName(event.target.value)} />
            </FormField>
            <FormField label={translateNow("source.email.969ccbd3cf")}>
              <Input type="email" value={memberEmail} onChange={(event) => setMemberEmail(event.target.value)} />
            </FormField>
            <FormField label={t("governance.role.reason")}>
              <Input value={memberReason} onChange={(event) => setMemberReason(event.target.value)} />
            </FormField>
            <fieldset className="grid gap-2 rounded-control border border-border p-3">
              <legend className="px-1 text-sm font-medium text-foreground">{translateNow("source.roles.c253370554")}</legend>
              <p className="text-xs text-foreground">{t("admin.access.rolesHint")}</p>
              {memberBlocked ? (
                <p role="status" className="text-sm">
                  {t("admin.access.targetBlocked")}
                </p>
              ) : null}
              {assignableRoles.length ? (
                <div className="grid gap-2 sm:grid-cols-2">
                  {assignableRoles.map((role) => (
                    <label key={role.name} className="flex items-center gap-2 rounded-control border border-border bg-background px-3 py-2 text-sm">
                      <Checkbox
                        checked={memberRoles.includes(role.name)}
                        onChange={(event) =>
                          setMemberRoles((current) => (event.target.checked ? [...current, role.name] : current.filter((candidate) => candidate !== role.name)))
                        }
                      />
                      <span>{role.name}</span>
                    </label>
                  ))}
                </div>
              ) : (
                <p role="status" className="text-sm text-muted-foreground">
                  {t("admin.access.noRolesAvailable")}
                </p>
              )}
            </fieldset>
            {editingMember ? (
              <MemberRoleSummary catalog={roleRows} subject={editingMember.subject} before={editingMember.roles ?? []} after={memberRoles} />
            ) : null}
            {editingMember ? (
              <section
                aria-label={t("admin.access.memberKeysHeading", { subject: editingMember.subject })}
                className="grid gap-2 rounded-control border border-border p-3"
              >
                <h3 className="text-sm font-medium">{t("admin.access.memberKeysHeading", { subject: editingMember.subject })}</h3>
                <p className="text-xs text-muted-foreground">{t("admin.access.memberKeysRoleNote")}</p>
                {memberTokensError ? (
                  <p role="alert" className="text-sm text-destructive">
                    {memberTokensError}
                  </p>
                ) : null}
                {memberTokensLoading && memberTokens.length === 0 ? (
                  <p role="status" className="text-sm">
                    {t("admin.access.memberKeysLoading")}
                  </p>
                ) : null}
                {!memberTokensLoading && !memberTokensError && memberTokens.length === 0 ? (
                  <p className="text-sm text-muted-foreground">{t("admin.access.memberKeysEmpty")}</p>
                ) : null}
                {memberTokens.length > 0 ? (
                  <ul className="grid gap-2 text-xs">
                    {memberTokens.map((token) => (
                      <li key={token.id} className="break-all rounded-control border border-border p-2">
                        <span className="font-mono">{token.id}</span>
                        <span className="block">{token.scopes.join(", ")}</span>
                        <KeyStanding effective={token.effective_scopes} rests={token.rests_because} />
                        <span className="block">
                          {t("admin.access.expires")}: {formatOptionalDate(token.expires_at, formatPolicy)}
                        </span>
                      </li>
                    ))}
                  </ul>
                ) : null}
                {memberTokensCursor ? (
                  <Button type="button" variant="outline" size="sm" disabled={memberTokensLoading} onClick={() => void loadMoreMemberTokens()}>
                    {t("admin.access.memberKeysNext")}
                  </Button>
                ) : null}
              </section>
            ) : null}
            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="ghost" onClick={closeAddPersonDialog}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
              <Button type="submit" disabled={busy || !canSaveMember}>
                {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Plus className="h-4 w-4" aria-hidden="true" />}
                {t(editingMember ? "admin.access.saveRoles" : "admin.access.addPerson")}
              </Button>
            </div>
          </form>
        </Dialog>
      ) : null}

      {accessKeyOpen && canWriteAccess ? (
        <Dialog
          open
          onClose={requestAccessKeyClose}
          titleId="create-key-heading"
          descriptionId="create-key-description"
          returnFocusRef={accessKeyTriggerRef}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 id="create-key-heading" className="text-title font-semibold">
              {t("admin.access.createAccessKey")}
            </h2>
            <p id="create-key-description" className="mt-1 text-sm text-muted-foreground">
              {t("admin.access.createKeyDescription")}
            </p>
          </header>
          {revealedToken ? (
            <div className="grid gap-3 p-5">
              <p role="status" className="font-medium">
                {t("admin.access.revealOnce")}
              </p>
              <p className="text-sm">
                {t("admin.access.keyId")} <code className="break-all">{revealedToken.id}</code>
              </p>
              <SecretValue value={revealedToken.token} label={t("admin.access.createAccessKey")} />
              {keySaveCheck ? (
                <div role="alert" className="grid gap-2 rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2 text-sm">
                  <p className="font-medium">{t("admin.access.saveCheck.title")}</p>
                  <p>{t("admin.access.saveCheck.keyBody")}</p>
                  <div className="flex flex-wrap justify-end gap-2">
                    <Button type="button" size="sm" variant="outline" onClick={() => setKeySaveCheck(false)}>
                      {t("admin.access.saveCheck.back")}
                    </Button>
                    <Button type="button" size="sm" onClick={closeAccessKeyDialog}>
                      {t("admin.access.saveCheck.saved")}
                    </Button>
                  </div>
                </div>
              ) : null}
              <div className="flex justify-end">
                <Button type="button" variant="outline" onClick={requestAccessKeyClose}>
                  {translateNow("source.close.7d9eb7acb1")}
                </Button>
              </div>
            </div>
          ) : (
            <form onSubmit={(event) => void mintToken(event)} className="grid gap-3 p-5">
              {tokenFormError ? (
                <ErrorState title={t("admin.access.createKeyFailed")}>
                  <ProblemDetail message={tokenFormError} fallback={t("admin.access.createKeyFailed")} />
                </ErrorState>
              ) : null}
              <label className="flex items-start gap-2 text-sm">
                <Checkbox className="mt-0.5" checked={forAssistant} onChange={(event) => chooseAssistant(event.target.checked)} />
                <span>{t("admin.access.keyForAssistant")}</span>
              </label>
              {forAssistant ? (
                <>
                  <FormField label={t("admin.access.assistantName")} hint={t("admin.access.assistantKeyLimits")}>
                    <Input value={assistantName} onChange={(event) => setAssistantName(event.target.value)} required />
                  </FormField>
                  <FormField label={t("admin.access.assistantOwner")}>
                    <Select value={assistantOwner} onChange={(event) => setAssistantOwner(event.target.value)}>
                      <option value="">{t("admin.access.assistantOwnerSelf")}</option>
                      {assistantOwners.map((owner) => (
                        <option key={owner.id} value={owner.id}>
                          {owner.name}
                        </option>
                      ))}
                    </Select>
                  </FormField>
                </>
              ) : (
                <FormField label={translateNow("source.subject.6897128384")}>
                  <Input value={tokenSubject} readOnly required />
                </FormField>
              )}
              <FormField
                label={translateNow("source.scopes.0d5644ff52")}
                hint={`${t("admin.access.keyScopesSeparate")} ${
                  heldScopes?.includes("*")
                    ? t("admin.access.keyScopesAny")
                    : heldScopes
                      ? t("admin.access.keyScopesHeld", { scopes: heldScopes.join(", ") })
                      : ""
                }`.trim()}
              >
                <Input value={tokenScopes} onChange={(event) => setTokenScopes(event.target.value)} required />
              </FormField>
              {offeredScopes.length > 0 ? (
                <AccessScopePicker typed={csvList(tokenScopes)} onChange={(scopes) => setTokenScopes(scopes.join(", "))} giveable={giveableTypes} />
              ) : null}
              {unknownTyped.length > 0 ? (
                <p role="alert" className="text-sm text-destructive">
                  {t("admin.access.scopePicker.unknown", { scopes: unknownTyped.join(", ") })}
                </p>
              ) : null}
              {notHeldTyped.length > 0 ? (
                <p role="alert" className="text-sm text-destructive">
                  {t("admin.access.scopePicker.cannot", { scopes: notHeldTyped.join(", ") })}
                </p>
              ) : null}
              {forAssistant ? null : <p className="text-sm text-muted-foreground">{t("admin.access.keyForOthers")}</p>}
              <div className="flex justify-end gap-2 pt-2">
                <Button type="button" variant="ghost" onClick={closeAccessKeyDialog}>
                  {translateNow("source.cancel.19766ed6cc")}
                </Button>
                <Button type="submit" disabled={busy || !(forAssistant ? assistantName : tokenSubject).trim() || unknownTyped.length > 0}>
                  {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <KeyRound className="h-4 w-4" aria-hidden="true" />}
                  {t("admin.access.createAccessKey")}
                </Button>
              </div>
            </form>
          )}
        </Dialog>
      ) : null}

      {canManageMembers && offboardOpen ? (
        <Dialog
          open
          role="alertdialog"
          closeOnBackdropClick={false}
          onClose={closeOffboardDialog}
          titleId="offboard-person-heading"
          descriptionId="offboard-person-description"
          returnFocusRef={offboardTriggerRef}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 id="offboard-person-heading" className="text-title font-semibold">
              {t("admin.access.offboardTitle")}
            </h2>
            <p id="offboard-person-description" className="mt-1 text-sm text-muted-foreground">
              {t("admin.access.offboardDescription")}
            </p>
          </header>
          <form onSubmit={(event) => void offboardMember(event)} className="grid gap-3 p-5">
            {offboardFormError ? (
              <ErrorState title={t("admin.access.changeFailed")}>
                <ProblemDetail message={offboardFormError} fallback={t("admin.access.changeFailed")} />
              </ErrorState>
            ) : null}
            <FormField label={t("admin.access.person")}>
              <Select
                value={offboardSubject}
                onChange={(event) => {
                  setOffboardSubject(event.target.value);
                  setOffboardReason("");
                  setOffboardFormError(null);
                  setOffboardConfirmed(false);
                }}
                required
              >
                <option value="">{t("admin.access.person")}</option>
                {permittedToOffboard.map((member) => (
                  <option key={member.subject} value={member.subject}>
                    {member.display_name || member.email
                      ? t("admin.access.personChoice", { name: member.display_name || member.email || "", subject: member.subject })
                      : member.subject}
                  </option>
                ))}
              </Select>
            </FormField>
            {permittedToOffboard.length === 0 ? <UnavailableState title={t("admin.access.noEligiblePeople")} /> : null}
            <FormField label={translateNow("source.reason.f81ab834de")}>
              <Input value={offboardReason} onChange={(event) => setOffboardReason(event.target.value)} />
            </FormField>
            <label className="flex items-start gap-2 rounded-control border border-destructive/30 bg-destructive/10 p-3 text-sm">
              <Checkbox className="mt-0.5" checked={offboardConfirmed} onChange={(event) => setOffboardConfirmed(event.target.checked)} />
              <span>{t("admin.access.offboardConfirm")}</span>
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="ghost" onClick={closeOffboardDialog}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
              <Button type="submit" variant="destructive" disabled={busy || !offboardSubject || !offboardConfirmed}>
                {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <UserMinus className="h-4 w-4" aria-hidden="true" />}
                {t("admin.access.offboardPerson")}
              </Button>
            </div>
          </form>
        </Dialog>
      ) : null}

      {privileged ? null : <PersonalKeyRule />}

      {ownProfileOpen && ownMember ? (
        <OwnProfileDialog
          member={ownMember}
          returnFocusRef={ownProfileTriggerRef}
          onClose={() => setOwnProfileOpen(false)}
          onSaved={(saved) => {
            setOwnProfileOpen(false);
            setMembers((current) => current.map((item) => (item.subject === saved.subject ? { ...item, ...saved } : item)));
            setNotice(t("admin.access.ownProfile.saved"));
          }}
        />
      ) : null}

      {pamDetail ? (
        <PAMDetailDialog
          session={pamDetail}
          formatPolicy={formatPolicy}
          canRevoke={canWriteAccess || (canRequestSession && !!user?.subject && user.subject === pamDetail.requested_by)}
          onUpdate={updatePAMSession}
          onClose={closePAMDetail}
        />
      ) : null}
      {pamFormOpen && canRequestSession ? (
        <PAMFormDialog
          locked={pamExact !== null}
          busy={pamBusy}
          error={pamFormError}
          reauth={pamReauth}
          pending={pamPending}
          created={pamCreated}
          onSessionUpdate={updatePAMSession}
          canRead={hasPermission(user, "access:read")}
          browser={pamBrowser}
          copied={pamCopied}
          returnFocusRef={pamTriggerRef}
          onClose={closePAMDialog}
          onRequest={requestPrivilegedSession}
          onEmergency={canRequestSession ? openEmergencySession : undefined}
          onRetry={() => requestPrivilegedSession(defaultPAMSessionForm)}
          onActivate={activatePrivilegedSession}
          onCopy={copyPAMSessionID}
          formatPolicy={formatPolicy}
        />
      ) : null}
    </section>
  );
}

function AccessDisclosure({
  elementRef,
  title,
  description,
  children,
  onToggle,
}: {
  elementRef?: React.RefObject<HTMLDetailsElement | null>;
  title: string;
  description: string;
  children: ReactNode;
  onToggle?: (event: SyntheticEvent<HTMLDetailsElement>) => void;
}) {
  return (
    <details ref={elementRef} className="group rounded-panel border border-border bg-card" onToggle={onToggle}>
      <summary className="flex cursor-pointer list-none items-start justify-between gap-4 p-comfortable marker:hidden">
        <span>
          <span className="block text-body font-semibold">{title}</span>
          <span className="mt-1 block max-w-3xl text-sm text-muted-foreground">{description}</span>
        </span>
        <ChevronDown className="mt-1 h-4 w-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180" aria-hidden="true" />
      </summary>
      <div className="hidden gap-5 border-t border-border p-comfortable group-open:grid">{children}</div>
    </details>
  );
}

function OverviewFact({ icon, label, value, detail }: { icon?: ReactNode; label: ReactNode; value: ReactNode; detail?: ReactNode }) {
  return (
    <div className="min-w-0 rounded-control border border-border bg-background p-3">
      <dt className="flex items-center gap-2 text-caption font-semibold text-muted-foreground">
        {icon}
        {label}
      </dt>
      <dd className="mt-1 wrap-break-word text-body font-semibold">{value}</dd>
      {detail ? <dd className="mt-1 wrap-break-word text-xs text-muted-foreground">{detail}</dd> : null}
    </div>
  );
}

// The scopes of a read-only key for an assistant, as `trstctl-cli ai questions` lists them.
const assistantReadScopes = [
  "certs:read",
  "identities:read",
  "owners:read",
  "agents:read",
  "issuers:read",
  "lifecycle:read",
  "discovery:read",
  "notifications:read",
  "audit:read",
  "risk:read",
  "nhi:read",
  "graph:read",
  "secrets:read",
  "access:read",
  "connectors:read",
  "keys:read",
  "profiles:read",
];

function FormField({ label, hint, children }: { label: ReactNode; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="grid gap-1 text-sm">
      <span className="font-medium text-foreground">{label}</span>
      {children}
      {hint ? <span className="text-xs text-muted-foreground">{hint}</span> : null}
    </label>
  );
}

function ProblemDetail({ message, fallback }: { message: string; fallback: string }) {
  return message === fallback ? null : <p>{message}</p>;
}

// A278: a gateway session's recording, and what of it still waits for the
// object store (uploads are staged and stored in order; the recording seals
// once none wait).
function PAMRecordingRow({ sessionID }: { sessionID: string }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const canKeep = hasPermission(user, "recordings:export");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [holdError, setHoldError] = useState<string | null>(null);
  const recording = useApiQuery(["pam-recording", sessionID], () => api.pamRecording(sessionID), { retry: false, live: { intervalMs: 10_000 } });
  const rec = recording.data;
  if (!rec) return null;
  async function change(action: () => Promise<unknown>) {
    setBusy(true);
    setHoldError(null);
    try {
      await action();
      setReason("");
      recording.refetch();
    } catch (err) {
      setHoldError(accessProblemMessage(err, t("admin.access.recordingHoldFailed")));
    } finally {
      setBusy(false);
    }
  }
  return (
    <DetailRow term={t("admin.access.recording")}>
      {rec.status === "sealed" ? (
        rec.final_received ? (
          t("admin.access.recordingSealed", { chunks: rec.chunks })
        ) : (
          <span role="alert" aria-label={t("admin.access.recordingIncomplete", { chunks: rec.chunks })}>
            {t("admin.access.recordingIncomplete", { chunks: rec.chunks })}
          </span>
        )
      ) : rec.status === "deleted" ? (
        t("admin.access.recordingDeleted")
      ) : rec.pending_chunks > 0 ? (
        t("admin.access.recordingPending", { chunks: rec.chunks, pending: rec.pending_chunks })
      ) : (
        t("admin.access.recordingOpen", { chunks: rec.chunks })
      )}
      {rec.legal_hold ? <p>{t("admin.access.recordingHeld", { reason: rec.legal_hold_reason ?? "" })}</p> : null}
      {rec.status === "deleted" ? null : !canKeep ? (
        <p className="text-muted-foreground">{t("admin.access.recordingHoldNoRight")}</p>
      ) : rec.legal_hold ? (
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void change(() => releasePAMRecording(sessionID))}>
          {t("admin.access.recordingRelease")}
        </Button>
      ) : (
        <div className="mt-2 grid justify-items-start gap-1">
          <label htmlFor="pam-hold-reason" className="font-medium">
            {t("admin.access.recordingHoldReason")}
          </label>
          <Input id="pam-hold-reason" value={reason} maxLength={1000} onChange={(event) => setReason(event.target.value)} />
          <p className="text-caption text-muted-foreground">{t("admin.access.recordingHoldHelp")}</p>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={busy || !reason.trim()}
            aria-describedby={reason.trim() ? undefined : "pam-hold-why"}
            onClick={() => void change(() => holdPAMRecording(sessionID, reason.trim()))}
          >
            {t("admin.access.recordingHold")}
          </Button>
          {reason.trim() ? null : (
            <p id="pam-hold-why" className="text-caption text-muted-foreground">
              {t("admin.access.recordingHoldNeeds")}
            </p>
          )}
        </div>
      )}
      {holdError ? (
        <p role="alert" className="text-destructive">
          {holdError}
        </p>
      ) : null}
    </DetailRow>
  );
}

function PAMDetailDialog({
  session,
  formatPolicy,
  canRevoke,
  onUpdate,
  onClose,
}: {
  session: PAMSession;
  formatPolicy: FormatPolicy;
  canRevoke: boolean;
  onUpdate: (session: PAMSession) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { user } = useAuth();
  // A gateway session of somebody else ends with access:terminate, without the right to revoke.
  const canTerminate = !canRevoke && session.delivery === "gateway" && hasPermission(user, "access:terminate");
  const [revokeReason, setRevokeReason] = useState("");
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [mutated, setMutated] = useState<PAMSession | null>(null);
  const retryKeyRef = useRef<string | null>(null);
  const live = useApiQuery(["pam-session", session.id], () => api.pamSession(session.id), { retry: false, live: { intervalMs: 5_000 } });
  const waitingForMutationReadback = Boolean(
    mutated &&
    (!live.data || live.data.status === "active" || (mutated.revocation_requested_at && live.data.revocation_requested_at !== mutated.revocation_requested_at)),
  );
  const current = waitingForMutationReadback ? mutated! : (live.data ?? mutated ?? session);
  useEffect(() => {
    if (live.data && !waitingForMutationReadback) onUpdate(live.data);
  }, [live.data, waitingForMutationReadback, onUpdate]);
  async function revoke() {
    const reason = revokeReason.trim();
    if (!reason || reason.length > 1000 || revokeBusy) return;
    setRevokeBusy(true);
    setRevokeError(null);
    try {
      const key =
        current.status === "revocation_failed" ? (retryKeyRef.current ??= `pam-revoke-${current.id}-${crypto.randomUUID()}`) : `pam-revoke-${current.id}`;
      const next = canRevoke ? await api.revokePAMSession(current.id, reason, key) : await terminatePAMSession(current.id, reason, key);
      retryKeyRef.current = null;
      setMutated(next);
      onUpdate(next);
      live.refetch();
    } catch (err) {
      setRevokeError(accessProblemMessage(err, t("admin.access.revokeFailed")));
    } finally {
      setRevokeBusy(false);
    }
  }
  return (
    <Dialog
      open
      onClose={onClose}
      titleId="pam-session-detail-heading"
      descriptionId="pam-session-detail-description"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="border-b border-border px-5 py-4">
        <h2 id="pam-session-detail-heading" className="text-title font-semibold">
          {translateNow("source.privileged.session.value1.2958e09fb1", { value1: current.id })}
        </h2>
        <p id="pam-session-detail-description" className="mt-1 text-sm text-muted-foreground">
          {t("admin.access.sessionEvidence")}
        </p>
      </header>
      <dl className="grid gap-2 p-5 text-sm">
        <DetailRow term={t("admin.access.id")} mono>
          {current.id}
        </DetailRow>
        <DetailRow term={translateNow("source.status.920e413c7d")}>
          <PAMSessionStatus session={current} />
        </DetailRow>
        <DetailRow term={translateNow("source.subject.6897128384")} mono>
          {current.subject}
        </DetailRow>
        <DetailRow term={translateNow("source.role.14736a2eb9")}>{current.role}</DetailRow>
        <DetailRow term={t("admin.access.target")} mono>
          {current.target_type}:{current.target_id}
        </DetailRow>
        <DetailRow term={translateNow("source.reason.f81ab834de")}>{current.reason || "—"}</DetailRow>
        <DetailRow term={t("admin.access.started")}>{formatOptionalDate(current.started_at, formatPolicy)}</DetailRow>
        <DetailRow term={t("admin.access.expires")}>{formatOptionalDate(current.expires_at, formatPolicy)}</DetailRow>
        {current.revocation_requested_by ? (
          <DetailRow term={t("admin.access.revokeRequestedBy")}>{who(current.revocation_requested_by, current.revocation_requested_by_person)}</DetailRow>
        ) : null}
        {current.revocation_reason ? <DetailRow term={t("admin.access.revokeReason")}>{current.revocation_reason}</DetailRow> : null}
        {current.revocation_failure ? <DetailRow term={t("admin.access.revocationFailure")}>{current.revocation_failure}</DetailRow> : null}
        {current.revocation_failed_at ? (
          <DetailRow term={t("admin.access.revocationFailedAt")}>{formatOptionalDate(current.revocation_failed_at, formatPolicy)}</DetailRow>
        ) : null}
        {current.ended_at ? <DetailRow term={t("admin.access.ended")}>{formatOptionalDate(current.ended_at, formatPolicy)}</DetailRow> : null}
        {current.unrecorded_reason ? (
          <DetailRow term={t("admin.access.recording")}>{t("admin.access.notRecordedWhy", { reason: current.unrecorded_reason })}</DetailRow>
        ) : current.delivery === "gateway" ? (
          <PAMRecordingRow sessionID={current.id} />
        ) : null}
        {current.gateway_end ? (
          <DetailRow term={t("admin.access.gatewayEnded")}>
            <span className="grid gap-1">
              <span>{t(current.gateway_end.ended === "deadline" ? "admin.access.gatewayDeadline" : "admin.access.gatewayRecalled")}</span>
              <time className="break-all font-mono text-xs" dateTime={current.gateway_end.ended_at}>
                {current.gateway_end.ended_at}
              </time>
            </span>
          </DetailRow>
        ) : null}
        {current.gateway_lost ? (
          <DetailRow term={t("admin.access.gatewayLost")}>
            {t("admin.access.gatewayLostBody", { until: formatOptionalDate(current.uncertain_until, formatPolicy) })}
          </DetailRow>
        ) : current.uncertain_until ? (
          <DetailRow term={t("admin.access.uncertainUntil")}>{formatOptionalDate(current.uncertain_until, formatPolicy)}</DetailRow>
        ) : null}
        <DetailRow term={t("admin.access.attestation")}>
          {current.attestation ? <JSONBlock value={current.attestation} /> : t("admin.access.attestationUnavailable")}
        </DetailRow>
        {current.audit ? (
          <DetailRow term={t("admin.access.audit")}>
            <JSONBlock value={current.audit} />
          </DetailRow>
        ) : null}
      </dl>
      {current.target_type === "rdp" ? <DesktopReplay sessionID={current.id} active={current.status === "active" || current.status === "revoking"} /> : null}
      {current.status === "revoking" ? (
        <p className="px-5 pb-3 text-sm" role="status">
          {t(current.target_type === "ssh" ? "admin.access.krlPending" : "admin.access.revokingPending")}
        </p>
      ) : null}
      {current.status === "revoked" && current.target_type === "ssh" ? (
        <div className="grid gap-2 px-5 pb-3 text-sm" role="status">
          <p>{t("admin.access.krlPublished")}</p>
          <p>{t("admin.access.krlEnforcement")}</p>
          {hasPermission(user, "certs:read") ? (
            <Link to="/ssh#ssh-krl-fleet-heading" className="underline">
              {t("admin.access.krlHosts")}
            </Link>
          ) : null}
        </div>
      ) : current.status === "revoked" && !current.gateway_end ? (
        <p className="px-5 pb-3 text-sm" role="status">
          {t(current.delivery === "gateway" ? "admin.access.gatewayRevocation" : "admin.access.revokedConfirmed")}
        </p>
      ) : null}
      {current.status === "revocation_failed" ? (
        <p className="px-5 pb-3 text-sm" role="alert">
          {t("admin.access.revocationFailedHelp")}
        </p>
      ) : null}
      {canRevoke && current.status === "active" ? (
        <p className="border-t border-border px-5 py-3 text-sm text-muted-foreground">{t("admin.access.lostCredential")}</p>
      ) : null}
      {(canRevoke || canTerminate) && (current.status === "active" || current.status === "revocation_failed") ? (
        <div className="grid gap-2 border-t border-border px-5 py-4">
          <label htmlFor="pam-revoke-reason" className="text-sm font-medium">
            {t("admin.access.revokeReason")}
          </label>
          <Textarea id="pam-revoke-reason" value={revokeReason} maxLength={1000} onChange={(event) => setRevokeReason(event.target.value)} />
          <p className="text-xs text-muted-foreground">
            {t(
              canTerminate
                ? "admin.access.terminateExplanation"
                : current.status === "revocation_failed"
                  ? "admin.access.retryRevokeExplanation"
                  : "admin.access.revokeExplanation",
            )}
          </p>
          {revokeError ? (
            <ErrorState title={t("admin.access.revokeFailed")}>
              <ProblemDetail message={revokeError} fallback={t("admin.access.revokeFailed")} />
            </ErrorState>
          ) : null}
          <Button type="button" variant="destructive" disabled={!revokeReason.trim() || revokeBusy} onClick={() => void revoke()}>
            {revokeBusy
              ? t("admin.access.revoking")
              : t(canTerminate ? "admin.access.terminate" : current.status === "revocation_failed" ? "admin.access.retryRevoke" : "admin.access.revokeSession")}
          </Button>
        </div>
      ) : null}
      <div className="flex justify-end border-t border-border px-5 py-4">
        <Button type="button" variant="outline" onClick={() => live.refetch()} disabled={live.fetching}>
          {t("admin.access.refreshSession")}
        </Button>
        <Button type="button" variant="outline" onClick={onClose}>
          {translateNow("source.close.7d9eb7acb1")}
        </Button>
      </div>
    </Dialog>
  );
}

function PAMFormDialog({
  canRead,
  onSessionUpdate,
  locked,
  busy,
  error,
  reauth,
  pending,
  created,
  browser,
  copied,
  returnFocusRef,
  onClose,
  onRequest,
  onEmergency,
  onRetry,
  onActivate,
  onCopy,
  formatPolicy,
}: {
  canRead: boolean;
  onSessionUpdate: (session: PAMSession) => void;
  locked: boolean;
  busy: boolean;
  error: string | null;
  reauth: number | null;
  pending: PAMApprovalRequest | null;
  created: PAMSession | null;
  browser: boolean;
  copied: boolean;
  returnFocusRef: React.RefObject<HTMLButtonElement | null>;
  onClose: () => void;
  onRequest: (form: PAMSessionFormState) => Promise<void>;
  onEmergency?: (form: PAMSessionFormState) => Promise<void>;
  onRetry: () => Promise<void>;
  onActivate: () => Promise<void>;
  onCopy: (id: string) => Promise<void>;
  formatPolicy: FormatPolicy;
}) {
  const { t } = useTranslation();
  const [showCredential, setShowCredential] = useState(false);
  const [confirmClose, setConfirmClose] = useState(false);
  const canReveal = !browser && !!(created?.postgres?.dsn || created?.ssh?.certificate || created?.gateway?.ticket);
  // A credential is shown once. Closing the window ends the only chance to copy it,
  // so the person confirms first.
  function requestClose() {
    if (canReveal) setConfirmClose(true);
    else onClose();
  }
  const watchID = browser && canRead ? created?.id : undefined;
  const grant = useApiQuery(
    ["browser-pam-session", watchID],
    async () => {
      const session = await api.pamSession(watchID!);
      if (session.id !== watchID) throw new Error("PAM session response mismatch");
      return sessionSummary(session);
    },
    { enabled: !!watchID, retry: false, gcTime: 0, live: { intervalMs: 5000 } },
  );
  const snapshot = watchID && grant.data?.id === watchID ? grant.data : null;
  useEffect(() => {
    if (snapshot) onSessionUpdate(snapshot);
  }, [snapshot, onSessionUpdate]);
  const grantState = browser && created ? browserGrantState(snapshot ?? created) : "active";
  const readFailed = !!watchID && !!grant.errorValue;
  const denied = readFailed && isAccessDenied(grant.errorValue);
  const showBrowser = browser && grantState === "active" && !denied;
  const grantMessage = {
    active: t("admin.access.sessionOpened"),
    deadline: t("admin.access.grantDeadline"),
    recalled: t("admin.access.grantRecalled"),
    revoking: t("admin.access.revokingPending"),
    failed: t("admin.access.grantRemovalFailed"),
    revoked: t("admin.access.gatewayRevocation"),
    expired: t("admin.access.grantExpired"),
    lost: t("admin.access.grantLost"),
    unknown: t("admin.access.grantUnknown"),
  }[grantState];
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [resumeTerminalID, setResumeTerminalID] = useState<string | null>(null);
  const [emergencyConfirm, setEmergencyConfirm] = useState(false);
  const review = useApiQuery(["pam-request-progress", pending?.approval_request_id], () => api.pamRequestProgress(pending?.approval_request_id ?? ""), {
    enabled: !!pending && !created,
    retry: false,
    live: { intervalMs: 5_000 },
  });
  const currentReview =
    review.data?.approval_request_id === pending?.approval_request_id && review.data?.intent_digest === pending?.intent_digest ? review.data : pending;
  const reviewStatus = currentReview?.status;
  const reviewMessage =
    reviewStatus === "approved"
      ? t("admin.access.sessionApproved")
      : reviewStatus === "denied"
        ? t("admin.access.sessionDenied")
        : reviewStatus === "expired"
          ? t("admin.access.sessionExpired")
          : reviewStatus === "superseded"
            ? t("admin.access.sessionSuperseded")
            : reviewStatus === "withdrawn"
              ? t("admin.access.sessionWithdrawn")
              : reviewStatus === "consumed"
                ? t("admin.access.sessionConsumed")
                : t("admin.access.sessionAwaitingApproval");
  const catalog = useApiQuery(["pam-targets"], api.pamTargets, { enabled: !locked && !created, retry: false });
  const available = catalog.error ? undefined : catalog.data;
  const sessionSchema = useMemo(
    () =>
      pamFormSchema.transform((value, ctx) => {
        if (value.target_type !== "ssh") return value;
        // Drop a key typed for a previous direct target before either submit path.
        if (value.browser || hasSSHGateway(available, value.target_id, value.personal)) return { ...value, ssh_public_key: "" };
        if (!value.ssh_public_key) ctx.addIssue({ code: "custom", path: ["ssh_public_key"], message: translateNow("admin.access.sshKeyRequired") });
        return value;
      }),
    [available],
  );
  const {
    register,
    control,
    handleSubmit,
    reset,
    setValue,
    formState: { errors },
  } = useForm<PAMSessionFormState>({
    resolver: zodResolver(sessionSchema),
    defaultValues: defaultPAMSessionForm,
  });
  const targetType = useWatch({ control, name: "target_type" });
  const minimumSeconds = pamMinimumSeconds(targetType);
  const browserChosen = useWatch({ control, name: "browser" });
  const personal = useWatch({ control, name: "personal" });
  const targetID = useWatch({ control, name: "target_id" });
  const sshGateway = targetType === "ssh" && hasSSHGateway(available, targetID, personal);
  useEffect(() => {
    if (sshGateway) setValue("ssh_public_key", "");
  }, [sshGateway, setValue]);
  const personalTargets = (catalog.data?.items ?? []).filter((target) => target.enabled && target.allow_personal_sessions && target.target_type === targetType);
  const selected = personalTargets.find((target) => target.id === targetID);
  const destination = personal
    ? selected
    : catalog.data?.items.find((target) => target.enabled && target.target_type === targetType && target.id === targetID.trim());
  const direct = !!destination && (targetType === "postgres" || targetType === "ssh") && !destination.gateway_agent_id;
  const incompatibleBrowser = direct && browserChosen;
  const roles = selected ? (targetType === "ssh" ? ["user"] : (selected.allowed_roles ?? [])) : [];
  // With one role there is nothing to choose: the person asks for it without a field.
  const soleRole = personal && roles.length === 1 ? roles[0] : "";
  const sshAccounts = personal && targetType === "ssh" ? (selected?.principals ?? []) : [];
  useEffect(() => {
    if (soleRole) setValue("role", soleRole);
  }, [soleRole, setValue]);
  const soleAccount = sshAccounts.length === 1 ? sshAccounts[0] : "";
  useEffect(() => {
    if (soleAccount) setValue("ssh_principal", soleAccount);
  }, [soleAccount, setValue]);
  function resetDestination() {
    setValue("target_id", "");
    setValue("role", "");
    setValue("ssh_public_key", "");
    setValue("ssh_principal", "");
    setValue("browser", false);
  }
  function switchIdentity(useSignIn: boolean) {
    if (personal === useSignIn) return;
    setValue("personal", useSignIn);
    resetDestination();
    setValue("payload_base64", "");
    setValue("method", "");
    setEmergencyConfirm(false);
  }
  useEffect(() => {
    if (created) reset(defaultPAMSessionForm);
  }, [created, reset]);
  return (
    <Dialog
      open
      onClose={requestClose}
      titleId="pam-open-heading"
      descriptionId="pam-open-description"
      returnFocusRef={returnFocusRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="border-b border-border px-5 py-4">
        <h2 id="pam-open-heading" className="text-title font-semibold">
          {t("admin.access.openSession")}
        </h2>
        <p id="pam-open-description" className="mt-1 text-sm text-muted-foreground">
          {t("admin.access.sessionDescription")}
        </p>
      </header>
      {reauth !== null && !created ? (
        <div className="px-5 pt-4">
          <ReauthenticationNotice
            maxAgeSeconds={reauth}
            onSignedIn={() => {
              // The sign-in window reports once: continue the step that asked for it.
              if (busy) return;
              if (pending) void onActivate();
              else if (locked) void onRetry();
            }}
          />
        </div>
      ) : null}
      {created ? (
        <div className="grid gap-3 p-5 text-sm">
          <p
            role="status"
            className={
              grantState === "active" && !readFailed
                ? "rounded-control border border-status-success/30 bg-status-success/10 px-3 py-2 text-status-success"
                : "rounded-control border border-border bg-muted px-3 py-2"
            }
          >
            {readFailed && grantState === "active" ? t("admin.access.grantUnknown") : grantMessage}
          </p>
          {watchID && !denied ? (
            <Button type="button" size="sm" variant="outline" disabled={grant.fetching} onClick={grant.refetch}>
              {t("admin.access.refreshSession")}
            </Button>
          ) : null}
          <DetailRow term={t("admin.access.sessionId")}>
            <span className="inline-flex flex-wrap items-center gap-2">
              <span className="break-all font-mono text-xs">{created.id}</span>
              <Button type="button" size="sm" variant="outline" onClick={() => void onCopy(created.id)}>
                {copied ? translateNow("source.copied.8d525e5f15") : translateNow("source.copy.id.72ac0d580f")}
              </Button>
            </span>
          </DetailRow>
          <DetailRow term={t("admin.access.expires")}>{formatOptionalDate(created.expires_at, formatPolicy)}</DetailRow>
          {showBrowser && (created.target_type === "ssh" || created.target_type === "kubernetes") && !resumeTerminalID ? (
            <OpenTerminals sessionID={created.id} onReconnect={setResumeTerminalID} />
          ) : null}
          {showBrowser && resumeTerminalID ? (
            <BrowserTerminal sessionID={created.id} resumeID={resumeTerminalID} onClose={() => setResumeTerminalID(null)} />
          ) : null}
          {showBrowser && created.target_type === "ssh" && !resumeTerminalID ? (
            created.command_policy?.rules.length ? (
              <SSHCommandConsole sessionID={created.id} />
            ) : terminalOpen ? (
              <BrowserTerminal sessionID={created.id} onClose={() => setTerminalOpen(false)} />
            ) : (
              <Button type="button" size="sm" onClick={() => setTerminalOpen(true)}>
                {t("admin.access.openTerminal")}
              </Button>
            )
          ) : null}
          {showBrowser && created.target_type === "kubernetes" ? <PodTerminal sessionID={created.id} /> : null}
          {showBrowser && PAM_CONSOLE_TYPES.has(created.target_type) ? (
            terminalOpen ? (
              <SqlConsole
                sessionID={created.id}
                engine={created.target_type as ConsoleEngine}
                commandRules={!!created.command_policy?.rules.length}
                onClose={() => setTerminalOpen(false)}
              />
            ) : (
              <Button type="button" size="sm" onClick={() => setTerminalOpen(true)}>
                {t("admin.access.openConsole")}
              </Button>
            )
          ) : null}
          {canReveal ? (
            <Button type="button" size="sm" variant="outline" onClick={() => setShowCredential((visible) => !visible)}>
              {showCredential ? t("admin.access.hideCredential") : t("admin.access.revealCredential")}
            </Button>
          ) : null}
          {canReveal && showCredential && created.postgres ? (
            <DetailRow term={t("admin.access.postgresCredential")}>
              <code className="break-all font-mono text-xs">{created.postgres.dsn}</code>
            </DetailRow>
          ) : null}
          {canReveal && showCredential && created.ssh ? (
            <DetailRow term={t("admin.access.sshCertificate")}>
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all font-mono text-xs">{created.ssh.certificate}</pre>
            </DetailRow>
          ) : null}
          {created.gateway && !browser ? (
            <DetailRow term={t("admin.access.gatewayConnect")}>
              <span className="grid gap-1">
                <span>{t(created.target_type === "webconsole" ? "admin.access.gatewayConnectWebHelp" : "admin.access.gatewayConnectHelp")}</span>
                <code className="break-all font-mono text-xs">{t("admin.access.gatewayConnectCommand", { id: shellArg(created.id) })}</code>
              </span>
            </DetailRow>
          ) : null}
          {showCredential && created.gateway?.ticket && !browser ? (
            <DetailRow term={t("admin.access.gatewayTicket")}>
              <code className="break-all font-mono text-xs">{created.gateway.ticket}</code>
            </DetailRow>
          ) : null}
          {canReveal ? <p className="text-xs text-muted-foreground">{t("admin.access.credentialOnce")}</p> : null}
          {confirmClose ? (
            <div role="alert" className="grid gap-2 rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2">
              <p className="font-medium">{t("admin.access.saveCheck.title")}</p>
              <p>{t("admin.access.saveCheck.body")}</p>
              <div className="flex flex-wrap justify-end gap-2">
                <Button type="button" size="sm" variant="outline" onClick={() => setConfirmClose(false)}>
                  {t("admin.access.saveCheck.back")}
                </Button>
                <Button type="button" size="sm" onClick={onClose}>
                  {t("admin.access.saveCheck.saved")}
                </Button>
              </div>
            </div>
          ) : null}
          <div className="flex justify-end">
            <Button type="button" variant="outline" onClick={requestClose}>
              {translateNow("source.close.7d9eb7acb1")}
            </Button>
          </div>
        </div>
      ) : pending ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void onActivate();
          }}
          className="grid gap-3 p-5 text-sm"
        >
          {error ? (
            <ErrorState title={t("admin.access.sessionOpenFailed")}>
              <ProblemDetail message={error} fallback={t("admin.access.sessionOpenFailed")} />
            </ErrorState>
          ) : null}
          <p role="status" className="rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2">
            {reviewMessage}
          </p>
          {reviewStatus === "pending" ? <p>{t("admin.access.sessionApprovalNext", { count: pending.required_approvals })}</p> : null}
          <DetailRow term={t("admin.access.requestId")} mono>
            {pending.request_id}
          </DetailRow>
          <DetailRow term={t("admin.access.approvalRequestId")} mono>
            {pending.approval_request_id}
          </DetailRow>
          <DetailRow term={t("admin.access.approvalProgress")}>
            {currentReview?.approval_count}/{currentReview?.required_approvals}
          </DetailRow>
          {review.error ? (
            <p role="status" className="text-sm text-status-warning">
              {t("admin.access.approvalRefreshFailed")}
            </p>
          ) : null}
          <div className="flex flex-wrap justify-end gap-2">
            <Button type="button" variant="outline" disabled={review.fetching} onClick={review.refetch}>
              <RefreshCw className={`h-4 w-4 ${review.fetching ? "animate-spin" : ""}`} aria-hidden="true" />
              {t("admin.access.refreshApproval")}
            </Button>
            <Button type="button" variant="ghost" onClick={onClose}>
              {translateNow("source.close.7d9eb7acb1")}
            </Button>
            <Button type="submit" disabled={busy || (currentReview?.status !== "approved" && !review.error)}>
              {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
              {t("admin.access.activateApprovedSession")}
            </Button>
          </div>
        </form>
      ) : locked ? (
        <div className="grid gap-3 p-5 text-sm">
          {error ? (
            <ErrorState title={t("admin.access.sessionOpenFailed")}>
              <ProblemDetail message={error} fallback={t("admin.access.sessionOpenFailed")} />
            </ErrorState>
          ) : null}
          {reauth === null ? <p>{t("admin.access.requestOutcomeUnknown")}</p> : null}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>
              {translateNow("source.close.7d9eb7acb1")}
            </Button>
            <Button type="button" disabled={busy} onClick={() => void onRetry()}>
              {t("admin.access.retryRequestUnchanged")}
            </Button>
          </div>
        </div>
      ) : (
        <form onSubmit={(event) => (incompatibleBrowser ? event.preventDefault() : void handleSubmit(onRequest)(event))} className="grid gap-3 p-5">
          {error ? (
            <ErrorState title={t("admin.access.sessionOpenFailed")}>
              <ProblemDetail message={error} fallback={t("admin.access.sessionOpenFailed")} />
            </ErrorState>
          ) : null}
          <div className="grid gap-3 md:grid-cols-2">
            <div className="grid gap-1 rounded-control border border-border p-3 text-sm md:col-span-2">
              <div role="group" aria-label={t("admin.access.personal.identity")} className="flex flex-wrap gap-2">
                {[true, false].map((useSignIn) => (
                  <Button
                    key={String(useSignIn)}
                    type="button"
                    variant={personal === useSignIn ? "default" : "outline"}
                    aria-pressed={personal === useSignIn}
                    aria-describedby="pam-personal-help"
                    onClick={() => switchIdentity(useSignIn)}
                  >
                    {useSignIn ? t("admin.access.personal.use") : t("admin.access.personal.workload")}
                  </Button>
                ))}
              </div>
              <p className="text-xs text-muted-foreground" id="pam-personal-help">
                {personal ? t("admin.access.personal.help") : t("admin.access.personal.choose")}
              </p>
              {personal && catalog.error ? (
                <p role="alert">{t("admin.access.personal.loadError")}</p>
              ) : personal && catalog.data && !personalTargets.length ? (
                <p role="status">{t("admin.access.personal.none")}</p>
              ) : null}
            </div>
            <FormField label={t("admin.access.targetType")}>
              <Select
                {...register("target_type", {
                  onChange: () => {
                    if (personal) resetDestination();
                  },
                })}
              >
                <option value="postgres">{t("admin.access.postgresql")}</option>
                <option value="ssh">{t("admin.access.ssh")}</option>
                <option value="kubernetes">{t("admin.access.kubernetes")}</option>
                <option value="redis">{t("admin.access.sessionType.redis")}</option>
                <option value="mysql">{t("admin.access.sessionType.mysql")}</option>
                <option value="mongodb">{t("admin.access.sessionType.mongodb")}</option>
                <option value="clickhouse">{t("admin.access.sessionType.clickhouse")}</option>
                <option value="snowflake">{t("admin.access.snowflake")}</option>
                <option value="aws">{t("admin.access.awsAPI")}</option>
                <option value="gcp">{t("admin.access.gcpAPI")}</option>
                <option value="azure">{t("admin.access.azureAPI")}</option>
                <option value="aws-console">{t("admin.access.awsConsole")}</option>
                <option value="rdp">{t("admin.access.desktop.target")}</option>
                <option value="netdevice">{t("admin.access.netdevice.target")}</option>
                <option value="webconsole">{t("admin.access.webconsole.target")}</option>
              </Select>
            </FormField>
            <FormField label={t("admin.access.targetId")} hint={errors.target_id?.message}>
              {personal ? (
                <Select
                  key="personal-target"
                  {...register("target_id", {
                    onChange: () => {
                      setValue("role", "");
                      setValue("browser", false);
                      setValue("ssh_principal", "");
                      setValue("ssh_public_key", "");
                    },
                  })}
                  required
                >
                  <option value="">{t("admin.access.personal.selectTarget")}</option>
                  {personalTargets.map((target) => (
                    <option key={target.id} value={target.id}>
                      {target.id}
                    </option>
                  ))}
                </Select>
              ) : (
                <Input key="workload-target" {...register("target_id")} aria-invalid={Boolean(errors.target_id)} required />
              )}
            </FormField>
            {soleRole ? null : (
              <FormField label={translateNow("source.role.14736a2eb9")} hint={errors.role?.message}>
                {personal ? (
                  <Select key="personal-role" {...register("role")} required>
                    <option value="">{t("admin.access.personal.selectRole")}</option>
                    {roles.map((role) => (
                      <option key={role} value={role}>
                        {role}
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Input key="workload-role" {...register("role")} aria-invalid={Boolean(errors.role)} required />
                )}
              </FormField>
            )}
            {!personal ? (
              <FormField label={translateNow("source.method.52a0f9b65b")} hint={errors.method?.message}>
                <Input {...register("method")} aria-invalid={Boolean(errors.method)} required />
              </FormField>
            ) : null}
            <FormField label={translateNow("source.reason.f81ab834de")} hint={errors.reason?.message}>
              <Input {...register("reason")} required={personal} aria-invalid={!!errors.reason} />
            </FormField>
            <FormField
              label={translateNow("source.ttl.seconds.862d08de5a")}
              hint={errors.ttl_seconds?.message ?? (minimumSeconds > 1 ? t("admin.access.minimumSessionTTL", { seconds: minimumSeconds }) : undefined)}
            >
              <Input type="number" min={minimumSeconds} {...register("ttl_seconds")} aria-invalid={Boolean(errors.ttl_seconds)} />
            </FormField>
          </div>
          {direct ? (
            <p role={incompatibleBrowser ? "alert" : "status"} className="text-xs text-muted-foreground">
              {incompatibleBrowser
                ? t("admin.access.browserNeedsGateway")
                : t(targetType === "postgres" ? "admin.access.postgresDirect" : "admin.access.sshDirect")}
            </p>
          ) : null}
          {PAM_BROWSER_TYPES.has(targetType) && (incompatibleBrowser || (!direct && (!personal || selected?.gateway_agent_id))) ? (
            <label className="flex items-center gap-2 text-sm">
              <Checkbox {...register("browser")} />
              {t("admin.access.openInBrowser")}
            </label>
          ) : direct || (personal && !selected?.gateway_agent_id) ? null : (
            <p className="text-xs text-muted-foreground">{t("admin.access.gatewayClientHint")}</p>
          )}
          {targetType === "ssh" ? (
            <>
              <FormField label={t("admin.access.sshPrincipal")}>
                {sshAccounts.length > 0 ? (
                  <Select {...register("ssh_principal")} required>
                    {sshAccounts.length > 1 ? <option value="">{t("admin.access.sshPrincipalChoose")}</option> : null}
                    {sshAccounts.map((account) => (
                      <option key={account} value={account}>
                        {account}
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Input {...register("ssh_principal")} />
                )}
              </FormField>
              {sshAccounts.length > 0 ? null : <p className="text-xs text-muted-foreground">{t("admin.access.sshPrincipalHelp")}</p>}
              {sshGateway ? <p className="text-xs text-muted-foreground">{t("admin.access.sshGatewayKey")}</p> : null}
              {browserChosen || sshGateway ? null : (
                <FormField label={translateNow("source.ssh.public.key.c9be6a369e")} hint={errors.ssh_public_key?.message}>
                  <Textarea className="min-h-24 font-mono text-xs" {...register("ssh_public_key")} aria-invalid={Boolean(errors.ssh_public_key)} />
                </FormField>
              )}
            </>
          ) : null}
          {!personal ? (
            <FormField label={t("admin.access.payloadBase64")} hint={errors.payload_base64?.message}>
              <Textarea className="min-h-24 font-mono text-xs" {...register("payload_base64")} aria-invalid={Boolean(errors.payload_base64)} required />
            </FormField>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>
              {translateNow("source.cancel.19766ed6cc")}
            </Button>
            <Button type="submit" disabled={busy || incompatibleBrowser || (personal && (!selected || !!catalog.error))}>
              {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
              {t("admin.access.openSessionSubmit")}
            </Button>
          </div>
          {onEmergency && !personal ? (
            emergencyConfirm ? (
              <div role="alert" className="grid gap-2 rounded-panel border border-destructive/50 p-3 text-sm">
                <p>{t("admin.access.emergency.confirm")}</p>
                <div className="flex gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive"
                    disabled={busy}
                    onClick={() => {
                      setEmergencyConfirm(false);
                      void handleSubmit(onEmergency)();
                    }}
                  >
                    {t("admin.access.emergency.openNow")}
                  </Button>
                  <Button type="button" size="sm" variant="ghost" onClick={() => setEmergencyConfirm(false)}>
                    {t("admin.access.emergency.cancel")}
                  </Button>
                </div>
              </div>
            ) : (
              <div className="flex justify-end">
                <Button type="button" size="sm" variant="destructive-outline" disabled={busy} onClick={() => setEmergencyConfirm(true)}>
                  {t("admin.access.emergency.open")}
                </Button>
              </div>
            )
          ) : null}
        </form>
      )}
    </Dialog>
  );
}

function DetailRow({ term, children, mono = false }: { term: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="grid gap-1 sm:grid-cols-[11rem_1fr] sm:gap-2">
      <dt className="font-medium text-muted-foreground">{term}</dt>
      <dd className={mono ? "break-all font-mono text-xs" : "wrap-break-word"}>{children}</dd>
    </div>
  );
}

function JSONBlock({ value }: { value: unknown }) {
  let text: string;
  try {
    text = JSON.stringify(value, null, 2);
  } catch {
    text = String(value);
  }
  return (
    <>
      {/* Exact JSON can overflow both axes; keyboard users need a focusable scroll entry point. */}
      <pre className="max-h-48 overflow-auto rounded-control border border-border bg-muted/40 p-2 font-mono text-xs" tabIndex={0}>
        {text}
      </pre>
    </>
  );
}

function csvList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

/** Denied and server-failed access reads can carry tenant names, group names,
 * token prefixes, or internal broker topology in RFC 7807 detail. Keep those
 * diagnostics in restricted logs and show the route's scoped, actionable
 * fallback. Validation/conflict details and 429 retry guidance remain useful
 * to the operator and still use the shared problem renderer. */
// keyProblemMessage says why a key was refused. The server's own reason (a scope
// you do not hold, a subject that is not yours) is what the person needs; only
// a failure that says nothing about the request gets the fallback.
function keyProblemMessage(error: unknown, fallback: string): string {
  if (error instanceof ApiError && (error.status === 401 || error.status >= 500)) return fallback;
  return apiProblemMessage(error, fallback);
}

function accessProblemMessage(error: unknown, fallback: string): string {
  if (error instanceof ApiError && (error.status === 401 || error.status === 403 || error.status >= 500)) return fallback;
  return apiProblemMessage(error, fallback);
}

function formatOptionalDate(value: string | undefined, policy: FormatPolicy): string {
  return value ? formatDateTime(value, policy) : "—";
}

// Only an answer that never arrived, or a server failure, leaves the outcome
// unknown. A refusal of the request itself is a clear answer.
function answerLost(error: unknown): boolean {
  return !(error instanceof ApiError) || error.status === 0 || error.status >= 500;
}

function approvalFromOwnRequest(row: PAMOwnRequest, subject: string): PAMApprovalRequest {
  return {
    request_id: row.request_id,
    approval_request_id: row.approval_request_id,
    intent_digest: row.intent_digest,
    // The answer of a new request knows no withdrawal; the progress read says it.
    status: row.status === "withdrawn" ? "superseded" : row.status,
    subject,
    target_type: row.target_type as PAMApprovalRequest["target_type"],
    target_id: row.target_id,
    role: row.role,
    approval_count: row.approval_count,
    required_approvals: row.required_approvals,
    expires_at: row.expires_at,
  };
}

function disabledPAMBroker(error: unknown): boolean {
  if (!(error instanceof ApiError) || error.status !== 503) return false;
  try {
    return JSON.parse(error.body)?.code === "pam_broker_disabled";
  } catch {
    return false;
  }
}

function PAMSessionStatus({ session }: { session: PAMSession }) {
  const { t } = useTranslation();
  const status =
    session.target_type === "ssh" && session.status === "revoked" ? (
      <StatusBadge value={session.status} label={t("admin.access.krlUnverified")} tone="warning" />
    ) : (
      <StatusBadge value={session.status} label={session.status} tone={pamStatusTone(session.status)} />
    );
  if (!session.unrecorded_reason) return status;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {status}
      <StatusBadge value="not_recorded" label={t("admin.access.notRecorded")} tone="warning" />
    </span>
  );
}

function pamStatusTone(status: string): StatusTone {
  if (status === "open" || status === "active") return "success";
  if (status === "expired" || status === "pending") return "warning";
  if (status === "revoked" || status === "failed" || status === "revocation_failed") return "critical";
  return "neutral";
}
