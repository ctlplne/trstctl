import { useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { TicketsPanel } from "@/components/TicketsPanel";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { useAuth } from "@/auth/AuthProvider";
import { SavedRoute } from "./notifications/SavedRoute";
import { ExpiryCaseHistory } from "./notifications/ExpiryCaseHistory";
import { ApprovalNotice, visibleNotice, useApprovalDeadline } from "./notifications/ApprovalNotice";
import { RefreshCw, Save, Send } from "lucide-react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { confirmedExpiryMail, expiryMailReference } from "./notifications/expiryMail";
import { hasPermission } from "@/lib/access";
import type { QueryClient } from "@tanstack/react-query";
import { Dialog } from "@/components/Dialog";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { useToast } from "@/components/ToastProvider";
import { useCan } from "@/components/rbac";
import { riskFindingID } from "@/lib/discoveryAlert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { OwnerRoleRequests } from "@/components/ownership/OwnerRoleRequests";
import type { MessageKey } from "@/i18n/messages";
import {
  api,
  ApiError,
  type Notification,
  type NotificationChannel,
  type NotificationChannelRequest,
  type NotificationChannelTest,
  type NotificationRoutingPolicy,
  type NotificationRoutingPolicyPreview,
  type NotificationRoutingPolicyRequest,
} from "@/lib/api";
import { useApiQuery, useQueryClient } from "@/lib/query";
import {
  canRetryDelivery,
  deliveryFailureKey,
  channelReason,
  mailFailureKey,
  deliveryProblem,
  inactiveExpiryReminder,
  stoppedNotice,
  heldExpiry,
  retryingDelivery,
  verifiedApproval,
  notificationSubject,
  withExpiryOwner,
} from "@/lib/notificationAttention";
import type { StatusTone } from "@/lib/statusVocab";
import {
  AlertCenterPanel,
  AlertCenterTabs,
  meaningfulAttention,
  NeedsAttention,
  ViewIntroduction,
  type AlertCenterView,
  alertViewFromSearchParam,
} from "@/pages/notifications/AlertCenterTabs";
import { ExpiryResponsePanel, NextExpiryReply } from "@/pages/notifications/ExpiryResponsePanel";
import { DeliveryReceipts } from "@/pages/notifications/DeliveryReceipts";

type NotificationStatus = Notification["status"];
type TestSeverity = "low" | "informational" | "warning" | "critical";
type Notice = { title: string; detail?: string };
type PolicyFormState = {
  name: string;
  scopeKind: "manual" | "global" | "workspace" | "owner" | "asset";
  scopeRef: string;
  ownerRef: string;
  ownerEmail: string;
  digestInterval: string;
  defaultChannels: string;
  criticalChannels: string;
  warningChannels: string;
  lowChannels: string;
};
type ChannelFormState = {
  channelType: string;
  label: string;
  endpointUrl: string;
  credentialRef: string;
  enabled: boolean;
};
type TestFormState = {
  channelId: string;
  severity: TestSeverity;
  subject: string;
  credentialRef: string;
};

const maxNotificationAttempts = 10;
const initialChannelForm: ChannelFormState = {
  channelType: "webhook",
  label: "",
  endpointUrl: "",
  credentialRef: "",
  enabled: true,
};
const initialPolicyForm: PolicyFormState = {
  name: "",
  scopeKind: "workspace",
  scopeRef: "certificate-lifecycle",
  ownerRef: "",
  ownerEmail: "",
  digestInterval: "86400",
  defaultChannels: "",
  criticalChannels: "",
  warningChannels: "",
  lowChannels: "",
};
const initialTestForm: TestFormState = {
  channelId: "",
  severity: "critical",
  subject: "Notification channel test",
  credentialRef: "",
};

const statusOptions = [
  { value: "", labelKey: "notifications.filter.statusAll" },
  { value: "pending", labelKey: "notifications.status.pending" },
  { value: "sent", labelKey: "notifications.status.sent" },
  { value: "read", labelKey: "notifications.status.read" },
  { value: "dead", labelKey: "notifications.status.dead" },
  { value: "canceled", labelKey: "notifications.status.canceled" },
] satisfies Array<{ value: "" | NotificationStatus; labelKey: MessageKey }>;
const digestOptions = [
  { value: "3600", labelKey: "notifications.routing.intervalOneHour" },
  { value: "43200", labelKey: "notifications.routing.intervalTwelveHours" },
  { value: "86400", labelKey: "notifications.routing.intervalOneDay" },
  { value: "604800", labelKey: "notifications.routing.intervalSevenDays" },
] as const;
const testSeverityOptions: TestSeverity[] = ["critical", "warning", "informational", "low"];
// A98: the families a tenant may author. Each delivers in its own wire shape
// with the referenced tenant secret; email and SMS are operator-configured.
const channelTypeOptions = ["slack", "msteams", "webhook", "pagerduty", "opsgenie", "siem", "servicenow", "jira"] as const;
const notificationQueryKey = ["alert-center", "notifications"] as const;
const channelQueryKey = ["alert-center", "channels"] as const;
const policyQueryKey = ["alert-center", "routing-policies"] as const;

export function Notifications() {
  const { user } = useAuth();
  const audience = [user?.tenant_id, user?.subject, user?.permissions];
  const canWrite = useCan("notifications:write");
  const canReadOwners = useCan("owners:read");
  const canReadOwnershipInventory = useCan("nhi:read");
  const canReadFindings = useCan("discovery:read");
  const canAudit = useCan("audit:read");
  const canAssignOwners = useCan("owners:write");
  const { toast } = useToast();
  const { t, formatDateTime } = useTranslation();
  const queryClient = useQueryClient();
  const channelLoadError = t("notifications.channels.loadError");
  const notificationUnavailable = t("notifications.error.unavailable");
  const notificationLoadError = t("notifications.error.loadFailed");
  const markReadFailed = t("notifications.action.markReadFailed");
  const markReadLoadFailed = t("notifications.action.markReadLoadFailed");
  const requeueFailed = t("notifications.action.requeueFailed");
  const requeueLoadFailed = t("notifications.action.requeueLoadFailed");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<Notice | null>(null);
  const [typeFilter, setTypeFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | NotificationStatus>("");
  const [channelForm, setChannelForm] = useState<ChannelFormState>(initialChannelForm);
  const [policyForm, setPolicyForm] = useState<PolicyFormState>(initialPolicyForm);
  const [editingChannel, setEditingChannel] = useState<NotificationChannel | null>(null);
  const [editingPolicy, setEditingPolicy] = useState<NotificationRoutingPolicy | null>(null);
  const [deleteChannelTarget, setDeleteChannelTarget] = useState<NotificationChannel | null>(null);
  const [deletePolicyTarget, setDeletePolicyTarget] = useState<NotificationRoutingPolicy | null>(null);
  const [deleteConfirmation, setDeleteConfirmation] = useState("");
  const [testForm, setTestForm] = useState<TestFormState>(initialTestForm);
  const [channelBusy, setChannelBusy] = useState(false);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [testBusy, setTestBusy] = useState(false);
  const [testResult, setTestResult] = useState<NotificationChannelTest | null>(null);
  // A secret that a saved channel names and that does not exist.
  const [missingSecret, setMissingSecret] = useState("");
  const testVersion = useRef(0);
  function resetTest(form: TestFormState) {
    testVersion.current++;
    setTestResult(null);
    setTestForm(form);
  }
  const [routePreview, setRoutePreview] = useState<NotificationRoutingPolicyPreview | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [notificationCursor, setNotificationCursor] = useState("");
  const [notificationPrevious, setNotificationPrevious] = useState<string[]>([]);
  const notificationPageQueryKey = [...notificationQueryKey, audience, { cursor: notificationCursor, order: "desc", includeNextReply: canWrite }] as const;
  const [pickedDetail, setDetail] = useState<Notification | null>(null);
  const [params, setParams] = useSearchParams();
  // Other pages and search link to one of the views.
  const [activeView, setActiveView] = useState<AlertCenterView>(() => alertViewFromSearchParam(params.get("view")));
  const location = useLocation();
  const fromMail = params.has("expiry") || params.has("delivery");
  const canReadMail = useCan("notifications:read");
  const reference =
    fromMail && canReadMail && user?.tenant_id && user.subject && hasPermission(user, "notifications:read") ? expiryMailReference(params) : null;
  const detailID = fromMail ? reference?.id : pickedDetail?.id;
  function clearMailReference() {
    if (!fromMail) return;
    const next = new URLSearchParams(params);
    for (const name of ["expiry", "certificate", "delivery"]) next.delete(name);
    setParams(next, { replace: true });
  }
  const [channelDialogOpen, setChannelDialogOpen] = useState(false);
  const channelDialogHeadingRef = useRef<HTMLHeadingElement>(null);
  const detailHeadingRef = useRef<HTMLHeadingElement>(null);

  const notificationQuery = useApiQuery(
    notificationPageQueryKey,
    () => api.notifications({ limit: 100, cursor: notificationCursor || undefined, order: "desc", includeNextReply: canWrite }),
    { live: { intervalMs: 30_000 } },
  );
  const channelQuery = useApiQuery(channelQueryKey, () => api.notificationChannels(), { live: { intervalMs: 60_000 } });
  const policyQuery = useApiQuery(policyQueryKey, () => api.notificationRoutingPolicies(), { live: { intervalMs: 60_000 } });
  const detailKey = ["alert-center", "detail", detailID, audience];
  // A link must earn a fresh receipt, even just after an ordinary inbox read.
  if (fromMail) detailKey.push("expiry", reference?.certificate, reference?.delivery, location.key);
  const detailQuery = useApiQuery(detailKey, () => api.notification(detailID!), {
    enabled: !!detailID,
    gcTime: fromMail ? 0 : undefined,
    live: { intervalMs: 10_000 },
    retry: false,
  });
  const selectedDetail = fromMail ? confirmedExpiryMail(reference, user?.tenant_id, detailQuery.error ? null : detailQuery.data) : pickedDetail;
  const notifications = useMemo(() => {
    const page = notificationQuery.data?.items ?? [];
    return page.map((row) => visibleNotice(withExpiryOwner(row, page), user, !!notificationQuery.error));
  }, [notificationQuery.data, notificationQuery.error, user]);
  const differentNotice = Boolean(
    detailQuery.data &&
    selectedDetail &&
    (detailQuery.data.id !== selectedDetail.id ||
      detailQuery.data.tenant_id !== selectedDetail.tenant_id ||
      ((selectedDetail.kind === "approval.requested" || detailQuery.data.kind === "approval.requested") &&
        (detailQuery.data.kind !== selectedDetail.kind ||
          detailQuery.data.destination !== selectedDetail.destination ||
          detailQuery.data.operation_id !== selectedDetail.operation_id ||
          detailQuery.data.subject !== selectedDetail.subject ||
          detailQuery.data.idempotency_key !== selectedDetail.idempotency_key))),
  );
  const verifiedDetail = !selectedDetail || detailQuery.error || differentNotice ? undefined : detailQuery.data;
  const detail = selectedDetail ? visibleNotice(withExpiryOwner(verifiedDetail ?? selectedDetail, notifications), user, !verifiedDetail) : null;
  useApprovalDeadline(notifications, detail);
  const stoppedDetail = detail && stoppedNotice(detail);
  const findingID = canReadFindings && verifiedDetail ? riskFindingID(verifiedDetail) : undefined;
  const channels = channelQuery.data?.items ?? [];
  const policies = policyQuery.data?.items ?? [];
  const loading = notificationQuery.loading || channelQuery.loading || policyQuery.loading;
  const loadFailed = Boolean(notificationQuery.error || channelQuery.error || policyQuery.error);
  const loadError: Notice | null = loadFailed
    ? {
        title: notificationUnavailable,
        detail: errorText(notificationQuery.errorValue || channelQuery.errorValue || policyQuery.errorValue, notificationLoadError),
      }
    : null;
  const channelError = channelQuery.error ? errorText(channelQuery.errorValue, channelLoadError) : null;

  function refreshAlertCenter() {
    setError(null);
    notificationQuery.refetch();
    channelQuery.refetch();
    policyQuery.refetch();
  }

  const typeOptions = useMemo(() => Array.from(new Set(notifications.map(notificationType))).sort(), [notifications]);
  const filteredNotifications = useMemo(
    () =>
      notifications.filter((notification) => {
        if (activeView === "failures" && !deliveryProblem(notification)) return false;
        if (typeFilter && notificationType(notification) !== typeFilter) return false;
        if (statusFilter && notification.status !== statusFilter) return false;
        return true;
      }),
    [activeView, notifications, statusFilter, typeFilter],
  );
  const unreadCount = filteredNotifications.filter(isUnread).length;

  async function markRead(notification: Notification) {
    if (!canWrite) return;
    const snapshot = notificationQuery.data;
    setBusyId(notification.id);
    setError(null);
    updateNotificationCache(queryClient, notificationPageQueryKey, (candidate) =>
      candidate.id === notification.id ? { ...candidate, status: "read", read_at: new Date().toISOString() } : candidate,
    );
    try {
      const updated = await api.markNotificationRead(notification.id);
      updateNotificationCache(queryClient, notificationPageQueryKey, (candidate) => (candidate.id === notification.id ? updated : candidate));
      void queryClient.invalidateQueries({ queryKey: notificationQueryKey, refetchType: notification.kind === "approval.requested" ? "active" : "none" });
      void queryClient.invalidateQueries({ queryKey: ["header-alerts"], refetchType: "none" });
      toast({ kind: "success", title: t("notifications.action.markedRead"), description: notificationSubject(notification, t) });
    } catch (err) {
      queryClient.setQueryData(notificationPageQueryKey, snapshot);
      setError({ title: markReadFailed, detail: errorText(err, markReadLoadFailed) });
      toast({ kind: "error", title: markReadFailed, description: errorText(err, markReadLoadFailed) });
    } finally {
      setBusyId(null);
    }
  }

  function openDetails(notification: Notification) {
    clearMailReference();
    setDetail(notification);
  }

  function closeDetails() {
    // The dialog refreshes more often than the inbox. A failed read or a
    // new decision must not restore the old pending action on close.
    if (detail?.kind === "approval.requested") {
      const latest = verifiedApproval(detail);
      updateNotificationCache(queryClient, notificationPageQueryKey, (row) => {
        if (row.id !== detail.id || row.tenant_id !== detail.tenant_id) return row;
        const previous = verifiedApproval(row);
        if (previous?.status !== "pending") return row;
        return { ...row, approval: latest?.request_id === previous.request_id ? latest : undefined };
      });
    }
    clearMailReference();
    setDetail(null);
  }

  async function requeue(notification: Notification) {
    if (!canWrite || !canRetryDelivery(notification)) return;
    setBusyId(notification.id);
    setError(null);
    try {
      const updated = await api.requeueNotification(notification.id);
      updateNotificationCache(queryClient, notificationPageQueryKey, (candidate) => (candidate.id === notification.id ? updated : candidate));
      void queryClient.invalidateQueries({ queryKey: notificationQueryKey, refetchType: notification.kind === "approval.requested" ? "active" : "none" });
      void queryClient.invalidateQueries({ queryKey: ["header-alerts"], refetchType: "none" });
      toast({ kind: "success", title: t("notifications.action.requeued"), description: notificationSubject(notification, t) });
    } catch (err) {
      // A decision or a permission can change while the retry is in flight.
      // Drop the stale action even if the next read also fails.
      if (notification.kind === "approval.requested") {
        updateNotificationCache(queryClient, notificationPageQueryKey, (row) =>
          row.id === notification.id ? { ...row, approval: undefined, subject: undefined, detail: undefined } : row,
        );
        void queryClient.invalidateQueries({ queryKey: notificationPageQueryKey });
      }
      setError({ title: requeueFailed, detail: errorText(err, requeueLoadFailed) });
      toast({ kind: "error", title: requeueFailed, description: errorText(err, requeueLoadFailed) });
    } finally {
      setBusyId(null);
    }
  }

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canWrite) return;
    setPolicyBusy(true);
    setError(null);
    try {
      const saved = editingPolicy
        ? await api.updateNotificationRoutingPolicy(editingPolicy.id, {
            ...notificationRoutingPolicyRequest(policyForm, editingPolicy),
            edit_revision: editingPolicy.edit_revision,
          })
        : await api.createNotificationRoutingPolicy(notificationRoutingPolicyRequest(policyForm));
      queryClient.setQueryData(policyQueryKey, { items: upsertPolicy(policies, saved) });
      void queryClient.invalidateQueries({ queryKey: policyQueryKey, refetchType: "none" });
      setRoutePreview(null);
      setEditingPolicy(null);
      setPolicyForm(initialPolicyForm);
      toast({ kind: "success", title: t("notifications.routing.policyCreated"), description: saved.name });
    } catch (err) {
      const detail = errorText(err, t("notifications.routing.createError"));
      setError({ title: t("notifications.routing.createError"), detail });
      toast({ kind: "error", title: t("notifications.routing.createError"), description: detail });
    } finally {
      setPolicyBusy(false);
    }
  }

  async function saveChannel(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canWrite || channelBusy) return;
    setChannelBusy(true);
    setError(null);
    const channelType = channelForm.channelType.trim();
    try {
      const request: NotificationChannelRequest = {
        id: channelType as NotificationChannelRequest["id"],
        channel_type: channelType as NotificationChannelRequest["channel_type"],
        label: channelForm.label.trim() || undefined,
        endpoint_url: channelForm.endpointUrl.trim(),
        credential_ref: channelForm.credentialRef.trim() || undefined,
        enabled: channelForm.enabled,
      };
      const saved = editingChannel
        ? await api.updateNotificationChannel(editingChannel.id, { ...request, edit_revision: editingChannel.edit_revision })
        : await api.createNotificationChannel(request);
      resetTest({ ...initialTestForm, channelId: saved.id });
      queryClient.setQueryData(channelQueryKey, { items: upsertChannel(channels, saved) });
      void queryClient.invalidateQueries({ queryKey: channelQueryKey, refetchType: "none" });
      setChannelForm(initialChannelForm);
      setEditingChannel(null);
      setChannelDialogOpen(false);
      toast({ kind: "success", title: t("notifications.channels.saved"), description: saved.label });
      setMissingSecret("");
      void checkChannelSecret(request.credential_ref);
    } catch (err) {
      const detail = errorText(err, t("notifications.channels.saveError"));
      setError({ title: t("notifications.channels.saveError"), detail });
      toast({ kind: "error", title: t("notifications.channels.saveError"), description: detail });
    } finally {
      setChannelBusy(false);
    }
  }

  /** A channel is saved with the name of its secret only. Look whether the secret is there. */
  async function checkChannelSecret(reference: string | undefined) {
    const name = reference?.startsWith("secret://") ? reference.slice("secret://".length) : "";
    if (!name || !hasPermission(user, "secrets:read")) return;
    try {
      const page = await api.secretPage({ query: name, limit: 100 });
      if (!page.items.some((secret) => secret.name === name)) setMissingSecret(name);
    } catch {
      // The channel is saved either way. Delivery reports a secret that cannot be read.
    }
  }

  function editChannel(channel: NotificationChannel) {
    setEditingChannel(channel);
    setChannelForm({ channelType: channel.id, label: channel.label, endpointUrl: "", credentialRef: "", enabled: channel.enabled });
    setChannelDialogOpen(true);
  }

  function editPolicy(policy: NotificationRoutingPolicy) {
    setEditingPolicy(policy);
    setPolicyForm({
      name: policy.name,
      scopeKind: policy.scope_kind,
      scopeRef: policy.scope_ref ?? "",
      ownerRef: policy.owner_ref ?? "",
      ownerEmail: policy.owner_email ?? "",
      digestInterval: String(policy.digest_interval_seconds),
      defaultChannels: joinChannels(policy.default_channels),
      criticalChannels: joinChannels(policyChannels(policy, "critical")),
      warningChannels: joinChannels(policyChannels(policy, "warning")),
      lowChannels: joinChannels(policyChannels(policy, "low")),
    });
    setRoutePreview(null);
    setActiveView("routing");
  }

  async function deleteChannel() {
    if (!canWrite || !deleteChannelTarget || deleteConfirmation !== deleteChannelTarget.label) return;
    setChannelBusy(true);
    setError(null);
    try {
      await api.deleteNotificationChannel(deleteChannelTarget.id);
      resetTest(initialTestForm);
      await queryClient.invalidateQueries({ queryKey: channelQueryKey });
      toast({ kind: "success", title: t("notifications.channels.deleted"), description: deleteChannelTarget.label });
      setDeleteChannelTarget(null);
      setDeleteConfirmation("");
    } catch (err) {
      setError({ title: t("notifications.channels.deleteError"), detail: errorText(err, t("notifications.channels.deleteError")) });
    } finally {
      setChannelBusy(false);
    }
  }

  async function deletePolicy() {
    if (!canWrite || !deletePolicyTarget || deleteConfirmation !== deletePolicyTarget.name) return;
    setPolicyBusy(true);
    setError(null);
    try {
      await api.deleteNotificationRoutingPolicy(deletePolicyTarget.id);
      queryClient.setQueryData(policyQueryKey, { items: policies.filter((policy) => policy.id !== deletePolicyTarget.id) });
      void queryClient.invalidateQueries({ queryKey: policyQueryKey, refetchType: "none" });
      toast({ kind: "success", title: t("notifications.routing.policyDeleted"), description: deletePolicyTarget.name });
      setDeletePolicyTarget(null);
      setDeleteConfirmation("");
    } catch (err) {
      setError({ title: t("notifications.routing.deleteError"), detail: errorText(err, t("notifications.routing.deleteError")) });
    } finally {
      setPolicyBusy(false);
    }
  }

  const configuredChannels = channels.filter(channelReady);
  const routeStates = policies.map((policy) => policyAvailability(policy, channels).state);
  const noneAvailable = routeStates.every((state) => state === "unrouted");
  const hasGaps = routeStates.some((state) => state !== "ready");
  const deliveryProblems = notifications.filter(deliveryProblem);
  const hasHeld = deliveryProblems.some(heldExpiry);
  const waitingCount = deliveryProblems.filter(retryingDelivery).length;
  const stoppedCount = deliveryProblems.length - waitingCount;
  const summaryTitle = loading
    ? t("notifications.design.checking")
    : loadFailed
      ? t("notifications.design.unavailable")
      : hasHeld
        ? t("notifications.failure.heldTitle")
        : waitingCount > 0
          ? t("notifications.failure.retryTitle")
          : deliveryProblems.length === 1
            ? t("notifications.design.oneFailedTitle")
            : deliveryProblems.length > 1
              ? t("notifications.design.manyFailedTitle", { count: String(deliveryProblems.length) })
              : configuredChannels.length === 0
                ? t("notifications.design.noChannelTitle")
                : policies.length === 0
                  ? t("notifications.design.noRuleTitle")
                  : noneAvailable
                    ? t("notifications.design.unroutedTitle")
                    : hasGaps
                      ? t("notifications.design.partialTitle")
                      : t("notifications.design.readyTitle");
  const summaryBody = loading
    ? t("notifications.design.checkingBody")
    : loadFailed
      ? t("notifications.design.unavailableBody")
      : hasHeld
        ? t("notifications.failure.heldBody")
        : waitingCount > 0
          ? t("notifications.failure.retryBody")
          : deliveryProblems.length > 0
            ? t("notifications.design.failedBody")
            : configuredChannels.length === 0
              ? t("notifications.design.noChannelBody")
              : policies.length === 0
                ? t("notifications.design.noRuleBody")
                : noneAvailable
                  ? t("notifications.design.unroutedBody")
                  : hasGaps
                    ? t("notifications.design.partialBody")
                    : t("notifications.design.readyBody");
  const actionHelp = loading
    ? t("notifications.design.addChecking")
    : loadFailed
      ? t("notifications.design.addUnavailable")
      : t("notifications.design.addHelp");

  async function testChannel(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const channelId = selectedTestChannel(channels, testForm)?.id;
    if (!channelId || !canWrite || testBusy || channelQuery.error || channelQuery.fetching) return;
    const version = ++testVersion.current;
    setTestResult(null);
    setTestBusy(true);
    setError(null);
    try {
      const result = await api.testNotificationChannel(channelId, {
        severity: testForm.severity,
        subject: testForm.subject.trim() || undefined,
        credential_ref: testForm.credentialRef.trim() || undefined,
      });
      if (version !== testVersion.current) return;
      if (
        result.channel_id !== channelId ||
        result.status !== "queued" ||
        result.destination !== "notification.test" ||
        !Number.isSafeInteger(result.outbox_id) ||
        result.outbox_id <= 0
      ) {
        setError({ title: t("notifications.routing.testError"), detail: t("notifications.test.unknown") });
        return;
      }
      setTestResult(result);
      void queryClient.invalidateQueries({ queryKey: notificationQueryKey });
      toast({ kind: "success", title: t("notifications.routing.testQueued"), description: `${result.channel_id} #${result.outbox_id}` });
    } catch (err) {
      if (version !== testVersion.current) return;
      const detail = errorText(err, t("notifications.routing.testError"));
      setError({ title: t("notifications.routing.testError"), detail });
      toast({ kind: "error", title: t("notifications.routing.testError"), description: detail });
    } finally {
      setTestBusy(false);
    }
  }

  async function previewRoute() {
    if (!canWrite) return;
    setPreviewBusy(true);
    setError(null);
    try {
      const preview = await api.previewNotificationRoutingPolicy(notificationRoutingPolicyRequest(policyForm, editingPolicy));
      setRoutePreview(preview);
    } catch (err) {
      setError({ title: t("notifications.routing.previewFailed"), detail: errorText(err, t("notifications.routing.previewFailedDetail")) });
    } finally {
      setPreviewBusy(false);
    }
  }

  return (
    <section aria-labelledby="notifications-heading" className="space-y-4">
      <PageHeader
        title={t("notifications.design.title")}
        titleId="notifications-heading"
        description={t("notifications.design.answer")}
        technicalDetails={t("notifications.design.technicalDetails")}
        actions={
          <Button
            type="button"
            aria-describedby="add-channel-action-help"
            disabled={loading || loadFailed || !canWrite}
            onClick={() => {
              setEditingChannel(null);
              setChannelForm(initialChannelForm);
              setChannelDialogOpen(true);
            }}
          >
            {t("notifications.design.addChannel")}
          </Button>
        }
      />
      <OwnerRoleRequests />
      {channelQuery.data && channelQuery.data.links_work === false && channels.some((channel) => channel.configured) ? (
        <p className="ui-panel border-status-warning/40 p-comfortable text-sm" role="note">
          {t("notifications.links.notSet")}
        </p>
      ) : null}

      {fromMail && !selectedDetail ? (
        reference && detailQuery.loading ? (
          <LoadingState>{t("notifications.loading")}</LoadingState>
        ) : (
          <ErrorState title={t("notifications.mail.unconfirmed")}>
            <p>{t("notifications.mail.help")}</p>
            <div className="mt-2 flex flex-wrap gap-2">
              {reference && (
                <Button variant="outline" onClick={detailQuery.refetch} disabled={detailQuery.fetching}>
                  {t("notifications.mail.retry")}
                </Button>
              )}
              <Button variant="ghost" onClick={closeDetails}>
                {t("notifications.mail.inbox")}
              </Button>
            </div>
          </ErrorState>
        )
      ) : null}
      {!fromMail && canWrite && !notificationQuery.error && notificationQuery.data?.next_reply ? (
        <NextExpiryReply key={notificationQuery.data.next_reply.id} notification={notificationQuery.data.next_reply} onReview={openDetails} />
      ) : null}

      <section aria-labelledby="delivery-summary-heading" className="ui-panel grid gap-4 p-comfortable">
        <div className="grid gap-1">
          <h2 id="delivery-summary-heading" className="text-title font-semibold">
            {summaryTitle}
          </h2>
          <p className="max-w-3xl text-body">{summaryBody}</p>
          {!loading && !loadFailed ? (
            <p className="text-caption text-muted-foreground">{t("notifications.pagination.scope", { count: notifications.length })}</p>
          ) : null}
          <p id="add-channel-action-help" className="max-w-3xl text-caption text-muted-foreground">
            {canWrite ? actionHelp : t("notifications.center.readOnly")}
          </p>
        </div>

        {!loading && !loadFailed ? (
          <dl className={waitingCount > 0 && stoppedCount > 0 ? "grid gap-3 sm:grid-cols-2 lg:grid-cols-4" : "grid gap-3 sm:grid-cols-3"}>
            <DeliveryCount label={channelCountLabel(t, configuredChannels.length)} />
            <DeliveryCount label={ruleCountLabel(t, policies.length)} />
            {waitingCount > 0 && <DeliveryCount label={t("notifications.failure.retryCount", { count: waitingCount })} tone="critical" />}
            {(stoppedCount > 0 || waitingCount === 0) && (
              <DeliveryCount
                label={
                  hasHeld
                    ? t("notifications.failure.deliveryIssues", { count: stoppedCount })
                    : waitingCount > 0
                      ? t("notifications.failure.stoppedCount", { count: stoppedCount })
                      : failedCountLabel(t, stoppedCount)
                }
                tone={stoppedCount > 0 ? "critical" : "neutral"}
              />
            )}
          </dl>
        ) : null}

        {!loading && !loadFailed && policies.length > 0 ? <RoutingPreview policies={policies} channels={channels} /> : null}
      </section>

      {(error || loadError) && <ErrorState title={(error || loadError)!.title}>{(error || loadError)!.detail}</ErrorState>}
      {missingSecret && (
        <p role="alert" className="ui-panel flex flex-wrap items-center gap-x-3 gap-y-1 border-status-warning/40 p-comfortable text-sm">
          <span>{t("notifications.channels.secretMissing", { name: missingSecret })}</span>
          <Link to="/secrets" className="font-semibold text-brand-accent underline">
            {t("notifications.channels.makeSecret")}
          </Link>
        </p>
      )}

      <section aria-label={t("notifications.center.views")} className="ui-panel p-comfortable">
        <AlertCenterTabs
          active={activeView}
          onChange={setActiveView}
          failureCount={deliveryProblems.length}
          attentionCount={meaningfulAttention(notifications).length}
        />

        {activeView === "attention" || activeView === "failures" || activeView === "history" ? (
          <nav aria-label={t("notifications.pagination.label")} className="my-3 flex flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={loading || Boolean(busyId)}
              onClick={() => {
                setNotificationPrevious([]);
                setNotificationCursor("");
                if (!notificationCursor) notificationQuery.refetch();
              }}
            >
              {t("notifications.pagination.latest")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={loading || Boolean(busyId) || notificationPrevious.length === 0}
              onClick={() => {
                setNotificationCursor(notificationPrevious[notificationPrevious.length - 1]);
                setNotificationPrevious(notificationPrevious.slice(0, -1));
              }}
            >
              {t("notifications.pagination.newer")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={loading || Boolean(busyId) || Boolean(notificationQuery.error) || !notificationQuery.data?.next_cursor}
              onClick={() => {
                if (!notificationQuery.data?.next_cursor) return;
                setNotificationPrevious([...notificationPrevious, notificationCursor]);
                setNotificationCursor(notificationQuery.data.next_cursor);
              }}
            >
              {t("notifications.pagination.older")}
            </Button>
          </nav>
        ) : null}

        {activeView === "attention" ? (
          <AlertCenterPanel view="attention">
            {loading ? (
              <LoadingState>{t("notifications.loading")}</LoadingState>
            ) : (
              <NeedsAttention
                notifications={notifications}
                busyId={busyId}
                onDetails={(notification) => void openDetails(notification)}
                onRequeue={(notification) => void requeue(notification)}
              />
            )}
          </AlertCenterPanel>
        ) : null}

        {activeView === "routing" ? (
          <AlertCenterPanel view="routing">
            <div className="grid min-w-0 grid-cols-1 gap-4">
              <ViewIntroduction view="routing" />
              {!policyQuery.loading && !policyQuery.error && !channelQuery.loading && !channelQuery.error ? (
                <SavedRoute policies={policies} channels={channels} />
              ) : null}
              <RoutingPolicyAuthoring
                channels={channels}
                policies={policies}
                policyForm={policyForm}
                policyBusy={policyBusy}
                routePreview={routePreview}
                previewBusy={previewBusy}
                onPolicyFormChange={(next) => {
                  setPolicyForm(next);
                  setRoutePreview(null);
                }}
                onSavePolicy={(event) => void savePolicy(event)}
                onPreviewRoute={() => void previewRoute()}
                editingPolicy={editingPolicy}
                onEditPolicy={editPolicy}
                onCancelEdit={() => {
                  setEditingPolicy(null);
                  setPolicyForm(initialPolicyForm);
                  setRoutePreview(null);
                }}
                onDeletePolicy={(policy) => {
                  setDeletePolicyTarget(policy);
                  setDeleteConfirmation("");
                }}
              />
            </div>
          </AlertCenterPanel>
        ) : null}

        {activeView === "channels" ? (
          <AlertCenterPanel view="channels">
            <div className="grid gap-4">
              <ViewIntroduction view="channels" />
              <ChannelCatalog
                channels={channels}
                error={channelError}
                onEdit={editChannel}
                onDelete={(channel) => {
                  setDeleteChannelTarget(channel);
                  setDeleteConfirmation("");
                }}
              />
              {canWrite ? (
                <ChannelTestForm
                  channels={channelError ? [] : channels}
                  form={testForm}
                  busy={testBusy || channelQuery.fetching}
                  result={testResult}
                  onFormChange={resetTest}
                  onSubmit={(event) => void testChannel(event)}
                />
              ) : (
                <p>{t("notifications.channels.readOnly")}</p>
              )}
            </div>
          </AlertCenterPanel>
        ) : null}

        {activeView === "failures" || activeView === "history" ? (
          <AlertCenterPanel view={activeView}>
            <div className="grid gap-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <ViewIntroduction view={activeView} />
                <Button type="button" variant="outline" onClick={refreshAlertCenter} disabled={loading}>
                  <RefreshCw className={loading ? "h-4 w-4 animate-spin" : "h-4 w-4"} aria-hidden="true" />
                  {translateNow("source.refresh.0e91610117")}
                </Button>
              </div>
              <div className="grid gap-3 rounded-control border border-border bg-muted/20 p-3 lg:grid-cols-[minmax(12rem,16rem)_minmax(12rem,16rem)_1fr]">
                <Field label={t("notifications.filter.type")}>
                  {(control) => (
                    <Select {...control} aria-label={t("notifications.filter.type")} value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)}>
                      <option value="">{t("notifications.filter.typeAll")}</option>
                      {typeOptions.map((type) => (
                        <option key={type} value={type}>
                          {type}
                        </option>
                      ))}
                    </Select>
                  )}
                </Field>
                <Field label={t("notifications.filter.status")}>
                  {(control) => (
                    <Select
                      {...control}
                      aria-label={t("notifications.filter.status")}
                      value={statusFilter}
                      onChange={(event) => setStatusFilter(event.target.value as "" | NotificationStatus)}
                    >
                      {statusOptions.map((option) => (
                        <option key={option.value || "all"} value={option.value}>
                          {t(option.labelKey)}
                        </option>
                      ))}
                    </Select>
                  )}
                </Field>
                <div className="flex items-end justify-between gap-3 text-sm text-muted-foreground">
                  <span>{t("notifications.count.total", { count: filteredNotifications.length })}</span>
                  <span>{t("notifications.count.unread", { count: unreadCount })}</span>
                </div>
              </div>
              {loading ? (
                <LoadingState>{t("notifications.loading")}</LoadingState>
              ) : filteredNotifications.length === 0 ? (
                <EmptyState title={t("notifications.design.emptyDeliveryTitle")}>{t("notifications.design.emptyDeliveryBody")}</EmptyState>
              ) : (
                <NotificationsTable
                  notifications={filteredNotifications}
                  busyId={busyId}
                  onMarkRead={(notification) => void markRead(notification)}
                  onRequeue={(notification) => void requeue(notification)}
                  onDetails={(notification) => void openDetails(notification)}
                />
              )}
            </div>
          </AlertCenterPanel>
        ) : null}
      </section>

      <Dialog
        open={channelDialogOpen}
        onClose={() => {
          setChannelDialogOpen(false);
          setEditingChannel(null);
          setChannelForm(initialChannelForm);
        }}
        titleId="add-notification-channel-heading"
        descriptionId="add-notification-channel-description"
        initialFocusRef={channelDialogHeadingRef}
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(94vw,48rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        <div className="grid min-w-0 gap-4">
          <div>
            <h2 ref={channelDialogHeadingRef} id="add-notification-channel-heading" className="text-title font-semibold" tabIndex={-1}>
              {editingChannel ? t("notifications.channels.editHeading") : t("notifications.design.addChannel")}
            </h2>
            <p id="add-notification-channel-description" className="mt-1 max-w-3xl text-sm text-muted-foreground">
              {t("notifications.design.addDialogHelp")}
            </p>
          </div>
          <ChannelAuthoring
            form={channelForm}
            busy={channelBusy}
            embedded
            editing={editingChannel}
            onCancel={() => {
              setChannelDialogOpen(false);
              setEditingChannel(null);
              setChannelForm(initialChannelForm);
            }}
            onFormChange={setChannelForm}
            onSaveChannel={(event) => void saveChannel(event)}
          />
        </div>
      </Dialog>

      <Dialog open={deleteChannelTarget !== null} onClose={() => setDeleteChannelTarget(null)} titleId="delete-notification-channel-heading">
        {deleteChannelTarget ? (
          <div className="grid gap-4 *:min-w-0">
            <h2 id="delete-notification-channel-heading" className="text-title font-semibold">
              {t("notifications.channels.deleteHeading")}
            </h2>
            <p>{t("notifications.channels.deleteReview", { name: deleteChannelTarget.label, id: deleteChannelTarget.id })}</p>
            <p className="text-sm">
              {t(
                deleteChannelTarget.server_fallback_configured === true
                  ? "notifications.channels.restoreServer"
                  : deleteChannelTarget.server_fallback_configured === false
                    ? "notifications.channels.noFallback"
                    : "notifications.channels.fallbackUnknown",
              )}
            </p>
            <Field label={t("notifications.design.confirmName", { name: deleteChannelTarget.label })}>
              {(control) => <Input {...control} value={deleteConfirmation} onChange={(event) => setDeleteConfirmation(event.target.value)} />}
            </Field>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setDeleteChannelTarget(null)}>
                {t("notifications.design.cancel")}
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={channelBusy || deleteConfirmation !== deleteChannelTarget.label}
                onClick={() => void deleteChannel()}
              >
                {t("notifications.channels.delete")}
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>

      <Dialog open={deletePolicyTarget !== null} onClose={() => setDeletePolicyTarget(null)} titleId="delete-notification-policy-heading">
        {deletePolicyTarget ? (
          <div className="grid gap-4 *:min-w-0">
            <h2 id="delete-notification-policy-heading" className="text-title font-semibold">
              {t("notifications.routing.deleteHeading")}
            </h2>
            <p>{t("notifications.routing.deleteReview", { name: deletePolicyTarget.name, id: deletePolicyTarget.id })}</p>
            <Field label={t("notifications.design.confirmName", { name: deletePolicyTarget.name })}>
              {(control) => <Input {...control} value={deleteConfirmation} onChange={(event) => setDeleteConfirmation(event.target.value)} />}
            </Field>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setDeletePolicyTarget(null)}>
                {t("notifications.design.cancel")}
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={policyBusy || deleteConfirmation !== deletePolicyTarget.name}
                onClick={() => void deletePolicy()}
              >
                {t("notifications.routing.delete")}
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>

      {detail && (
        <Dialog
          open
          onClose={closeDetails}
          titleId="notification-detail-heading"
          descriptionId="notification-detail-description"
          initialFocusRef={detailHeadingRef}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 ref={detailHeadingRef} id="notification-detail-heading" className="text-title font-semibold" tabIndex={-1}>
              {translateNow("source.notification.value1.81c16a52a8", { value1: detail.id })}
            </h2>
            <p id="notification-detail-description" className="mt-1 text-sm text-muted-foreground">
              {translateNow("source.created.d70b9e24bc")} {formatDateTime(detail.created_at)}{" "}
              {translateNow("source.full.delivery.subject.ownership.and.routin.32d5733727")}
            </p>
          </header>
          <div className="grid gap-4 p-5">
            {detailQuery.error || differentNotice ? (
              <ErrorState title={t("notifications.receipts.loadError")}>
                <Button variant="ghost" onClick={detailQuery.refetch}>
                  {t("notifications.receipts.retry")}
                </Button>
              </ErrorState>
            ) : null}
            {detail.site_closed ? <p className="text-sm">{t("notifications.siteClosed")}</p> : null}
            {detail.response && !detail.site_closed ? (
              <ExpiryResponsePanel
                key={detail.id}
                notification={detail}
                onFollow={async (id) => {
                  const row = await api.notification(id);
                  queryClient.setQueryData(["alert-center", "detail", id], row);
                  openDetails(row);
                }}
              />
            ) : null}
            {canAudit &&
            verifiedDetail?.kind === "certificate.expiry" &&
            verifiedDetail.response &&
            verifiedDetail.certificate_id &&
            verifiedDetail.certificate_id === selectedDetail?.certificate_id &&
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(verifiedDetail.certificate_id) ? (
              <Link
                className="text-sm font-medium text-primary underline underline-offset-4"
                to={"/audit?" + new URLSearchParams({ type: "notification.expiry.response", q: '"certificate_id":"' + verifiedDetail.certificate_id + '"' })}
              >
                {t("notifications.context.expiryHistory")}
              </Link>
            ) : null}
            {canAudit && verifiedDetail?.has_retry_history && /^[1-9][0-9]*$/.test(detail.id) ? (
              <Link
                className="text-sm font-medium text-primary underline underline-offset-4"
                to={`/audit?${new URLSearchParams({ type: "notification.retry.requested", q: `"notification_id":"${detail.id}"` })}`}
              >
                {t("notifications.context.retryHistory")}
              </Link>
            ) : null}
            {canReadOwners &&
            verifiedDetail?.owner_id &&
            verifiedDetail.owner_id === selectedDetail?.owner_id &&
            /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(verifiedDetail.owner_id) ? (
              <Link
                className="text-sm font-medium text-primary underline underline-offset-4"
                to={`/owners?owner=${encodeURIComponent(verifiedDetail.owner_id)}`}
              >
                {t("assistant.read.openOwner")}
              </Link>
            ) : null}
            {findingID ? (
              <Link className="text-sm font-medium text-primary underline underline-offset-4" to={`/discovery?finding_id=${encodeURIComponent(findingID)}`}>
                {t("notifications.context.reviewFinding")}
              </Link>
            ) : null}
            {canReadOwners && (canAssignOwners || canReadOwnershipInventory) && detail.kind === "certificate.expiry" && detail.certificate_id ? (
              <Link
                className="text-sm font-medium text-primary underline underline-offset-4"
                to={`/owners?certificate=${encodeURIComponent(detail.certificate_id)}`}
              >
                {t(canAssignOwners ? "notifications.context.reviewOwner" : "notifications.context.readOwner")}
              </Link>
            ) : null}
            {detail.identity_id ? (
              <Link
                className="text-sm font-medium text-primary underline underline-offset-4"
                to={`/identities?identity=${encodeURIComponent(detail.identity_id)}`}
              >
                {t("notifications.context.openIdentity")}
              </Link>
            ) : null}
            {detail.kind === "approval.requested" ? <ApprovalNotice notification={detail} detailed /> : null}
            <section aria-label={translateNow("source.delivery.52bfe584a5")}>
              <h3 className="text-sm font-semibold">{translateNow("source.delivery.52bfe584a5")}</h3>
              <dl className="mt-2 grid gap-2 text-sm">
                <NotificationDetailRow term="Destination">{detail.destination}</NotificationDetailRow>
                <NotificationDetailRow term="Status">
                  {stoppedDetail === "notifications.siteClosed" ? (
                    <StatusBadge vocabulary="delivery" value="closed" />
                  ) : (
                    <StatusBadge
                      value={detail.status}
                      label={
                        stoppedDetail
                          ? t("notifications.failure.stopped")
                          : detail.waiting_for_channel
                            ? t("notifications.failure.waitingChannel")
                            : detail.status
                      }
                      tone={stoppedDetail ? "neutral" : statusTone(detail.status)}
                    />
                  )}
                </NotificationDetailRow>
                <NotificationDetailRow term="Attempts">
                  {detail.waiting_for_channel
                    ? "-"
                    : translateNow("source.value1.value2.9539417d74", { value1: detail.attempts, value2: maxNotificationAttempts })}
                </NotificationDetailRow>
                <NotificationDetailRow term="Delivered at">{detail.delivered_at ? formatDateTime(detail.delivered_at) : "-"}</NotificationDetailRow>
                <NotificationDetailRow term="Read at">{detail.read_at ? formatDateTime(detail.read_at) : "-"}</NotificationDetailRow>
                <NotificationDetailRow term="Last error">
                  {detail.last_error ? (
                    <div className="grid gap-1">
                      {stoppedDetail ? (
                        <span>{t(stoppedDetail)}</span>
                      ) : (
                        <span className="wrap-break-word font-medium text-risk-critical">
                          {mailFailureKey(detail.last_error)
                            ? channelReason(t, { class: detail.last_error, target: detail.failure_target, detail: detail.failure_detail })
                            : detail.last_error}
                        </span>
                      )}
                      <NotificationFailureHelp alert={detail} />
                    </div>
                  ) : (
                    <span className="text-muted-foreground">-</span>
                  )}
                </NotificationDetailRow>
                <NotificationDetailRow term="Idempotency key" mono>
                  {detail.idempotency_key || "-"}
                </NotificationDetailRow>
              </dl>
            </section>
            <section aria-label={translateNow("source.subject.6897128384")}>
              <h3 className="text-sm font-semibold">{translateNow("source.subject.6897128384")}</h3>
              <dl className="mt-2 grid gap-2 text-sm">
                <NotificationDetailRow term="Subject">{detail.subject || "-"}</NotificationDetailRow>
                <NotificationDetailRow term="Detail">
                  {detail.destination === "notification.expiry_owner"
                    ? t("notifications.expiry.message", { text: detail.detail || "-" })
                    : detail.detail || "-"}
                </NotificationDetailRow>
                {detail.kind !== "approval.requested" || detail.certificate_id ? (
                  <NotificationDetailRow term="Certificate" mono>
                    {detail.certificate_id || "-"}
                  </NotificationDetailRow>
                ) : null}
                {detail.kind !== "approval.requested" || detail.serial ? (
                  <NotificationDetailRow term="Serial" mono>
                    {detail.serial || "-"}
                  </NotificationDetailRow>
                ) : null}
                {detail.kind !== "approval.requested" || detail.not_after ? (
                  <NotificationDetailRow term={detail.deployment_recorded_at ? t("notifications.context.historicalDeadline") : "Not after"}>
                    {detail.not_after ? formatDateTime(detail.not_after) : t("notifications.center.noDeadline")}
                  </NotificationDetailRow>
                ) : null}
                {detail.deployment_recorded_at || detail.deployment_receipt_id || detail.certificate_fingerprint ? (
                  <>
                    {detail.deployment_recorded_at ? (
                      <NotificationDetailRow term={t("notifications.context.recordedAt")}>
                        {formatDateTime(detail.deployment_recorded_at)}
                      </NotificationDetailRow>
                    ) : null}
                    {detail.deployment_receipt_id ? (
                      <NotificationDetailRow term={t("notifications.context.receipt")} mono>
                        {detail.deployment_receipt_id}
                      </NotificationDetailRow>
                    ) : null}
                    {detail.certificate_fingerprint ? (
                      <NotificationDetailRow term={t("notifications.context.fingerprint")} mono>
                        {detail.certificate_fingerprint}
                      </NotificationDetailRow>
                    ) : null}
                    {detail.deployment_recorded_at ? (
                      <div className="min-w-0 text-sm text-muted-foreground">
                        <dt className="sr-only">{t("notifications.context.recordedAt")}</dt>
                        <dd>{t("notifications.context.historicalHelp")}</dd>
                      </div>
                    ) : null}
                  </>
                ) : null}
                {detail.kind === "identity.renewal_failed" ? (
                  <>
                    <NotificationDetailRow term={t("notifications.context.failedJob")}>
                      {detail.renewal_job_id ? String(detail.renewal_job_id) : t("notifications.context.executionUnknown")}
                    </NotificationDetailRow>
                    <NotificationDetailRow term={t("notifications.context.failedAttempt")}>
                      {detail.renewal_attempt ? String(detail.renewal_attempt) : t("notifications.context.executionUnknown")}
                    </NotificationDetailRow>
                    <NotificationDetailRow term={t("notifications.context.run")}>
                      {detail.rotation_run_id ? (
                        <Link
                          className="font-medium text-primary underline underline-offset-4"
                          to={`/operations?run=${encodeURIComponent(detail.rotation_run_id)}`}
                        >
                          {t("notifications.context.openRun")}
                        </Link>
                      ) : (
                        t("notifications.context.executionUnknown")
                      )}
                    </NotificationDetailRow>
                  </>
                ) : null}
                {detail.kind !== "approval.requested" || detail.threshold_days != null ? (
                  <NotificationDetailRow term="Threshold days">{detail.threshold_days != null ? String(detail.threshold_days) : "-"}</NotificationDetailRow>
                ) : null}
              </dl>
            </section>
            {detailQuery.loading ? (
              <LoadingState>{t("notifications.receipts.loading")}</LoadingState>
            ) : verifiedDetail ? (
              <DeliveryReceipts deliveries={verifiedDetail.deliveries} />
            ) : null}
            {detail.kind !== "approval.requested" || detail.owner_id || detail.owner_name || detail.owner_email ? (
              <section aria-labelledby="notification-ownership-title">
                <h3 id="notification-ownership-title" className="text-sm font-semibold">
                  {t(detail.kind === "certificate.expiry" ? "notifications.expiry.previousOwner" : "parity.ownership_3e90e4")}
                </h3>
                <dl className="mt-2 grid gap-2 text-sm">
                  <NotificationDetailRow term="Owner">{detail.owner_name || "-"}</NotificationDetailRow>
                  <NotificationDetailRow term="Owner email">{detail.owner_email || "-"}</NotificationDetailRow>
                  <NotificationDetailRow term="Owner ID" mono>
                    {detail.owner_id || "-"}
                  </NotificationDetailRow>
                </dl>
              </section>
            ) : null}
            {detail.certificate_id && (detail.destination === "notification.expiry" || detail.destination === "notification.expiry_owner") ? (
              <ExpiryCaseHistory certificateId={detail.certificate_id} />
            ) : null}
            <section aria-label={t("parity.routing_7d15dd")}>
              <h3 className="text-sm font-semibold">{t("parity.routing_7d15dd")}</h3>
              <dl className="mt-2 grid gap-2 text-sm">
                <NotificationDetailRow term={t("notifications.receipts.requestedPolicy")} mono>
                  {detail.destination === "notification.expiry_owner"
                    ? t("notifications.expiry.individualRoute")
                    : detail.routing_policy_id || t("notifications.context.routingNotRetained")}
                </NotificationDetailRow>
                <NotificationDetailRow term="Kind">{detail.kind || "-"}</NotificationDetailRow>
                <NotificationDetailRow term="Severity">
                  {detail.severity ? (
                    <StatusBadge value={detail.severity} label={detail.severity} tone={severityTone(detail.severity)} />
                  ) : (
                    <span className="text-muted-foreground">-</span>
                  )}
                </NotificationDetailRow>
                <NotificationDetailRow term="Escalation recipients">
                  {detail.escalation_recipients?.length ? (
                    <ul className="grid gap-1">
                      {detail.escalation_recipients.map((recipient, index) => (
                        <li key={`${recipient.subject}-${index}`}>
                          <span className="text-muted-foreground">{recipient.kind}: </span>
                          {recipientLabel(recipient)}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <span className="text-muted-foreground">-</span>
                  )}
                </NotificationDetailRow>
              </dl>
            </section>
          </div>
          <div className="flex justify-end border-t border-border px-5 py-4">
            <Button type="button" variant="outline" onClick={closeDetails}>
              {translateNow("source.close.7d9eb7acb1")}
            </Button>
          </div>
        </Dialog>
      )}
      <TicketsPanel />
    </section>
  );
}

function ChannelCatalog({
  channels,
  error,
  onEdit,
  onDelete,
}: {
  channels: NotificationChannel[];
  error: string | null;
  onEdit: (channel: NotificationChannel) => void;
  onDelete: (channel: NotificationChannel) => void;
}) {
  const { t, formatDate } = useTranslation();
  const canWrite = useCan("notifications:write");
  if (error) return <ErrorState title={t("notifications.channels.unavailableTitle")}>{error}</ErrorState>;
  if (channels.length === 0) return null;
  const alone = channels.filter(channelReady).length === 1;
  const configuredLabel = t("notifications.channels.configured");
  const unconfiguredLabel = t("notifications.channels.unconfigured");
  const disabledLabel = t("notifications.channels.disabled");
  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-base font-semibold">{t("notifications.channels.heading")}</h2>
        <span className="text-sm text-muted-foreground">{t("notifications.channels.configuredCount", { count: channels.filter(channelReady).length })}</span>
      </div>
      {alone && <p className="text-sm text-muted-foreground">{t("notifications.channel.secondChannel")}</p>}
      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
        {channels.map((channel) => {
          const ready = channelReady(channel);
          const savedOff = channel.source === "tenant" && channel.enabled === false;
          const status = ready ? "configured" : savedOff || channel.configured ? "disabled" : "unconfigured";
          const label = ready ? configuredLabel : status === "disabled" ? disabledLabel : unconfiguredLabel;
          return (
            <div key={channel.id} className="rounded-control border border-border bg-background p-3">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium">{channel.label}</p>
                  <p className="truncate text-xs text-muted-foreground">{channel.category}</p>
                </div>
                <StatusBadge value={status} label={label} tone="neutral" />
              </div>
              <p className="mt-2 truncate text-xs text-muted-foreground" title={channel.delivery}>
                {channel.delivery}
              </p>
              {savedOff && <p className="mt-2 text-xs">{t("notifications.channels.savedOff")}</p>}
              {channel.delivery_problem && (
                <p className="mt-2 text-xs text-status-warning" role="alert">
                  {t("notifications.channel.problem", {
                    date: formatDate(channel.delivery_problem.since),
                    count: channel.delivery_problem.waiting,
                    reason: channelReason(t, channel.delivery_problem),
                  })}
                </p>
              )}
              {canWrite && channel.source === "tenant" ? (
                <div className="mt-3 flex gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    aria-label={t("notifications.design.editNamed", { name: channel.label })}
                    onClick={() => onEdit(channel)}
                  >
                    {t("notifications.design.edit")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    aria-label={t("notifications.design.deleteNamed", { name: channel.label })}
                    onClick={() => onDelete(channel)}
                  >
                    {t("notifications.design.delete")}
                  </Button>
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function DeliveryCount({ label, tone = "neutral" }: { label: string; tone?: "neutral" | "critical" }) {
  const { t } = useTranslation();
  return (
    <div className={`rounded-control border p-3 ${tone === "critical" ? "border-status-critical/30 bg-status-critical/10" : "border-border bg-muted/20"}`}>
      <dt className="sr-only">{t("notifications.design.deliveryStatusCount")}</dt>
      <dd className={`text-body font-semibold ${tone === "critical" ? "text-status-critical" : "text-foreground"}`}>{label}</dd>
    </div>
  );
}

function RoutingPreview({ policies, channels }: { policies: NotificationRoutingPolicy[]; channels: NotificationChannel[] }) {
  const { t } = useTranslation();
  const more = useShowMore(policies, 3);
  const canWrite = useCan("notifications:write");
  const scopes = {
    manual: t("notifications.routing.levelManual"),
    global: t("notifications.routing.levelGlobal"),
    asset: t("notifications.routing.levelAsset"),
    owner: t("notifications.routing.levelOwner"),
    workspace: t("notifications.routing.levelWorkspace"),
  };
  return (
    <section aria-label={t("notifications.design.routingPreview")} className="grid gap-2 rounded-control border border-border bg-muted/20 p-4">
      <p className="text-caption font-semibold text-muted-foreground">{t("notifications.design.routingPreview")}</p>
      <p className="text-sm">{t(canWrite ? "notifications.design.testProof" : "notifications.design.readerProof")}</p>
      {policies.some((policy) => policy.scope_kind === "manual") ? <p className="text-sm">{t("notifications.design.explicitSelection")}</p> : null}
      <ul className="grid gap-2">
        {more.visible.map((policy, index) => (
          <li
            key={policy.id}
            {...more.itemProps(index)}
            className="grid gap-1 text-sm sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-center sm:gap-4"
          >
            <span className="grid min-w-0 wrap-anywhere">
              <span className="font-medium">
                {policy.name} → {previewChannels(policy, channels)}
              </span>
              <span className="text-caption text-muted-foreground">
                {scopes[policy.scope_kind]}
                {policy.scope_ref ? " · " + policy.scope_ref : ""}
              </span>
            </span>
            <span className="min-w-0 wrap-anywhere text-muted-foreground">
              {t("notifications.routing.owner")}: {policy.owner_email || policy.owner_ref || t("notifications.design.ownerMissing")}
            </span>
            <PolicyReadiness policy={policy} channels={channels} />
          </li>
        ))}
      </ul>
      <ShowMore state={more} />
    </section>
  );
}

function previewChannels(policy: NotificationRoutingPolicy, channels: NotificationChannel[]): string {
  const unique = policyChannelIDs(policy);
  if (unique.length === 0) return "—";
  return unique.map((id) => channels.find((channel) => channel.id === id)?.label || id).join(", ");
}

function policyChannelIDs(policy: NotificationRoutingPolicy): string[] {
  const severityChannels = Object.values(policy.channels_by_severity ?? {}).flatMap((value) =>
    Array.isArray(value) ? value.filter((channelID): channelID is string => typeof channelID === "string") : [],
  );
  return Array.from(new Set([...(policy.default_channels ?? []), ...severityChannels]));
}

// A working default cannot vouch for another destination on the same rule.
// Check every declared channel, including overrides on less common severities.
function policyAvailability(policy: NotificationRoutingPolicy, channels: NotificationChannel[]) {
  const ready = new Set(channels.filter(channelReady).map((channel) => channel.id));
  const ids = policyChannelIDs(policy);
  const missing = new Set(ids.filter((id) => !ready.has(id)));
  const state = missing.size === ids.length ? "unrouted" : missing.size ? "partial" : "ready";
  return { state, missing };
}

function PolicyReadiness({ policy, channels }: { policy: NotificationRoutingPolicy; channels: NotificationChannel[] }) {
  const { t } = useTranslation();
  const { state, missing } = policyAvailability(policy, channels);
  const assignments = [
    [t("assistant.records.routeCritical"), policyChannels(policy, "critical")],
    [t("assistant.records.routeWarning"), policyChannels(policy, "warning")],
    [t("assistant.records.routeInfo"), policyChannels(policy, "informational")],
    [t("assistant.records.routeLow"), policyChannels(policy, "low")],
    [t("assistant.records.routeDefault"), policy.default_channels ?? []],
  ] as const;
  return (
    <>
      <StatusBadge
        value={state === "ready" ? "configured" : state}
        label={t(
          state === "ready"
            ? "notifications.design.routeReady"
            : state === "partial"
              ? "notifications.design.routePartial"
              : "notifications.design.routeNotReady",
        )}
        tone={state === "ready" ? "neutral" : "critical"}
      />
      {assignments.map(([label, ids]) => {
        const unavailable = ids.filter((id) => missing.has(id)).map((id) => channels.find((c) => c.id === id)?.label || id);
        return unavailable.length > 0 ? (
          <p key={label} className="col-span-full wrap-anywhere text-sm text-status-critical">
            {t("notifications.design.routeMissing", { label, channels: unavailable.join(", ") })}
          </p>
        ) : null;
      })}
    </>
  );
}

function channelReady(channel: NotificationChannel): boolean {
  return channel.configured === true && channel.enabled === true;
}

function channelCountLabel(t: (key: MessageKey, values?: Record<string, string | number>) => string, count: number): string {
  return count === 1 ? t("notifications.design.oneChannel") : t("notifications.design.manyChannels", { count });
}

function ruleCountLabel(t: (key: MessageKey, values?: Record<string, string | number>) => string, count: number): string {
  return count === 1 ? t("notifications.design.oneRule") : t("notifications.design.manyRules", { count });
}

function failedCountLabel(t: (key: MessageKey, values?: Record<string, string | number>) => string, count: number): string {
  return count === 1 ? t("notifications.design.oneFailed") : t("notifications.design.manyFailed", { count });
}

function ChannelAuthoring({
  form,
  busy,
  embedded = false,
  editing,
  onCancel,
  onFormChange,
  onSaveChannel,
}: {
  form: ChannelFormState;
  busy: boolean;
  embedded?: boolean;
  editing?: NotificationChannel | null;
  onCancel?: () => void;
  onFormChange: (next: ChannelFormState) => void;
  onSaveChannel: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const { t } = useTranslation();
  return (
    <form
      aria-label={t("notifications.design.addFormLabel")}
      className={embedded ? "grid gap-4" : "ui-panel grid gap-4 p-comfortable"}
      onSubmit={onSaveChannel}
    >
      <div className={`flex flex-wrap items-center gap-3 ${embedded ? "justify-end" : "justify-between"}`}>
        {!embedded ? <h2 className="text-base font-semibold">{t("notifications.channels.authoringHeading")}</h2> : null}
        <StatusBadge
          value={form.enabled ? "enabled" : "disabled"}
          label={form.enabled ? t("notifications.channels.enabled") : t("notifications.channels.disabled")}
          tone={form.enabled ? "success" : "neutral"}
        />
      </div>
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
        <Field label={t("notifications.channels.type")}>
          {(control) => (
            <Select
              {...control}
              value={form.channelType}
              disabled={Boolean(editing)}
              onChange={(event) => onFormChange({ ...form, channelType: event.target.value, endpointUrl: "", credentialRef: "" })}
            >
              {channelTypeOptions.map((channelType) => (
                <option key={channelType} value={channelType}>
                  {channelType}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <TextInput label={t("notifications.channels.label")} value={form.label} onChange={(value) => onFormChange({ ...form, label: value })} />
        <TextInput
          label={t("notifications.channels.endpointUrl")}
          value={form.endpointUrl}
          onChange={(value) => onFormChange({ ...form, endpointUrl: value })}
          type={form.channelType === "slack" || form.channelType === "msteams" ? "password" : "url"}
          required={form.enabled || Boolean(editing?.endpoint_configured)}
        />
        <TextInput
          label={t("notifications.channels.credentialRef")}
          value={form.credentialRef}
          onChange={(value) => onFormChange({ ...form, credentialRef: value })}
          required={Boolean(editing?.credential_ref)}
        />
      </div>
      {form.channelType === "slack" && <p className="text-sm">{t("notifications.channels.slackSetup")}</p>}
      {form.channelType === "servicenow" && <p className="text-sm">{t("notifications.channels.servicenowSetup")}</p>}
      {form.channelType === "jira" && <p className="text-sm">{t("notifications.channels.jiraSetup")}</p>}
      <p className="text-sm text-muted-foreground">{t("notifications.channels.familyDelivery")}</p>
      {editing ? <p className="text-sm text-muted-foreground">{t("notifications.channels.reenterWriteOnly")}</p> : null}
      <div className="flex flex-wrap items-center gap-3">
        <label className="inline-flex items-center gap-2 text-sm font-medium">
          <input
            type="checkbox"
            checked={form.enabled}
            onChange={(event) => onFormChange({ ...form, enabled: event.target.checked })}
            className="h-4 w-4 rounded-sm border-border text-brand-accent focus:ring-focus"
          />
          {t("notifications.channels.enabled")}
        </label>
        {onCancel ? (
          <Button type="button" variant="outline" onClick={onCancel} disabled={busy}>
            {t("notifications.design.cancel")}
          </Button>
        ) : null}
        <Button type="submit" className="w-fit" disabled={busy}>
          <Save className="h-4 w-4" aria-hidden="true" />
          {busy ? t("notifications.channels.saving") : t("notifications.channels.save")}
        </Button>
      </div>
    </form>
  );
}

function TestReceipt({ result }: { result: NotificationChannelTest }) {
  const { t, formatDateTime } = useTranslation();
  const id = String(result.outbox_id);
  const read = useApiQuery(["alert-center", "test-receipt", id, result.channel_id], () => api.notification(id), {
    retry: false,
    gcTime: 0,
    live: { intervalMs: 10000 },
  });
  const row = read.data;
  const exact = row?.id === id && row.destination === "notification.test" && row.kind === "notification.channel_test";
  const receipt =
    exact &&
    row.deliveries?.find((d) => d.channel === result.channel_id && d.routing_source === "channel_test" && d.id && Number.isFinite(Date.parse(d.delivered_at)));
  function description() {
    if (read.error || (!read.loading && !exact)) return t("notifications.test.unknown");
    if (row?.last_error === "notification_test_destination_changed") return t("notifications.failure.changedHelp");
    const why = mailFailureKey(row?.last_error);
    const reason = row?.last_error ? channelReason(t, { class: row.last_error, target: row.failure_target, detail: row.failure_detail }) : "";
    if (row?.status === "dead") return why ? t("notifications.test.failedWhy", { reason }) : t("notifications.test.failed");
    if (row?.last_error) return why ? t("notifications.test.retryingWhy", { reason }) : t("notifications.test.retrying");
    if (row?.status === "sent" || row?.status === "read") {
      return receipt
        ? t("notifications.test.accepted", { channel: result.channel_id, time: formatDateTime(receipt.delivered_at) })
        : t("notifications.test.unknown");
    }
    return t("notifications.test.wait");
  }
  return (
    <>
      <p className="text-sm" role="status">
        {description()}
      </p>
      <Button className="w-fit" type="button" variant="outline" disabled={read.fetching} onClick={read.refetch}>
        {t("notifications.test.check")}
      </Button>
    </>
  );
}

function ChannelTestForm({
  channels,
  form,
  busy,
  result,
  onFormChange,
  onSubmit,
}: {
  channels: NotificationChannel[];
  form: TestFormState;
  busy: boolean;
  result: NotificationChannelTest | null;
  onFormChange: (next: TestFormState) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const { t } = useTranslation();
  const configured = channels.filter(channelReady);
  const target = selectedTestChannel(channels, form);
  const selected = target?.id ?? "";
  return (
    <form
      aria-label={t("notifications.design.testFormLabel")}
      className="grid max-w-2xl gap-4 rounded-control border border-border bg-background p-4"
      onSubmit={onSubmit}
    >
      <h2 className="text-base font-semibold">{t("notifications.routing.testHeading")}</h2>
      {target && <p className="text-sm">{t(target.source === "tenant" ? "notifications.channels.testWorkspace" : "notifications.channels.testShared")}</p>}
      <div className="grid gap-3 md:grid-cols-2">
        <Field label={t("notifications.routing.channel")}>
          {(control) => (
            <Select {...control} value={selected} onChange={(event) => onFormChange({ ...form, channelId: event.target.value })}>
              {configured.length === 0 ? <option value="">{t("notifications.routing.noReadyChannels")}</option> : null}
              {!selected && configured.length > 0 && <option value="">{t("notifications.channels.testReview")}</option>}
              {configured.map((channel) => (
                <option key={channel.id} value={channel.id}>
                  {channel.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("notifications.routing.severity")}>
          {(control) => (
            <Select {...control} value={form.severity} onChange={(event) => onFormChange({ ...form, severity: event.target.value as TestSeverity })}>
              {testSeverityOptions.map((severity) => (
                <option key={severity} value={severity}>
                  {severity}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <TextInput label={t("notifications.routing.testSubject")} value={form.subject} onChange={(value) => onFormChange({ ...form, subject: value })} />
        <TextInput
          label={t("notifications.routing.credentialRef")}
          value={form.credentialRef}
          onChange={(value) => onFormChange({ ...form, credentialRef: value })}
        />
      </div>
      <Button type="submit" className="w-fit" disabled={busy || !selected}>
        <Send className="h-4 w-4" aria-hidden="true" />
        {busy ? t("notifications.routing.testing") : t("notifications.routing.sendTest")}
      </Button>
      {result && selected === result.channel_id ? (
        <div className="grid gap-2">
          <p className="text-sm text-muted-foreground">
            {result.channel_id} #{result.outbox_id} - {result.credential_ref || result.secret_handling}
          </p>
          <TestReceipt key={result.outbox_id} result={result} />
        </div>
      ) : null}
    </form>
  );
}

function RoutingPolicyAuthoring({
  channels,
  policies,
  policyForm,
  policyBusy,
  routePreview,
  previewBusy,
  onPolicyFormChange,
  onSavePolicy,
  onPreviewRoute,
  editingPolicy,
  onEditPolicy,
  onCancelEdit,
  onDeletePolicy,
}: {
  channels: NotificationChannel[];
  policies: NotificationRoutingPolicy[];
  policyForm: PolicyFormState;
  policyBusy: boolean;
  routePreview: NotificationRoutingPolicyPreview | null;
  previewBusy: boolean;
  onPolicyFormChange: (next: PolicyFormState) => void;
  onSavePolicy: (event: FormEvent<HTMLFormElement>) => void;
  onPreviewRoute: () => void;
  editingPolicy: NotificationRoutingPolicy | null;
  onEditPolicy: (policy: NotificationRoutingPolicy) => void;
  onCancelEdit: () => void;
  onDeletePolicy: (policy: NotificationRoutingPolicy) => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const canWrite = useCan("notifications:write");
  const configured = channels.filter(channelReady);
  const readyChannelIDs = new Set(configured.map((channel) => channel.id));
  const requestedChannelIDs = Array.from(
    new Set([
      ...splitChannels(policyForm.defaultChannels),
      ...splitChannels(policyForm.criticalChannels),
      ...splitChannels(policyForm.warningChannels),
      ...splitChannels(policyForm.lowChannels),
    ]),
  );
  const requestedChannelsReady = requestedChannelIDs.length > 0 && requestedChannelIDs.every((channelID) => readyChannelIDs.has(channelID));
  const scopeReady = policyForm.scopeKind === "manual" || policyForm.scopeKind === "global" || policyForm.scopeRef.trim().length > 0;
  const draftReviewable = policyForm.name.trim().length > 0 && scopeReady && requestedChannelIDs.length > 0;
  const policyReady = policyForm.name.trim().length > 0 && scopeReady && requestedChannelsReady;
  const routingReadiness =
    configured.length === 0
      ? t("notifications.routing.readinessNoChannels")
      : requestedChannelIDs.length === 0
        ? t("notifications.routing.readinessNoSelection")
        : !requestedChannelsReady
          ? t("notifications.routing.readinessUnknownSelection")
          : t("notifications.routing.readinessReady");
  return (
    <div className="@container grid min-w-0 grid-cols-1 gap-5 wrap-anywhere">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid gap-1">
          <h2 className="text-base font-semibold">{t("notifications.routing.heading")}</h2>
          <p className="max-w-3xl text-sm text-muted-foreground">{t("notifications.routing.description")}</p>
        </div>
      </div>

      {canWrite && (
        <div className="grid min-w-0 grid-cols-1 gap-5">
          <form aria-label={t("notifications.design.routingFormLabel")} className="grid min-w-0 grid-cols-1 gap-4" onSubmit={onSavePolicy}>
            {editingPolicy ? (
              <p className="text-sm font-medium">{t("notifications.routing.editing", { name: editingPolicy.name, id: editingPolicy.id })}</p>
            ) : null}
            <div className="grid grid-cols-1 gap-3 @xl:grid-cols-2">
              <TextInput
                label={t("notifications.routing.name")}
                value={policyForm.name}
                onChange={(value) => onPolicyFormChange({ ...policyForm, name: value })}
                placeholder={t("notifications.routing.namePlaceholder")}
                required
              />
              <Field label={t("notifications.routing.ruleLevel")}>
                {(control) => (
                  <Select
                    {...control}
                    value={policyForm.scopeKind}
                    onChange={(event) => {
                      const scopeKind = event.target.value as PolicyFormState["scopeKind"];
                      onPolicyFormChange({ ...policyForm, scopeKind, scopeRef: scopeKind === "workspace" ? "certificate-lifecycle" : "" });
                    }}
                  >
                    <option value="global">{t("notifications.routing.levelGlobal")}</option>
                    <option value="workspace">{t("notifications.routing.levelWorkspace")}</option>
                    <option value="owner">{t("notifications.routing.levelOwner")}</option>
                    <option value="asset">{t("notifications.routing.levelAsset")}</option>
                    <option value="manual">{t("notifications.routing.levelManual")}</option>
                  </Select>
                )}
              </Field>
              {policyForm.scopeKind === "workspace" ? (
                <Field label={t("notifications.routing.workspace")}>
                  {(control) => (
                    <Select {...control} value={policyForm.scopeRef} onChange={(event) => onPolicyFormChange({ ...policyForm, scopeRef: event.target.value })}>
                      <option value="certificate-lifecycle">{t("nav.module.certificates")}</option>
                      <option value="machine-workload-trust">{t("nav.space.workload")}</option>
                      <option value="secrets-access">{t("nav.module.secrets")}</option>
                      <option value="software-trust">{t("nav.space.posture")}</option>
                      <option value="trust-operations">{t("nav.space.platform")}</option>
                    </Select>
                  )}
                </Field>
              ) : policyForm.scopeKind === "owner" || policyForm.scopeKind === "asset" ? (
                <TextInput
                  label={t(policyForm.scopeKind === "owner" ? "notifications.routing.ownerRoute" : "notifications.routing.assetRoute")}
                  value={policyForm.scopeRef}
                  onChange={(value) => onPolicyFormChange({ ...policyForm, scopeRef: value })}
                  required
                />
              ) : null}
              <TextInput
                label={t("notifications.routing.ownerEmail")}
                value={policyForm.ownerEmail}
                onChange={(value) => onPolicyFormChange({ ...policyForm, ownerEmail: value })}
                type="email"
              />
              <TextInput
                label={t("notifications.routing.ownerRef")}
                value={policyForm.ownerRef}
                onChange={(value) => onPolicyFormChange({ ...policyForm, ownerRef: value })}
                placeholder={t("notifications.routing.ownerRefPlaceholder")}
              />
              <Field label={t("notifications.routing.digestInterval")}>
                {(control) => (
                  <Select
                    {...control}
                    value={policyForm.digestInterval}
                    onChange={(event) => onPolicyFormChange({ ...policyForm, digestInterval: event.target.value })}
                  >
                    {digestOptions.map((option) => (
                      <option key={option.value} value={option.value}>
                        {t(option.labelKey)}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
            </div>
            <p id="notification-channel-help" className="text-sm text-muted-foreground">
              {t("assistant.records.channelHelp")}
            </p>
            <div className="grid grid-cols-1 gap-3 @xl:grid-cols-2">
              <TextInput
                label={t("notifications.routing.defaultChannels")}
                value={policyForm.defaultChannels}
                onChange={(value) => onPolicyFormChange({ ...policyForm, defaultChannels: value })}
                describedBy="notification-channel-help notification-routing-readiness"
              />
              <TextInput
                label={t("notifications.routing.criticalChannels")}
                value={policyForm.criticalChannels}
                onChange={(value) => onPolicyFormChange({ ...policyForm, criticalChannels: value })}
                describedBy="notification-channel-help notification-routing-readiness"
              />
              <TextInput
                label={t("notifications.routing.warningChannels")}
                value={policyForm.warningChannels}
                onChange={(value) => onPolicyFormChange({ ...policyForm, warningChannels: value })}
                describedBy="notification-channel-help notification-routing-readiness"
              />
              <TextInput
                label={t("notifications.routing.lowChannels")}
                value={policyForm.lowChannels}
                onChange={(value) => onPolicyFormChange({ ...policyForm, lowChannels: value })}
                describedBy="notification-channel-help notification-routing-readiness"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {configured.map((channel) => (
                <StatusBadge key={channel.id} value={channel.id} label={`${channel.label} — ${channel.id}`} tone="success" />
              ))}
            </div>
            <p id="notification-routing-readiness" className="text-sm text-muted-foreground" role="status">
              {routingReadiness}
            </p>
            <div className="flex flex-wrap gap-2">
              <Button
                type="submit"
                className="w-fit"
                aria-describedby="notification-routing-readiness"
                disabled={policyBusy || !policyReady || !routePreview?.ready}
              >
                <Save className="h-4 w-4" aria-hidden="true" />
                {policyBusy ? t("notifications.routing.saving") : t("notifications.routing.save")}
              </Button>
              <Button type="button" variant="outline" disabled={previewBusy || !draftReviewable} onClick={onPreviewRoute}>
                {previewBusy ? t("notifications.routing.previewing") : t("notifications.routing.preview")}
              </Button>
              {editingPolicy ? (
                <Button type="button" variant="outline" onClick={onCancelEdit}>
                  {t("notifications.design.cancel")}
                </Button>
              ) : null}
            </div>
            {routePreview ? (
              <div className="grid grid-cols-1 gap-4 rounded-control border border-border bg-muted/20 p-4" role="status">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <p className="text-sm font-medium">{t("notifications.routing.reviewNoChanges")}</p>
                    <p className="mt-1 text-sm text-muted-foreground">{t("notifications.routing.reviewBoundary")}</p>
                  </div>
                  <StatusBadge
                    value={routePreview.ready ? "ready" : "blocked"}
                    label={t(routePreview.ready ? "notifications.routing.reviewReady" : "notifications.routing.reviewBlocked")}
                    tone={routePreview.ready ? "success" : "critical"}
                  />
                </div>
                <dl className="grid grid-cols-1 gap-3 text-sm @xl:grid-cols-2">
                  <div>
                    <dt className="text-muted-foreground">{t("notifications.routing.fingerprint")}</dt>
                    <dd className="break-all font-mono text-xs">{routePreview.request_fingerprint}</dd>
                  </div>
                  <div>
                    <dt className="text-muted-foreground">{t("notifications.routing.channelsLabel")}</dt>
                    <dd>{requestedChannelIDs.join(", ")}</dd>
                  </div>
                </dl>
                {routePreview.blockers.length > 0 ? (
                  <ErrorState title={t("notifications.routing.reviewBlocked")}>{routePreview.blockers.join(" ")}</ErrorState>
                ) : null}
                <div className="grid gap-4 @2xl:grid-cols-3">
                  <ReviewList title={t("notifications.routing.executeWrites")} items={routePreview.execute_writes} />
                  <ReviewList title={t("notifications.routing.recoverySteps")} items={routePreview.recovery_steps} />
                  <ReviewList title={t("notifications.routing.verificationSteps")} items={routePreview.verification_steps} />
                </div>
                <p className="text-xs text-muted-foreground">{routePreview.secret_data_handling}</p>
              </div>
            ) : null}
          </form>
        </div>
      )}

      <div className="grid min-w-0 grid-cols-1 gap-2">
        {policies.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("notifications.routing.noPolicies")}</p>
        ) : (
          policies.map((policy) => (
            <div key={policy.id} className="grid min-w-0 grid-cols-1 gap-2 rounded-control border border-border bg-background p-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <p className="wrap-anywhere text-sm font-medium">{policy.name}</p>
                  <p className="wrap-anywhere text-xs text-muted-foreground">
                    {policy.scope_kind}
                    {policy.scope_ref ? t("source.value1.550e636eaf", { value1: policy.scope_ref }) : ""} · {policy.id}
                  </p>
                </div>
                {policy.default_channels?.length > 0 ? <StatusBadge value="configured" label={joinChannels(policy.default_channels)} tone="neutral" /> : null}
                <PolicyReadiness policy={policy} channels={channels} />
              </div>
              <div className="grid gap-2 text-sm text-muted-foreground @2xl:grid-cols-3">
                <span>
                  {t("notifications.routing.owner")}: {policy.owner_email || policy.owner_ref || "-"}
                </span>
                <span>
                  {testSeverityOptions[0]}: {joinChannels(policyChannels(policy, "critical")) || "-"}
                </span>
                <span>
                  {t("notifications.routing.nextDigest")}: {formatDateTime(policy.digest_preview.next_run_at)}
                </span>
              </div>
              {canWrite && (
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    aria-label={t("notifications.design.editNamed", { name: policy.name })}
                    onClick={() => onEditPolicy(policy)}
                  >
                    {t("notifications.design.edit")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    aria-label={t("notifications.design.deleteNamed", { name: policy.name })}
                    onClick={() => onDeletePolicy(policy)}
                  >
                    {t("notifications.design.delete")}
                  </Button>
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}

function TextInput({
  label,
  value,
  onChange,
  type = "text",
  required = false,
  placeholder,
  describedBy,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  type?: string;
  required?: boolean;
  placeholder?: string;
  describedBy?: string;
}) {
  return (
    <Field label={label} required={required}>
      {(control) => (
        <Input
          {...control}
          type={type}
          autoComplete={type === "password" ? "new-password" : undefined}
          pattern={type === "password" ? "https://[^\\s]+" : undefined}
          value={value}
          required={required}
          placeholder={placeholder}
          aria-describedby={[control["aria-describedby"], describedBy].filter(Boolean).join(" ") || undefined}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
    </Field>
  );
}

function ReviewList({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <h3 className="text-sm font-medium">{title}</h3>
      <ul className="mt-2 grid gap-1 pl-4 text-xs text-muted-foreground">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

function NotificationsTable({
  busyId,
  notifications,
  onMarkRead,
  onRequeue,
  onDetails,
}: {
  notifications: Notification[];
  busyId: string | null;
  onMarkRead: (notification: Notification) => void;
  onRequeue: (notification: Notification) => void;
  onDetails: (notification: Notification) => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const canWrite = useCan("notifications:write");
  const columns: DataGridColumn<Notification>[] = [
    {
      id: "notification",
      header: "Notification",
      cell: (notification) => (
        <div className="grid gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm">{notification.id}</span>
            <span className="font-medium">{notificationSubject(notification, t)}</span>
          </div>
          <span className="text-sm text-muted-foreground">{notificationType(notification)}</span>
          {notification.kind === "approval.requested" ? (
            <ApprovalNotice notification={notification} compact />
          ) : (
            notification.detail && <span className="max-w-md truncate text-sm text-muted-foreground">{notification.detail}</span>
          )}
        </div>
      ),
    },
    {
      id: "destination",
      header: "Destination",
      cell: (notification) => (
        <div className="grid gap-1">
          <span>{notification.destination}</span>
          {notification.routing_policy_id && <span className="font-mono text-xs text-muted-foreground">{notification.routing_policy_id}</span>}
        </div>
      ),
    },
    {
      id: "escalation",
      header: "Escalation",
      cell: (notification) => <EscalationSummary notification={notification} />,
    },
    {
      id: "status",
      header: "Status",
      cell: (notification) =>
        notification.site_closed ? (
          <StatusBadge vocabulary="delivery" value="closed" />
        ) : stoppedNotice(notification) ? (
          <StatusBadge value="stopped" label={t("notifications.failure.stopped")} tone="neutral" />
        ) : notification.recovered ? (
          <StatusBadge value="recovered" label={t("notifications.recovered")} tone="success" />
        ) : notification.waiting_for_channel ? (
          <StatusBadge value="pending" label={t("notifications.failure.waitingChannel")} tone="warning" />
        ) : retryingDelivery(notification) ? (
          <StatusBadge value="pending" label={t("notifications.failure.retryAutomation")} tone="warning" />
        ) : (
          <StatusBadge value={notification.status} label={notification.status} tone={statusTone(notification.status)} />
        ),
    },
    {
      id: "attempts",
      header: "Attempts",
      cell: (notification) => (notification.waiting_for_channel ? "-" : `${notification.attempts} / ${maxNotificationAttempts}`),
    },
    {
      id: "lastError",
      header: "Last error",
      cell: (notification) => {
        if (!notification.last_error) return <span className="text-muted-foreground">-</span>;
        const stopped = stoppedNotice(notification);
        if (stopped) return t(stopped);
        const key = deliveryFailureKey(notification.last_error);
        return (
          <span className="max-w-[18rem] truncate text-risk-critical" title={notification.last_error}>
            {key
              ? channelReason(t, { class: notification.last_error, target: notification.failure_target, detail: notification.failure_detail }) || t(key)
              : notification.last_error}
          </span>
        );
      },
    },
    { id: "created", header: "Created", cell: (notification) => formatDateTime(notification.created_at) },
    {
      id: "actions",
      header: t("notifications.table.actions"),
      cell: (notification) => (
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => onDetails(notification)}
            aria-label={translateNow("source.view.details.for.notification.value1.786c365358", { value1: notification.id })}
          >
            <span>{t("parity.details_dc3dec")}</span>
          </Button>
          {canWrite && isUnread(notification) && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busyId === notification.id}
              onClick={() => onMarkRead(notification)}
              aria-label={t("notifications.action.markReadAria", { id: notification.id })}
            >
              <span>{t("notifications.action.markRead")}</span>
            </Button>
          )}
          {canWrite && canRetryDelivery(notification) && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busyId === notification.id}
              onClick={() => onRequeue(notification)}
              aria-label={t("notifications.action.requeueAria", { id: notification.id })}
            >
              <span>{t("notifications.action.requeue")}</span>
            </Button>
          )}
        </div>
      ),
    },
  ];
  return (
    <DataGrid
      ariaLabel={t("notifications.table.ariaLabel")}
      rows={notifications}
      columns={columns}
      getRowId={(notification) => notification.id}
      state="ready"
    />
  );
}

function NotificationFailureHelp({ alert }: { alert: Notification }) {
  const canWrite = useCan("notifications:write");
  const { t } = useTranslation();
  const reason = alert.last_error;
  if (alert.site_closed) return null;
  if (alert.kind === "approval.requested" && !canRetryDelivery(alert)) return null;
  if (inactiveExpiryReminder(alert)) return <p>{t("notifications.failure.inactiveHelp")}</p>;
  if (reason === "notification_test_destination_changed") return <p>{t("notifications.failure.changedHelp")}</p>;
  if (reason === "notification_expiry_contact_changed") return <p>{t("notifications.failure.expiryContactHelp")}</p>;
  if (reason !== "notification_receiver_not_configured" && reason !== "notification_destination_blocked") return null;
  return (
    <>
      <p>{reason === "notification_destination_blocked" ? t("notifications.failure.blockedHelp") : t("notifications.failure.missingHelp")}</p>
      {alert.status === "dead" && <p>{t(canWrite ? "notifications.failure.requeue" : "notifications.center.readOnly")}</p>}
      {alert.waiting_for_channel ? <p>{t("notifications.failure.waitingHelp")}</p> : retryingDelivery(alert) && <p>{t("notifications.failure.pending")}</p>}
    </>
  );
}

function EscalationSummary({ notification }: { notification: Notification }) {
  const owner = notification.owner_email || notification.owner_name;
  const approvers = (notification.escalation_recipients ?? [])
    .filter((recipient) => recipient.kind === "approver")
    .map(recipientLabel)
    .filter(Boolean);
  if (!owner && approvers.length === 0) return <span className="text-muted-foreground">-</span>;
  return (
    <div className="grid max-w-[18rem] gap-1 text-sm">
      {owner && (
        <span className="truncate" title={owner}>
          {translateNow("source.owner.9a638cfefd")} {owner}
        </span>
      )}
      {approvers.length > 0 && (
        <span className="truncate text-muted-foreground" title={approvers.join(", ")}>
          {translateNow("source.approvers.99f86511e2")} {approvers.join(", ")}
        </span>
      )}
    </div>
  );
}

function recipientLabel(recipient: NonNullable<Notification["escalation_recipients"]>[number]): string {
  return recipient.email || recipient.display_name || recipient.subject;
}

function splitChannels(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function notificationRoutingPolicyRequest(form: PolicyFormState, existing?: NotificationRoutingPolicy | null): NotificationRoutingPolicyRequest {
  return {
    name: form.name.trim(),
    scope_kind: form.scopeKind,
    scope_ref: form.scopeKind === "manual" || form.scopeKind === "global" ? undefined : form.scopeRef.trim(),
    owner_ref: form.ownerRef.trim() || undefined,
    owner_email: form.ownerEmail.trim() || undefined,
    digest_interval_seconds: Number(form.digestInterval),
    digest_timezone: existing?.digest_timezone ?? "UTC",
    default_channels: splitChannels(form.defaultChannels),
    channels_by_severity: {
      ...existing?.channels_by_severity,
      critical: splitChannels(form.criticalChannels),
      warning: splitChannels(form.warningChannels),
      low: splitChannels(form.lowChannels),
    },
  };
}

function joinChannels(value: string[] | undefined): string {
  return (value ?? []).join(", ");
}

function upsertPolicy(current: NotificationRoutingPolicy[], next: NotificationRoutingPolicy): NotificationRoutingPolicy[] {
  const found = current.some((policy) => policy.id === next.id);
  if (!found) return [...current, next].sort((a, b) => a.name.localeCompare(b.name));
  return current.map((policy) => (policy.id === next.id ? next : policy)).sort((a, b) => a.name.localeCompare(b.name));
}

function upsertChannel(current: NotificationChannel[], next: NotificationChannel): NotificationChannel[] {
  const found = current.some((channel) => channel.id === next.id);
  if (!found) return [...current, next].sort((a, b) => a.label.localeCompare(b.label));
  return current.map((channel) => (channel.id === next.id ? next : channel)).sort((a, b) => a.label.localeCompare(b.label));
}

function updateNotificationCache(queryClient: QueryClient, pageKey: readonly unknown[], update: (notification: Notification) => Notification) {
  queryClient.setQueryData<{ items: Notification[] }>(pageKey, (current) => ({
    ...current,
    items: (current?.items ?? []).map(update),
  }));
}

function selectedTestChannel(channels: NotificationChannel[], form: TestFormState): NotificationChannel | undefined {
  if (form.channelId) return channels.find((ch) => ch.id === form.channelId && channelReady(ch));
  const enabled = channels.filter(channelReady);
  return enabled.length === 1 ? enabled[0] : undefined;
}

function policyChannels(policy: NotificationRoutingPolicy, severity: string): string[] {
  const matrix = policy.channels_by_severity;
  const value = matrix && typeof matrix === "object" ? matrix[severity] : undefined;
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function isUnread(notification: Notification): boolean {
  return notification.status === "pending" || (notification.status === "sent" && !notification.read_at);
}

function notificationType(notification: Notification): string {
  return notification.kind || notification.destination;
}

function statusTone(status: NotificationStatus): StatusTone {
  if (status === "dead") return "critical";
  if (status === "pending") return "warning";
  if (status === "sent") return "success";
  return "neutral";
}

function severityTone(severity: NonNullable<Notification["severity"]>): StatusTone {
  if (severity === "critical") return "critical";
  if (severity === "warning") return "warning";
  if (severity === "informational") return "info";
  return "low";
}

function NotificationDetailRow({ term, children, mono = false }: { term: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="grid min-w-0 gap-1 sm:grid-cols-[11rem_minmax(0,1fr)] sm:gap-2">
      <dt className="font-medium text-muted-foreground">{term}</dt>
      <dd className={mono ? "min-w-0 break-all font-mono text-xs" : "min-w-0 wrap-anywhere"}>{children}</dd>
    </div>
  );
}

function errorText(err: unknown, fallback: string): string {
  if (err instanceof ApiError && err.body) {
    try {
      const parsed = JSON.parse(err.body) as { detail?: string; title?: string };
      return parsed.detail || parsed.title || fallback;
    } catch {
      return err.body;
    }
  }
  return err instanceof Error ? err.message : fallback;
}
