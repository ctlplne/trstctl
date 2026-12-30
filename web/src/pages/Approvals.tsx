import { useFocusOnChange } from "@/lib/useFocusOnChange";
import { OwnerName } from "@/components/OwnerName";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Info } from "lucide-react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { RuleChanges } from "@/components/RuleChanges";
import { ProviderRequestsWaiting } from "@/components/ProviderRequestsWaiting";
import { CeremonyReviewFacts } from "@/components/CeremonyReviewFacts";
import { CeremonyExecute } from "@/pages/cahierarchy/CeremonyExecute";
import { ceremonyApprovalText } from "@/lib/rootCeremony";
import { ceremonyPurposeText } from "@/lib/ceremonyPurpose";
import { diffProfileSpecs } from "@/lib/profileDiff";
import { useAuth } from "@/auth/AuthProvider";
import { IssuanceRequestsPanel, issuanceRequestsQueryKey, readIssuanceRequests, signingNeedsAttention } from "@/components/IssuanceRequestsPanel";
import { CertificateReview } from "@/components/issuance/CertificateReview";
import { ProfileDenialAction } from "@/components/ProfileDenialAction";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { Dialog } from "@/components/Dialog";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { ErrorState, LoadingState, PermissionDeniedState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { Eyebrow, Num } from "@/components/typography";
import { Button } from "@/components/ui/button";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { approvalActionText } from "@/lib/approvalActions";
import { ApiError, api, type EphemeralApproval, type IssuanceRequest, type PendingApprovalRequest, type ProfileEditApprovalRecord } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { isAccessDenied } from "@/lib/apiTransport";
import { hasAnyPermission, hasPermission } from "@/lib/access";
import {
  approvalAuditHref,
  approvalRequestHistoryQueryKey,
  reviewPermissions,
  reviewScope,
  approvalRequestsQueryKey,
  approvalRows,
  requesterMatchesPrincipal,
  type ApprovalQueueRow,
} from "@/lib/approvalQueue";
import { PAMReconciliationIntent } from "./PAMReconciliationIntent";
import { SlackApprovalsPanel } from "./SlackApprovalsPanel";
import { CloudChangeIntent } from "./discovery/CloudChangeIntent";
import { getCloudMachineChange } from "@/lib/cloudMachineApi";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { OnlyOperatorOffer, SingleOperatorApproveAction, useSingleOperatorKinds, type SingleOperatorKindPick } from "@/components/SingleOperatorApproval";
import { who } from "@/lib/people";

type Notice = { kind: "permission" | "error"; message: string };
type OpenSections = { queue: boolean; history: boolean; specialized: boolean; slack: boolean };
const profileApprovalsQueryKey = ["profile-edit-approvals"] as const;

export function Approvals() {
  const { user } = useAuth();
  const scope = reviewScope(user);
  return <ScopedApprovals key={scope} scope={scope} />;
}

function ScopedApprovals({ scope }: { scope: string }) {
  const { formatDate, formatDateTime, t } = useTranslation();
  const [searchParams] = useSearchParams();
  const linkedRequest = searchParams.get("request");
  const openedLink = useRef<string | null>(null);

  const { user } = useAuth();
  const queryClient = useQueryClient();
  const canReadGeneral = hasAnyPermission(user, reviewPermissions);
  const canApproveIssuance = hasPermission(user, "certs:issue");
  const canReadIssuance = hasPermission(user, "certs:read");
  const canReadProfiles = hasPermission(user, "profiles:read");
  const canApproveProfiles = hasPermission(user, "profiles:write");
  const requests = useApiQuery([...approvalRequestsQueryKey, scope], api.approvalRequests, { enabled: canReadGeneral });
  const issuanceRequests = useApiQuery(issuanceRequestsQueryKey, readIssuanceRequests, { enabled: canReadIssuance, live: { intervalMs: 30_000 } });
  const profileApprovals = useApiQuery(profileApprovalsQueryKey, api.profileEditApprovals, { enabled: canReadProfiles });
  const [error, setError] = useState<Notice | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  // The decided request leaves the list and the dialog closes; the keyboard goes to what was recorded.
  const noticeRef = useFocusOnChange<HTMLParagraphElement>(notice);
  const [selectedRequest, setSelectedRequest] = useState<ApprovalQueueRow | null>(null);
  const [reviewDialogOpen, setReviewDialogOpen] = useState(false);
  const cloudReview = useApiQuery(
    ["cloud-machine-approval", selectedRequest?.resource_id, selectedRequest?.intent_digest],
    ({ signal }) => getCloudMachineChange(selectedRequest?.resource_id ?? "", signal),
    { enabled: reviewDialogOpen && selectedRequest?.resource_kind === "cloud_machine" },
  );
  const cloudReviewUnavailable =
    selectedRequest?.resource_kind === "cloud_machine" &&
    (!cloudReview.data || cloudReview.error || cloudReview.data.intent_digest !== selectedRequest.intent_digest);

  const [reconcilePagesDigest, setReconcilePagesDigest] = useState<string | null>(null);
  const reconcileReview = useApiQuery(
    ["pam-reconcile-approval", selectedRequest?.resource_id, selectedRequest?.intent_digest],
    () => api.pamServiceReconciliationReview(selectedRequest?.resource_id ?? ""),
    { enabled: reviewDialogOpen && selectedRequest?.resource_kind === "pam_service_reconcile", retry: false },
  );
  const reconcileSourceUnavailable =
    selectedRequest?.resource_kind === "pam_service_reconcile" &&
    (!reconcileReview.data ||
      !!reconcileReview.error ||
      reconcileReview.data.intent.mode !== "reconcile" ||
      !reconcileReview.data.intent.reconcile ||
      reconcileReview.data.intent_digest !== selectedRequest.to_state ||
      reconcileReview.data.intent.plan.id !== selectedRequest.resource_id ||
      String(reconcileReview.data.intent.expected_version) !== String(selectedRequest.target_version) ||
      selectedRequest.from_state !== "version:" + reconcileReview.data.intent.expected_version ||
      selectedRequest.evidence_refs.length !== 1 ||
      selectedRequest.evidence_refs[0] !== "service-dependent-intent:" + reconcileReview.data.intent_digest);
  const reconcileUnavailable =
    reconcileSourceUnavailable ||
    (selectedRequest?.resource_kind === "pam_service_reconcile" &&
      !!reconcileReview.data?.intent.plan.manifest &&
      reconcilePagesDigest !== reconcileReview.data.intent_digest);
  const [rejectionOpen, setRejectionOpen] = useState(false);
  const [rejectionReason, setRejectionReason] = useState("");
  const [selectedIssuance, setSelectedIssuance] = useState<IssuanceRequest | null>(null);
  const [issuanceReviewOpen, setIssuanceReviewOpen] = useState(false);
  const [issuanceRejectionOpen, setIssuanceRejectionOpen] = useState(false);
  const [issuanceRejectionReason, setIssuanceRejectionReason] = useState("");
  const [selectedProfile, setSelectedProfile] = useState<ProfileEditApprovalRecord | null>(null);
  const baseVersion = selectedProfile?.expected_active_version;
  const baseRule = useApiQuery(
    ["profile-review-base", user?.tenant_id, user?.subject, selectedProfile?.id, selectedProfile?.profile_name, baseVersion],
    () => api.getProfileVersion(selectedProfile?.profile_name ?? "", baseVersion ?? 0),
    { enabled: canReadProfiles && Boolean(baseVersion), retry: false },
  );
  const baseUnavailable = Boolean(
    baseVersion &&
    (baseRule.error ||
      !baseRule.data?.active ||
      !baseRule.data.spec ||
      baseRule.data.version !== baseVersion ||
      baseRule.data.name !== selectedProfile?.profile_name),
  );
  const profileReviewHeadingRef = useRef<HTMLHeadingElement>(null);
  const [open, setOpen] = useState<OpenSections>({ queue: false, history: false, specialized: false, slack: false });
  const generalHistory = useInfiniteQuery({
    queryKey: [...approvalRequestHistoryQueryKey, scope],
    queryFn: ({ pageParam }) => api.approvalRequestHistory({ cursor: pageParam, limit: 100 }),
    initialPageParam: "",
    getNextPageParam: (page, _pages, _lastPageParam, pageParams) => (page.next_cursor && !pageParams.includes(page.next_cursor) ? page.next_cursor : undefined),
    enabled: canReadGeneral && open.history,
  });
  const reviewHeadingRef = useRef<HTMLHeadingElement>(null);
  const issuanceReviewHeadingRef = useRef<HTMLHeadingElement>(null);
  const [ephemeralRequestID, setEphemeralRequestID] = useState("");
  const [ephemeralBusy, setEphemeralBusy] = useState(false);
  const [ephemeralError, setEphemeralError] = useState<string | null>(null);
  const [ephemeralApproval, setEphemeralApproval] = useState<EphemeralApproval | null>(null);

  const rows = useMemo(
    () => approvalRows(canReadGeneral && !requests.errorValue ? (requests.data ?? []) : []),
    [canReadGeneral, requests.data, requests.errorValue],
  );
  const issuanceItems = canReadIssuance ? (issuanceRequests.data?.items ?? []) : [];
  const signingProblems = canReadIssuance && issuanceItems.some(signingNeedsAttention);
  const waitingIssuance = issuanceItems.filter((request) => request.status === "requested");
  const profileItems = canReadProfiles ? (profileApprovals.data?.items ?? []) : [];
  const completedGeneral = generalHistory.data?.pages.flatMap((page) => page.items.filter((item) => item.status !== "pending")) ?? [];
  const waitingProfiles = profileItems.filter((request) => request.state === "awaiting_approval");
  // The issuance list holds the newest requests; the server counts every waiting one.
  const waitingIssuanceCount = canReadIssuance ? Math.max(issuanceRequests.data?.open ?? 0, waitingIssuance.length) : 0;
  const waitingCount = rows.length + waitingIssuanceCount + waitingProfiles.length;
  // Key ceremonies are decided on the authority pages, but they wait for a decision too and the summary counts them.
  const ceremonies = useApiQuery(["ca-ceremonies-pending"], () => api.caCeremonies("pending"), { enabled: canReadIssuance, retry: false });
  const ceremonyCount = canReadIssuance ? (ceremonies.data?.length ?? 0) : 0;
  // An approved ceremony stays pending until the CA operation is executed.
  const readyCount = canReadIssuance ? (ceremonies.data?.filter((item) => item.approvals >= item.threshold).length ?? 0) : 0;
  const independentRow = rows.find((row) => !requesterMatchesPrincipal(row, user)) ?? null;
  const independentIssuance = waitingIssuance.find((request) => !issuanceRequesterMatchesPrincipal(request, user));
  const independentProfile = canApproveProfiles ? (waitingProfiles.find((request) => !profileRequesterMatchesPrincipal(request, user)) ?? null) : null;
  const ownRow = rows.find((row) => requesterMatchesPrincipal(row, user));
  // The kind of the first request of the person's own, which the offer to approve alone is about.
  const ownPick: SingleOperatorKindPick | undefined = ownRow
    ? { operation: `${ownRow.resource_kind}/${ownRow.action}` }
    : waitingIssuance.some((request) => issuanceRequesterMatchesPrincipal(request, user))
      ? { kind: "certificates" }
      : waitingProfiles.some((request) => profileRequesterMatchesPrincipal(request, user))
        ? { kind: "profiles" }
        : undefined;
  const hasOwnRequest = ownPick !== undefined;
  // What was asked is shown in plain words above; the rest is the evidence behind it.
  const evidence = (selectedRequest?.evidence_refs ?? []).filter((reference) => !reference.startsWith("asks:"));
  const { aloneFor } = useSingleOperatorKinds(hasOwnRequest && hasPermission(user, "access:read"));
  const singleOperatorOn = aloneFor({ kind: "certificates" });
  const profileAlone = aloneFor({ kind: "profiles" });
  const ownIssuance = singleOperatorOn && canApproveIssuance ? waitingIssuance.find((request) => issuanceRequesterMatchesPrincipal(request, user)) : undefined;
  const reviewableIssuance = independentIssuance ?? ownIssuance;
  // The only operator's own request is the next one to review when nothing else is theirs to decide.
  const othersWait = Boolean(independentRow || independentIssuance || independentProfile);
  const soleRow = othersWait ? undefined : rows.find((row) => aloneFor({ operation: `${row.resource_kind}/${row.action}` }));
  const soleProfile =
    othersWait || !profileAlone || !canApproveProfiles ? undefined : waitingProfiles.find((request) => profileRequesterMatchesPrincipal(request, user));
  const reviewableRequest = independentRow ?? soleRow ?? null;
  const reviewableProfile = independentProfile ?? soleProfile ?? null;
  const selectedOwnIssuance = Boolean(selectedIssuance && issuanceRequesterMatchesPrincipal(selectedIssuance, user));
  const canConfirmOwn = singleOperatorOn && canApproveIssuance && selectedOwnIssuance && !selectedIssuance?.profile_inactive;
  const issuanceDecisionHelp = !canApproveIssuance
    ? t("approvals.issuance.readOnly")
    : selectedOwnIssuance
      ? t(canConfirmOwn ? "approvals.issuance.ownDecision" : "approvals.design.selfApproval")
      : null;
  const decisionHelpId = issuanceDecisionHelp ? "issuance-decision-help" : undefined;
  const ownOnly = waitingCount > 0 && !reviewableRequest && !reviewableIssuance && !reviewableProfile;
  const profileWriteNeeded = ownOnly && !canApproveProfiles && waitingProfiles.some((request) => !profileRequesterMatchesPrincipal(request, user));
  const queryError = canReadGeneral && requests.errorValue ? noticeForError(requests.errorValue) : null;
  const issuanceQueryError = canReadIssuance && issuanceRequests.errorValue ? noticeForError(issuanceRequests.errorValue) : null;
  const profileQueryError = canReadProfiles && profileApprovals.errorValue ? noticeForError(profileApprovals.errorValue) : null;
  const visibleError = error ?? queryError ?? issuanceQueryError ?? profileQueryError;
  const summaryLoading = (canReadGeneral && requests.loading) || (canReadIssuance && issuanceRequests.loading) || (canReadProfiles && profileApprovals.loading);

  const closeReview = useCallback(() => {
    setReviewDialogOpen(false);
    setSelectedRequest(null);
    setRejectionOpen(false);
    setRejectionReason("");
  }, []);

  const openReview = useCallback((row: ApprovalQueueRow) => {
    setSelectedRequest(row);
    setRejectionOpen(false);
    setRejectionReason("");
    setError(null);
    setNotice(null);
    setReviewDialogOpen(true);
  }, []);

  useEffect(() => {
    if (!linkedRequest || openedLink.current === linkedRequest || requests.loading || !canReadGeneral) return;
    const exact = rows.find((row) => row.id === linkedRequest);
    if (exact) {
      openedLink.current = linkedRequest;
      openReview(exact);
    }
  }, [linkedRequest, requests.loading, canReadGeneral, rows, openReview]);

  const closeIssuanceReview = useCallback(() => {
    setIssuanceReviewOpen(false);
    setSelectedIssuance(null);
    setIssuanceRejectionOpen(false);
    setIssuanceRejectionReason("");
  }, []);

  const openIssuanceReview = useCallback((request: IssuanceRequest) => {
    setSelectedIssuance(request);
    setIssuanceRejectionOpen(false);
    setIssuanceRejectionReason("");
    setError(null);
    setNotice(null);
    setIssuanceReviewOpen(true);
  }, []);

  const approveProfile = useCallback(
    async (request: ProfileEditApprovalRecord, singleOperator = false) => {
      setBusyKey(`profile:${request.id}`);
      setError(null);
      setNotice(null);
      try {
        const updated = await (singleOperator
          ? api.approveProfileEditApproval(request.id, { singleOperator: true })
          : api.approveProfileEditApproval(request.id));
        queryClient.setQueryData<{ items: ProfileEditApprovalRecord[] }>(profileApprovalsQueryKey, (current) =>
          current ? { ...current, items: current.items.map((item) => (item.id === updated.id ? updated : item)) } : current,
        );
        setNotice(
          singleOperator
            ? t("singleOperator.approve.recorded", { resource: request.profile_name })
            : t("approvals.profile.applied", { name: request.profile_name }),
        );
        setSelectedProfile(null);
        setOpen((current) => ({ ...current, history: true }));
        void queryClient.invalidateQueries({ queryKey: profileApprovalsQueryKey });
      } catch (err) {
        setError({ kind: "error", message: approvalErrorMessage(err) });
        void queryClient.invalidateQueries({ queryKey: profileApprovalsQueryKey });
      } finally {
        setBusyKey(null);
      }
    },
    [queryClient, t],
  );

  const denyProfile = useCallback(
    async (request: ProfileEditApprovalRecord, reason: string) => {
      setBusyKey(`profile:${request.id}`);
      setError(null);
      setNotice(null);
      try {
        await api.denyProfileEditApproval(request.id, reason);
        setNotice(t("approvals.profile.ended", { name: request.profile_name }));
        setSelectedProfile(null);
        setOpen((current) => ({ ...current, history: true }));
      } catch (err) {
        setError({ kind: "error", message: approvalErrorMessage(err) });
      } finally {
        setBusyKey(null);
        void queryClient.invalidateQueries({ queryKey: profileApprovalsQueryKey });
      }
    },
    [queryClient, t],
  );

  const retainDecision = useCallback(
    (row: ApprovalQueueRow, result: { approval_count: number; required_approvals: number; status: PendingApprovalRequest["status"] }) => {
      queryClient.setQueryData<PendingApprovalRequest[]>([...approvalRequestsQueryKey, scope], (current) =>
        current
          ?.map((request) =>
            request.id === row.id
              ? {
                  ...request,
                  approval_count: result.approval_count,
                  required_approvals: result.required_approvals,
                  status: result.status,
                }
              : request,
          )
          .filter((request) => request.status === "pending"),
      );
    },
    [queryClient, scope],
  );

  const approve = useCallback(
    async (row: ApprovalQueueRow, singleOperator = false) => {
      if (!approvalActionText(row) || rotationPreview(row) === "") return;
      if (row.resource_kind === "pam_service_reconcile" && (reconcileUnavailable || selectedRequest?.id !== row.id)) return;
      const key = rowKey(row);
      setBusyKey(key);
      setError(null);
      setNotice(null);
      try {
        const result = await (singleOperator
          ? api.approveApprovalRequest(row.id, row.intent_digest, { singleOperator: true })
          : api.approveApprovalRequest(row.id, row.intent_digest));
        retainDecision(row, result);
        setNotice(
          singleOperator
            ? t("singleOperator.approve.recorded", { resource: row.resource_name || row.resource_id })
            : t("approvals.design.approvalRecorded", { action: row.action, resource: row.resource_name || row.resource_id }),
        );
        closeReview();
        void queryClient.invalidateQueries({ queryKey: approvalRequestsQueryKey });
        void queryClient.invalidateQueries({ queryKey: approvalRequestHistoryQueryKey });
      } catch (err) {
        setError({ kind: "error", message: approvalErrorMessage(err) });
      } finally {
        setBusyKey(null);
      }
    },
    [closeReview, queryClient, retainDecision, t, reconcileUnavailable, selectedRequest?.id],
  );

  const withdraw = useCallback(
    async (row: ApprovalQueueRow) => {
      setBusyKey(rowKey(row));
      setError(null);
      setNotice(null);
      try {
        await api.withdrawApprovalRequest(row.id);
        setNotice(t("approvals.design.withdrawn", { action: row.action, resource: row.resource_name || row.resource_id }));
        void queryClient.invalidateQueries({ queryKey: approvalRequestsQueryKey });
        void queryClient.invalidateQueries({ queryKey: approvalRequestHistoryQueryKey });
      } catch (err) {
        setError({ kind: "error", message: approvalErrorMessage(err) });
      } finally {
        setBusyKey(null);
      }
    },
    [queryClient, t],
  );

  async function deny(event: FormEvent<HTMLFormElement>, row: ApprovalQueueRow) {
    event.preventDefault();
    const reason = rejectionReason.trim();
    if (!reason) return;
    setBusyKey(rowKey(row));
    setError(null);
    setNotice(null);
    try {
      const result = await api.denyApprovalRequest(row.id, row.intent_digest, reason);
      retainDecision(row, result);
      setNotice(t("approvals.design.denialRecorded", { action: row.action, resource: row.resource_name || row.resource_id }));
      closeReview();
      void queryClient.invalidateQueries({ queryKey: approvalRequestsQueryKey });
      void queryClient.invalidateQueries({ queryKey: approvalRequestHistoryQueryKey });
    } catch (err) {
      setError({ kind: "error", message: approvalErrorMessage(err) });
    } finally {
      setBusyKey(null);
    }
  }

  const retainIssuanceDecision = useCallback(
    (updated: IssuanceRequest) => {
      queryClient.setQueryData<{ items: IssuanceRequest[]; open: number; guidance: string }>(issuanceRequestsQueryKey, (current) => {
        if (!current) return current;
        const items = current.items.map((request) => (request.id === updated.id ? updated : request));
        return { ...current, items, open: items.filter((request) => request.status === "requested").length };
      });
    },
    [queryClient],
  );

  const approveIssuance = useCallback(
    async (request: IssuanceRequest, singleOperator = false) => {
      if (!canApproveIssuance || request.profile_inactive) return;
      const own = issuanceRequesterMatchesPrincipal(request, user);
      if (singleOperator ? !singleOperatorOn || !own : own) return;
      setBusyKey(`issuance:${request.id}`);
      setError(null);
      setNotice(null);
      try {
        retainIssuanceDecision(
          await (singleOperator ? api.approveIssuanceRequest(request.id, { singleOperator: true }) : api.approveIssuanceRequest(request.id)),
        );
        setNotice(
          singleOperator
            ? t("singleOperator.approve.recorded", { resource: request.subject })
            : t("approvals.design.approvalRecorded", { action: "issue", resource: request.subject }),
        );
        setOpen((current) => ({ ...current, history: true }));
        closeIssuanceReview();
        void queryClient.invalidateQueries({ queryKey: issuanceRequestsQueryKey });
      } catch (err) {
        setError({ kind: "error", message: approvalErrorMessage(err) });
      } finally {
        setBusyKey(null);
      }
    },
    [canApproveIssuance, closeIssuanceReview, queryClient, retainIssuanceDecision, singleOperatorOn, t, user],
  );

  async function denyIssuance(event: FormEvent<HTMLFormElement>, request: IssuanceRequest) {
    event.preventDefault();
    if (!canApproveIssuance || issuanceRequesterMatchesPrincipal(request, user)) return;
    const reason = issuanceRejectionReason.trim();
    if (!reason) return;
    setBusyKey(`issuance:${request.id}`);
    setError(null);
    setNotice(null);
    try {
      retainIssuanceDecision(await api.denyIssuanceRequest(request.id, reason));
      setNotice(t("approvals.design.denialRecorded", { action: "issue", resource: request.subject }));
      setOpen((current) => ({ ...current, history: true }));
      closeIssuanceReview();
      void queryClient.invalidateQueries({ queryKey: issuanceRequestsQueryKey });
    } catch (err) {
      setError({ kind: "error", message: approvalErrorMessage(err) });
    } finally {
      setBusyKey(null);
    }
  }

  function reviewNextRequest() {
    if (reviewableRequest) {
      openReview(reviewableRequest);
      return;
    }
    if (reviewableIssuance) {
      openIssuanceReview(reviewableIssuance);
      return;
    }
    if (reviewableProfile) setSelectedProfile(reviewableProfile);
  }

  async function approveEphemeralCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setEphemeralError(null);
    setEphemeralApproval(null);
    setEphemeralBusy(true);
    try {
      const resourceID = ephemeralRequestID.trim();
      const exactRequest = rows.find((request) => request.resource_kind === "ephemeral" && request.resource_id === resourceID && request.action === "issue");
      if (!exactRequest) throw new Error(t("source.no.pending.approvals.261de9be5f"));
      const result = await api.approveEphemeralCredential(exactRequest.id, {
        action: "issue",
        request_id: exactRequest.id,
        intent_digest: exactRequest.intent_digest,
      });
      setEphemeralApproval(result);
      setEphemeralRequestID("");
    } catch (err) {
      setEphemeralError(approvalErrorMessage(err));
    } finally {
      setEphemeralBusy(false);
    }
  }

  const columns = useMemo<Array<DataGridColumn<ApprovalQueueRow>>>(
    () => [
      {
        id: "resource",
        header: t("approvals.design.change"),
        sortable: true,
        cell: (row) => (
          <div className="grid gap-0.5">
            <span className="font-medium">{row.resource_name || row.resource_id}</span>
            <span className="text-caption text-muted-foreground">{actionSummary(row)}</span>
            <span className="font-mono text-xs text-muted-foreground">
              {row.resource_kind} · {row.resource_id}
            </span>
          </div>
        ),
      },
      {
        id: "requester",
        header: t("approvals.design.requester"),
        cell: (row) => who(row.requester, row.requester_person),
      },
      {
        id: "reason",
        header: t("approvals.design.why"),
        cell: (row) => row.reason || t("approvals.design.noReason"),
      },
      {
        id: "quorum",
        header: (
          <span className="inline-flex items-center gap-1" title={t("source.recorded.approvals.and.required.approvals.4d359a312b")}>
            {t("source.approvals.2bfc347157")}
            <Info className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
        ),
        cell: (row) => <ApprovalQuorum have={row.approval_count} need={row.required_approvals} />,
      },
      {
        id: "grant",
        header: t("approvals.design.expires"),
        cell: (row) => <span className="whitespace-nowrap">{formatDateTime(row.expires_at)}</span>,
      },
      {
        id: "evidence",
        header: t("approvals.design.evidence"),
        cell: (row) => (
          <div className="grid gap-1">
            <span>
              {row.evidence_refs.length > 0
                ? t("approvals.design.evidenceCount", { count: String(row.evidence_refs.length) })
                : t("approvals.design.noEvidence")}
            </span>
            <Link className="text-brand-accent underline" to={approvalAuditHref(row)}>
              {t("source.audit.trail.c1ada08ce1")}
            </Link>
          </div>
        ),
      },
      {
        id: "decision",
        header: t("approvals.design.review"),
        cell: (row) => (
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" variant="outline" onClick={() => openReview(row)}>
              {t("approvals.design.review")}
            </Button>
            {requesterMatchesPrincipal(row, user) ? (
              <Button type="button" size="sm" variant="outline" disabled={busyKey === rowKey(row)} onClick={() => void withdraw(row)}>
                {t("approvals.design.withdraw")}
              </Button>
            ) : null}
          </div>
        ),
      },
    ],
    [busyKey, formatDateTime, openReview, t, user, withdraw],
  );

  const summaryTitle = summaryLoading
    ? t("approvals.design.checking")
    : visibleError
      ? t("approvals.design.unknown")
      : waitingCount === 0 && ceremonyCount > 0
        ? t("approvals.design.onlyCeremoniesTitle", { count: ceremonyCount })
        : waitingCount === 0
          ? t(signingProblems ? "request.signing.attention" : "approvals.design.emptyTitle")
          : waitingCount === 1
            ? t("approvals.design.oneWaitingTitle")
            : t("approvals.design.manyWaitingTitle", { count: String(waitingCount) });
  const requestsText = waitingCount === 1 ? t("approvals.design.oneWaiting") : t("approvals.design.manyWaiting", { count: String(waitingCount) });
  const countText = [
    ceremonyCount === 0 ? requestsText : waitingCount > 0 ? `${requestsText}.` : "",
    ceremonyCount > readyCount ? t("approvals.design.ceremonies", { count: ceremonyCount - readyCount }) : "",
    readyCount > 0 ? t("approvals.design.ceremoniesReady", { count: readyCount }) : "",
  ]
    .filter(Boolean)
    .join(" ");
  const reviewActionHelp = summaryLoading
    ? t("approvals.design.reviewChecking")
    : visibleError
      ? t("approvals.design.reviewUnknown")
      : waitingCount === 0 && ceremonyCount > 0
        ? t("approvals.design.reviewCeremonies")
        : waitingCount === 0
          ? t("approvals.design.reviewEmpty")
          : ownOnly
            ? t(profileWriteNeeded ? "approvals.profile.permissionNeeded" : "approvals.design.reviewOwn")
            : soleRow || (soleProfile && !reviewableIssuance)
              ? t("approvals.design.soleOperatorHelp")
              : !reviewableRequest && reviewableIssuance && !canApproveIssuance
                ? t("approvals.issuance.readOnly")
                : !reviewableRequest && reviewableIssuance && reviewableIssuance === ownIssuance
                  ? t("approvals.issuance.soleOperatorHelp")
                  : reviewableProfile && !reviewableRequest && !reviewableIssuance
                    ? t("approvals.profile.reviewActionHelp")
                    : t("approvals.design.reviewHelp");

  return (
    <section aria-labelledby="approvals-heading" className="space-y-4">
      <PageHeader
        title={t("approvals.design.title")}
        titleId="approvals-heading"
        description={t("approvals.design.answer")}
        technicalDetails={t("approvals.design.technicalDetails")}
        actions={
          <Button
            type="button"
            aria-describedby="review-request-action-help"
            disabled={summaryLoading || Boolean(visibleError) || waitingCount === 0 || ownOnly}
            onClick={reviewNextRequest}
          >
            {t("approvals.design.review")}
          </Button>
        }
      />
      <OnlyOperatorOffer wanted={hasOwnRequest && hasPermission(user, "access:read")} pick={ownPick} />
      <WaitingElsewhere canReview={canReadGeneral} canReadCeremonies={canReadIssuance} />

      <section aria-labelledby="approval-summary-heading" className="ui-panel grid gap-4 p-comfortable">
        <div className="grid gap-1">
          <h2 id="approval-summary-heading" className="text-title font-semibold">
            {summaryTitle}
          </h2>
          {!summaryLoading && !visibleError ? <p className="text-body">{countText}</p> : null}
          <p id="review-request-action-help" className="max-w-3xl text-caption text-muted-foreground">
            {reviewActionHelp}
          </p>
        </div>

        {!summaryLoading && !visibleError && reviewableRequest ? <GenericRequestSummary row={reviewableRequest} /> : null}
        {!summaryLoading && !visibleError && !reviewableRequest && reviewableIssuance ? <IssuanceRequestSummary request={reviewableIssuance} /> : null}
        {!summaryLoading && !visibleError && !reviewableRequest && !reviewableIssuance && reviewableProfile ? (
          <ProfileRequestSummary request={reviewableProfile} />
        ) : null}
      </section>

      {notice && (
        <p ref={noticeRef} tabIndex={-1} role="status" className="rounded-control border border-border bg-card p-3 text-body text-status-success">
          {notice}
        </p>
      )}
      {visibleError?.kind === "permission" && <PermissionDeniedState>{visibleError.message}</PermissionDeniedState>}
      {visibleError?.kind === "error" && <ErrorState title={t("source.approvals.unavailable.8071a7e2c8")}>{visibleError.message}</ErrorState>}

      {signingProblems && <IssuanceRequestsPanel scope="signing" currentPrincipal={user} />}
      <ApprovalDetails
        title={t("approvals.design.disclosure.queue")}
        open={open.queue}
        onToggle={(value) => setOpen((current) => ({ ...current, queue: value }))}
      >
        <div className="grid gap-4">
          <p className="max-w-3xl text-sm text-muted-foreground">{t("approvals.design.queueHelp")}</p>
          {canReadGeneral && requests.loading && !visibleError && <LoadingState>{t("source.loading.approvals.192880172b")}</LoadingState>}
          {canReadGeneral && requests.data && !visibleError && rows.length === 0 && <EmptyState title={t("approvals.design.emptyQueue")} />}
          {canReadGeneral && requests.data && !visibleError && rows.length > 0 && (
            <DataGrid ariaLabel={t("approvals.design.queueLabel")} rows={rows} columns={columns} getRowId={rowKey} />
          )}
          {canReadProfiles && waitingProfiles.length > 0 ? (
            <section className="grid gap-2" aria-label={t("approvals.profile.queueTitle")}>
              <h3 className="font-semibold">{t("approvals.profile.queueTitle")}</h3>
              {waitingProfiles.map((request) => (
                <div key={request.id} className="flex flex-wrap items-center justify-between gap-3 rounded-control border border-border p-3">
                  <div>
                    <span className="font-medium">{request.profile_name}</span>
                    <p className="text-caption text-muted-foreground">
                      {who(request.requester, request.requester_person)} · {formatDateTime(request.expires_at)}
                    </p>
                  </div>
                  <Button type="button" variant="outline" onClick={() => setSelectedProfile(request)}>
                    {t("approvals.design.review")}
                  </Button>
                </div>
              ))}
            </section>
          ) : null}
        </div>
      </ApprovalDetails>

      <ApprovalDetails
        title={t("approvals.design.disclosure.history")}
        open={open.history}
        onToggle={(value) => setOpen((current) => ({ ...current, history: value }))}
      >
        <div className="grid gap-4">
          <p className="max-w-3xl text-sm text-muted-foreground">{t("approvals.design.historyHelp")}</p>
          {open.history && canReadGeneral ? (
            <section className="grid gap-3" aria-label={t("approvals.design.generalHistoryTitle")}>
              <h3 className="font-semibold">{t("approvals.design.generalHistoryTitle")}</h3>
              {generalHistory.isPending && !generalHistory.error ? <LoadingState>{t("source.loading.approvals.192880172b")}</LoadingState> : null}
              {generalHistory.error ? (
                <ErrorState title={t("source.approvals.unavailable.8071a7e2c8")}>{approvalErrorMessage(generalHistory.error)}</ErrorState>
              ) : null}
              {completedGeneral.map((request) => (
                <article key={request.id} className="grid gap-2 rounded-control border border-border p-3 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{request.resource_name || request.resource_id}</span>
                    <StatusBadge value={request.status} />
                    <span>
                      {request.approval_count}/{request.required_approvals}
                    </span>
                  </div>
                  <p>
                    {request.action} · {request.resource_kind} · {personText(request)} · {formatDate(request.created_at)}
                  </p>
                  <p className="break-all font-mono text-xs">
                    {request.id} · {request.intent_digest}
                  </p>
                  {request.covered_by ? (
                    <p>{t("approval.covered", { who: request.covered_by.decided_by, when: formatDate(request.covered_by.decided_at) })}</p>
                  ) : null}
                  {request.ended_reason === "withdrawn_by_requester" ? <p>{t("approvals.design.withdrawnByRequester")}</p> : null}
                  <div className="flex flex-wrap items-center gap-3">
                    <Link className="w-fit text-brand-accent underline" to={approvalAuditHref(request)}>
                      {t("source.audit.trail.c1ada08ce1")}
                    </Link>
                    {request.status === "approved" && requesterMatchesPrincipal(request, user) ? (
                      <Button type="button" size="sm" variant="outline" disabled={busyKey === rowKey(request)} onClick={() => void withdraw(request)}>
                        {t("approvals.design.withdraw")}
                      </Button>
                    ) : null}
                  </div>
                </article>
              ))}
              {generalHistory.hasNextPage ? (
                <Button type="button" variant="outline" disabled={generalHistory.isFetchingNextPage} onClick={() => void generalHistory.fetchNextPage()}>
                  {t("approvals.design.loadOlder")}
                </Button>
              ) : null}
            </section>
          ) : null}
          {open.history && canReadIssuance ? (
            <IssuanceRequestsPanel
              scope="history"
              currentPrincipal={user}
              onReviewOwn={singleOperatorOn && canApproveIssuance ? openIssuanceReview : undefined}
            />
          ) : null}
          {open.history &&
          canReadIssuance &&
          !issuanceRequests.loading &&
          !issuanceRequests.errorValue &&
          issuanceItems.length === 0 &&
          (!canReadGeneral || (!generalHistory.isPending && !generalHistory.error && completedGeneral.length === 0 && !generalHistory.hasNextPage)) &&
          profileItems.every((request) => request.state === "awaiting_approval") ? (
            <EmptyState title={t("approvals.design.emptyHistory")} />
          ) : null}
          {canReadProfiles && profileItems.some((request) => request.state !== "awaiting_approval") ? (
            <section className="grid gap-2" aria-label={t("approvals.profile.historyTitle")}>
              <h3 className="font-semibold">{t("approvals.profile.historyTitle")}</h3>
              {profileItems
                .filter((request) => request.state !== "awaiting_approval")
                .map((request) => (
                  <p key={request.id} className="rounded-control border border-border p-3 text-sm">
                    {request.state === "superseded"
                      ? request.expected_active_version
                        ? t("approvals.profile.superseded", { name: request.profile_name, version: request.expected_active_version })
                        : t("approvals.profile.firstSuperseded", { name: request.profile_name })
                      : t("source.value1.value2.7c639bc99b", { value1: request.profile_name, value2: request.state })}{" "}
                    {request.approvals.filter((decision) => decision.decision !== "approve" && decision.reason).map((decision) => `(${decision.reason}) `)}·{" "}
                    {request.id}
                  </p>
                ))}
            </section>
          ) : null}
        </div>
      </ApprovalDetails>

      <ApprovalDetails
        title={t("approvals.design.disclosure.specialized")}
        open={open.specialized}
        onToggle={(value) => setOpen((current) => ({ ...current, specialized: value }))}
      >
        <section aria-labelledby="ephemeral-approvals-heading" className="grid max-w-xl gap-3">
          <div>
            <h2 id="ephemeral-approvals-heading" className="text-title font-semibold">
              {t("parity.ephemeralCredentialApprovals_9a4b68")}
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">{t("approvals.design.specializedHelp")}</p>
          </div>
          <form aria-label={t("parity.approveEphemeralCredential_760861")} className="grid gap-3" onSubmit={(event) => void approveEphemeralCredential(event)}>
            <label className="grid gap-1 text-body font-medium">
              {t("parity.requestId_63aa59")}
              <input
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs"
                value={ephemeralRequestID}
                onChange={(event) => setEphemeralRequestID(event.target.value)}
                placeholder={t("parity.req7c2f9a_03dd4e")}
                required
              />
            </label>
            <div>
              <Button type="submit" disabled={ephemeralBusy || !ephemeralRequestID.trim()}>
                {t("source.approve.issue.a4353290b7")}
              </Button>
            </div>
          </form>
          {ephemeralError && (
            <p role="alert" className="text-sm text-destructive">
              {ephemeralError}
            </p>
          )}
          {ephemeralApproval && (
            <p role="status" className="text-body text-status-success">
              {t("source.value1.approval.recorded.for.value2.by.val.87cb845f84", {
                value1: ephemeralApproval.action,
                value2: ephemeralApproval.resource,
                value3: who(ephemeralApproval.approver, ephemeralApproval.approver_person),
                value4: ephemeralApproval.approvals,
              })}
            </p>
          )}
        </section>
      </ApprovalDetails>

      <ApprovalDetails
        title={t("approvals.design.disclosure.slack")}
        open={open.slack}
        onToggle={(value) => setOpen((current) => ({ ...current, slack: value }))}
      >
        <SlackApprovalsPanel />
      </ApprovalDetails>

      <Dialog
        open={reviewDialogOpen && Boolean(selectedRequest)}
        onClose={closeReview}
        titleId="review-request-heading"
        descriptionId="review-request-description"
        initialFocusRef={reviewHeadingRef}
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(94vw,48rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        {selectedRequest ? (
          <div className="grid min-w-0 grid-cols-1 gap-4 text-sm wrap-anywhere">
            <div>
              <h2 ref={reviewHeadingRef} id="review-request-heading" className="text-title font-semibold" tabIndex={-1}>
                {t("approvals.design.review")}
              </h2>
              <p id="review-request-description" className="mt-1 max-w-3xl text-sm text-muted-foreground">
                {t("approvals.design.dialogHelp")}
              </p>
            </div>

            <GenericRequestSummary row={selectedRequest} detailed />
            <AskedList asked={selectedRequest.asked ?? []} />
            {selectedRequest.not_ready?.length ? (
              <ul className="grid gap-1 rounded-control border border-border p-4 text-sm">
                {selectedRequest.not_ready.map((line) => (
                  <li key={line} className="wrap-anywhere">
                    {line}
                  </li>
                ))}
              </ul>
            ) : null}
            {selectedRequest.resource_kind === "policy_version" ? <RuleVersionText id={selectedRequest.resource_id} /> : null}
            {selectedRequest.resource_kind === "pam_service_reconcile" ? (
              reconcileReview.data && !reconcileSourceUnavailable ? (
                <PAMReconciliationIntent
                  intent={reconcileReview.data.intent}
                  digest={reconcileReview.data.intent_digest}
                  access="approver"
                  onReadiness={setReconcilePagesDigest}
                />
              ) : (
                <ErrorState title={t("admin.access.rotation.manifestUnavailable")}>
                  <Button type="button" variant="outline" onClick={reconcileReview.refetch}>
                    {t("admin.access.dependents.retry")}
                  </Button>
                </ErrorState>
              )
            ) : null}
            {selectedRequest.resource_kind === "cloud_machine" &&
              (cloudReview.data && !cloudReviewUnavailable ? (
                <CloudChangeIntent plan={cloudReview.data} />
              ) : (
                <ErrorState title={t("discovery.machine.evidenceUnavailable")}>{cloudReview.error ?? t("discovery.machine.loadingChanges")}</ErrorState>
              ))}

            <dl className="grid min-w-0 grid-cols-1 gap-3 rounded-control border border-border bg-muted/20 p-4 sm:grid-cols-2">
              <ReviewFact label={t("approvals.design.policyResult")} value={t("approvals.design.policyRequired")} />
              <ReviewFact label={t("approvals.design.requester")} value={personText(selectedRequest)} />
              <ReviewFact label={t("approvals.design.approvalProgress")} value={`${selectedRequest.approval_count}/${selectedRequest.required_approvals}`} />
              {selectedRequest.deciders_count !== undefined ? (
                <ReviewFact
                  label={t("approvals.deciders.label")}
                  value={
                    selectedRequest.deciders_count === 0
                      ? t("approvals.deciders.none")
                      : [String(selectedRequest.deciders_count), (selectedRequest.deciders ?? []).join(", ")].filter(Boolean).join(": ")
                  }
                />
              ) : null}
              <ReviewFact label={t("approvals.design.expires")} value={formatDateTime(selectedRequest.expires_at)} />
              <ReviewFact label={t("approvals.design.requestId")} value={selectedRequest.id} mono />
              <ReviewedTarget row={selectedRequest} />
              <ReviewFact label={t("approvals.design.intentDigest")} value={selectedRequest.intent_digest} mono className="sm:col-span-2" />
            </dl>

            {selectedRequest.resource_kind === "identity" &&
              selectedRequest.action === "issue" &&
              (selectedRequest.certificate_review ? (
                <CertificateReview review={selectedRequest.certificate_review} />
              ) : (
                <p className="text-caption text-muted-foreground">{t("issuance.review.missingPolicy")}</p>
              ))}
            <section aria-labelledby="approval-evidence-heading" className="grid gap-2">
              <h3 id="approval-evidence-heading" className="font-semibold">
                {t("approvals.design.evidence")}
              </h3>
              {evidence.length > 0 ? (
                <ul className="grid gap-1 rounded-control border border-border p-3 font-mono text-xs">
                  {evidence.map((reference) => (
                    <li key={reference} className="break-all">
                      {reference}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-muted-foreground">{t("approvals.design.noEvidence")}</p>
              )}
              <p className="text-caption text-muted-foreground">{t("approvals.design.evidenceBoundary")}</p>
              <Link className="w-fit text-brand-accent underline" to={approvalAuditHref(selectedRequest)}>
                {t("source.audit.trail.c1ada08ce1")}
              </Link>
            </section>

            {requesterMatchesPrincipal(selectedRequest, user) ? (
              <p id="self-approval-help" className="rounded-control border border-warning-border bg-warning-subtle p-3 text-sm text-warning-foreground">
                {selectedRequest.resource_kind === "mcp_tool"
                  ? t("approvals.design.ownAssistant")
                  : t(
                      aloneFor({ operation: `${selectedRequest.resource_kind}/${selectedRequest.action}` })
                        ? "approvals.design.soleSelfApproval"
                        : "approvals.design.selfApproval",
                    )}
              </p>
            ) : null}

            {error ? (
              <p role="alert" className="text-sm text-destructive">
                {error.message}
              </p>
            ) : null}

            {rejectionOpen ? (
              <form className="grid gap-3 rounded-control border border-border p-4" onSubmit={(event) => void deny(event, selectedRequest)}>
                <label className="grid gap-1 font-medium">
                  {t("approvals.design.rejectionReason")}
                  <input className="ui-input font-normal" value={rejectionReason} onChange={(event) => setRejectionReason(event.target.value)} required />
                </label>
                <div className="flex flex-wrap justify-end gap-2">
                  <Button type="button" variant="ghost" onClick={() => setRejectionOpen(false)}>
                    {t("approvals.design.keepOpen")}
                  </Button>
                  <Button type="submit" variant="destructive" disabled={busyKey === rowKey(selectedRequest) || !rejectionReason.trim()}>
                    {t("approvals.design.confirmRejection")}
                  </Button>
                </div>
              </form>
            ) : (
              <div className="flex flex-wrap justify-end gap-2">
                <Button type="button" variant="ghost" onClick={closeReview}>
                  {t("source.cancel.19766ed6cc")}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={busyKey === rowKey(selectedRequest) || requesterMatchesPrincipal(selectedRequest, user)}
                  aria-describedby={requesterMatchesPrincipal(selectedRequest, user) ? "self-approval-help" : undefined}
                  onClick={() => setRejectionOpen(true)}
                >
                  {t("approvals.design.reject")}
                </Button>
                <Button
                  type="button"
                  disabled={
                    Boolean(
                      cloudReviewUnavailable || reconcileUnavailable || !approvalActionText(selectedRequest) || rotationPreview(selectedRequest) === "",
                    ) ||
                    busyKey === rowKey(selectedRequest) ||
                    requesterMatchesPrincipal(selectedRequest, user)
                  }
                  aria-describedby={requesterMatchesPrincipal(selectedRequest, user) ? "self-approval-help" : undefined}
                  onClick={() => void approve(selectedRequest)}
                >
                  {t("approvals.design.approve")}
                </Button>
                {aloneFor({ operation: `${selectedRequest.resource_kind}/${selectedRequest.action}` }) && requesterMatchesPrincipal(selectedRequest, user) ? (
                  <SingleOperatorApproveAction
                    busy={busyKey === rowKey(selectedRequest)}
                    disabled={Boolean(cloudReviewUnavailable || reconcileUnavailable || !approvalActionText(selectedRequest))}
                    onConfirm={() => approve(selectedRequest, true)}
                  />
                ) : null}
              </div>
            )}
          </div>
        ) : null}
      </Dialog>

      <Dialog
        open={Boolean(selectedProfile)}
        onClose={() => setSelectedProfile(null)}
        titleId="profile-review-request-heading"
        descriptionId="profile-review-request-description"
        initialFocusRef={profileReviewHeadingRef}
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(94vw,48rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        {selectedProfile ? (
          <div className="grid min-w-0 grid-cols-1 gap-4 text-sm wrap-anywhere">
            <div>
              <h2 ref={profileReviewHeadingRef} id="profile-review-request-heading" className="text-title font-semibold" tabIndex={-1}>
                {t("approvals.design.review")}
              </h2>
              <p id="profile-review-request-description" className="mt-1 text-muted-foreground">
                {t("approvals.profile.reviewHelp")}
              </p>
            </div>
            <ProfileRequestSummary request={selectedProfile} />
            <dl className="grid min-w-0 grid-cols-1 gap-3 rounded-control border border-border bg-muted/20 p-4 sm:grid-cols-2">
              <ReviewFact label={t("approvals.design.requester")} value={who(selectedProfile.requester, selectedProfile.requester_person)} />
              <ReviewFact label={t("approvals.design.approvalProgress")} value={`${selectedProfile.approvals.length}/${selectedProfile.required_approvals}`} />
              <ReviewFact label={t("approvals.design.expires")} value={formatDateTime(selectedProfile.expires_at)} />
              <ReviewFact label={t("approvals.design.requestId")} value={selectedProfile.id} mono />
              <ReviewFact label={t("approvals.profile.specDigest")} value={selectedProfile.spec_sha256} mono className="sm:col-span-2" />
              {selectedProfile.expected_active_version ? (
                <ReviewFact label={t("approvals.profile.baseVersion")} value={`v${selectedProfile.expected_active_version}`} />
              ) : null}
              {selectedProfile.restored_from_version ? (
                <ReviewFact label={t("approvals.profile.restoreVersion")} value={String(selectedProfile.restored_from_version)} />
              ) : null}
              {selectedProfile.restore_reason ? <ReviewFact label={t("approvals.profile.restoreReason")} value={selectedProfile.restore_reason} /> : null}
            </dl>
            <section className="grid gap-2">
              {baseVersion ? (
                baseUnavailable ? (
                  <p role="status">{baseRule.loading ? t("profiles.edit.loading") : t("profiles.edit.missing")}</p>
                ) : (
                  <RuleChanges rows={diffProfileSpecs(baseRule.data?.spec, selectedProfile.spec)} />
                )
              ) : null}
              <h3 className="font-semibold">{t("approvals.profile.proposedSpec")}</h3>
              <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-control border border-border bg-muted/20 p-3 font-mono text-xs">
                {JSON.stringify(selectedProfile.spec, null, 2)}
              </pre>
              <Link className="w-fit text-brand-accent underline" to={`/audit?q=${encodeURIComponent(selectedProfile.id)}`}>
                {t("source.audit.trail.c1ada08ce1")}
              </Link>
            </section>
            {profileRequesterMatchesPrincipal(selectedProfile, user) ? (
              <p className="rounded-control border border-warning-border bg-warning-subtle p-3 text-warning-foreground">
                {t(profileAlone ? "approvals.design.soleSelfApproval" : "approvals.design.selfApproval")}
              </p>
            ) : null}
            {error ? (
              <p role="alert" className="text-destructive">
                {error.message}
              </p>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setSelectedProfile(null)}>
                {t("source.cancel.19766ed6cc")}
              </Button>
              <Button
                type="button"
                disabled={
                  busyKey === `profile:${selectedProfile.id}` ||
                  !canApproveProfiles ||
                  baseUnavailable ||
                  profileRequesterMatchesPrincipal(selectedProfile, user) ||
                  selectedProfile.state !== "awaiting_approval"
                }
                onClick={() => void approveProfile(selectedProfile)}
              >
                {t("approvals.design.approve")}
              </Button>
              {canApproveProfiles && selectedProfile.state === "awaiting_approval" ? (
                <ProfileDenialAction
                  key={selectedProfile.id}
                  own={profileRequesterMatchesPrincipal(selectedProfile, user)}
                  busy={busyKey === `profile:${selectedProfile.id}`}
                  onConfirm={(reason) => void denyProfile(selectedProfile, reason)}
                />
              ) : null}
              {profileAlone &&
              !baseUnavailable &&
              canApproveProfiles &&
              profileRequesterMatchesPrincipal(selectedProfile, user) &&
              selectedProfile.state === "awaiting_approval" ? (
                <SingleOperatorApproveAction busy={busyKey === `profile:${selectedProfile.id}`} onConfirm={() => approveProfile(selectedProfile, true)} />
              ) : null}
            </div>
          </div>
        ) : null}
      </Dialog>

      <Dialog
        open={issuanceReviewOpen && Boolean(selectedIssuance)}
        onClose={closeIssuanceReview}
        titleId="issuance-review-request-heading"
        descriptionId="issuance-review-request-description"
        initialFocusRef={issuanceReviewHeadingRef}
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(94vw,48rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        {selectedIssuance ? (
          <div className="grid min-w-0 grid-cols-1 gap-4 text-sm wrap-anywhere">
            <div>
              <h2 ref={issuanceReviewHeadingRef} id="issuance-review-request-heading" className="text-title font-semibold" tabIndex={-1}>
                {t("approvals.design.review")}
              </h2>
              <p id="issuance-review-request-description" className="mt-1 max-w-3xl text-sm text-muted-foreground">
                {t("approvals.design.dialogHelp")}
              </p>
            </div>

            <IssuanceRequestSummary request={selectedIssuance} />
            <CertificateReview review={selectedIssuance} inactiveReasonId="issuance-inactive-rule" />

            <dl className="grid min-w-0 grid-cols-1 gap-3 rounded-control border border-border bg-muted/20 p-4 sm:grid-cols-2">
              <ReviewFact label={t("approvals.design.policyResult")} value={t("approvals.design.policyRequired")} />
              <ReviewFact label={t("approvals.design.requester")} value={who(selectedIssuance.requester, selectedIssuance.requester_person)} />
              <ReviewFact label={translateNow("source.profile.d696a35bdd")} value={selectedIssuance.profile || "—"} mono />
              <ReviewFact
                label={translateNow("source.owner.4b1b8aa360")}
                value={selectedIssuance.owner_id ? <OwnerName id={selectedIssuance.owner_id} /> : "—"}
              />
              <ReviewFact label={t("issuance.review.deadline")} value={formatDateTime(selectedIssuance.expires_at)} />
              <ReviewFact label={t("approvals.design.requestId")} value={selectedIssuance.id} mono />
            </dl>

            <section aria-labelledby="issuance-approval-evidence-heading" className="grid gap-2">
              <h3 id="issuance-approval-evidence-heading" className="font-semibold">
                {t("approvals.design.evidence")}
              </h3>
              <p className="text-caption text-muted-foreground">{t("approvals.design.evidenceBoundary")}</p>
              <Link className="w-fit text-brand-accent underline" to={`/audit?q=${encodeURIComponent(selectedIssuance.id)}`}>
                {t("source.audit.trail.c1ada08ce1")}
              </Link>
            </section>

            <p className="rounded-control border border-border bg-muted/20 p-3 text-sm text-muted-foreground">{t("approvals.design.consequence.issue")}</p>

            {error ? (
              <p role="alert" className="text-sm text-destructive">
                {error.message}
              </p>
            ) : null}

            {issuanceDecisionHelp && (
              <p id={decisionHelpId} className="text-sm font-medium">
                {issuanceDecisionHelp}
              </p>
            )}
            {issuanceRejectionOpen && !issuanceDecisionHelp ? (
              <form className="grid gap-3 rounded-control border border-border p-4" onSubmit={(event) => void denyIssuance(event, selectedIssuance)}>
                <label className="grid gap-1 font-medium">
                  {t("approvals.design.rejectionReason")}
                  <input
                    className="ui-input font-normal"
                    value={issuanceRejectionReason}
                    onChange={(event) => setIssuanceRejectionReason(event.target.value)}
                    required
                  />
                </label>
                <div className="flex flex-wrap justify-end gap-2">
                  <Button type="button" variant="ghost" onClick={() => setIssuanceRejectionOpen(false)}>
                    {t("approvals.design.keepOpen")}
                  </Button>
                  <Button type="submit" variant="destructive" disabled={busyKey === `issuance:${selectedIssuance.id}` || !issuanceRejectionReason.trim()}>
                    {t("approvals.design.confirmRejection")}
                  </Button>
                </div>
              </form>
            ) : (
              <div className="flex flex-wrap justify-end gap-2">
                <Button type="button" variant="ghost" onClick={closeIssuanceReview}>
                  {t("source.cancel.19766ed6cc")}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  disabled={!canApproveIssuance || selectedOwnIssuance || busyKey === `issuance:${selectedIssuance.id}`}
                  aria-describedby={decisionHelpId}
                  onClick={() => setIssuanceRejectionOpen(true)}
                >
                  {t("approvals.design.reject")}
                </Button>
                <Button
                  type="button"
                  disabled={!canApproveIssuance || selectedOwnIssuance || selectedIssuance.profile_inactive || busyKey === `issuance:${selectedIssuance.id}`}
                  aria-describedby={decisionHelpId ?? (selectedIssuance.profile_inactive ? "issuance-inactive-rule" : undefined)}
                  onClick={() => void approveIssuance(selectedIssuance)}
                >
                  {t("approvals.design.approve")}
                </Button>
                {canConfirmOwn ? (
                  <SingleOperatorApproveAction busy={busyKey === `issuance:${selectedIssuance.id}`} onConfirm={() => approveIssuance(selectedIssuance, true)} />
                ) : null}
              </div>
            )}
          </div>
        ) : null}
      </Dialog>
    </section>
  );
}

function ApprovalDetails({ title, open, onToggle, children }: { title: string; open: boolean; onToggle: (open: boolean) => void; children: ReactNode }) {
  return (
    <details className="rounded-panel border border-border bg-card shadow-elevation1" open={open} onToggle={(event) => onToggle(event.currentTarget.open)}>
      <summary className="cursor-pointer px-4 py-3 font-semibold text-foreground">{title}</summary>
      <div className="border-t border-border p-4">{open ? children : null}</div>
    </details>
  );
}

function GenericRequestSummary({ row, detailed = false }: { row: ApprovalQueueRow; detailed?: boolean }) {
  const { formatDateTime, t } = useTranslation();
  return (
    <section aria-label={t("approvals.design.nextRequest")} className="grid gap-3 rounded-control border border-border bg-muted/20 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Eyebrow as="p">{t("approvals.design.change")}</Eyebrow>
          <h3 className="mt-1 text-lg font-semibold wrap-anywhere">{actionSummary(row)}</h3>
        </div>
        <StatusBadge vocabulary="lifecycle" value="pending" label={t("approvals.design.policyRequiredShort")} tone="warning" />
      </div>
      <dl className="grid gap-3 sm:grid-cols-3">
        <ReviewFact label={t("approvals.design.why")} value={row.reason || t("approvals.design.noReason")} />
        <ReviewFact label={t("approvals.design.consequence")} value={t(approvalActionText(row)?.[1] ?? "approvals.design.consequence.unsupported")} />
        <ReviewFact label={t("approvals.design.requester")} value={personText(row)} />
      </dl>
      {row.resource_kind === "secret" ? (
        <p className="text-sm text-muted-foreground">
          {t("approvals.design.secretWho")}{" "}
          <Link className="text-brand-accent underline" to={row.action === "rotate" ? "/secrets?focus=rotation" : "/secrets"}>
            {t(row.action === "rotate" ? "approvals.design.secretOpenRotation" : "approvals.design.secretOpen")}
          </Link>
        </p>
      ) : null}
      {row.resource_kind === "identity" && row.own_request ? (
        <p className="text-sm text-muted-foreground">
          {t("approvals.design.identityFinish")}{" "}
          <Link className="text-brand-accent underline" to="/connectors">
            {t("approvals.design.identityFinishOpen")}
          </Link>
        </p>
      ) : null}
      {!detailed ? <p className="text-caption text-muted-foreground">{t("approvals.design.expiresOn", { date: formatDateTime(row.expires_at) })}</p> : null}
    </section>
  );
}

function IssuanceRequestSummary({ request }: { request: IssuanceRequest }) {
  const { formatDateTime, t } = useTranslation();
  return (
    <section aria-label={t("approvals.design.nextRequest")} className="grid gap-3 rounded-control border border-border bg-muted/20 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Eyebrow as="p">{t("approvals.design.change")}</Eyebrow>
          <h3 className="mt-1 text-lg font-semibold wrap-anywhere">{t("approvals.design.issueSubject", { subject: request.subject })}</h3>
        </div>
        <StatusBadge vocabulary="lifecycle" value="pending" label={t("approvals.design.policyRequiredShort")} tone="warning" />
      </div>
      <dl className="grid gap-3 sm:grid-cols-3">
        <ReviewFact label={t("approvals.design.why")} value={request.justification || t("approvals.design.noReason")} />
        <ReviewFact label={t("approvals.design.consequence")} value={t("approvals.design.consequence.issue")} />
        <ReviewFact label={t("approvals.design.requester")} value={personText(request)} />
        <ReviewFact
          label={t("request.wizard.issuerLabel")}
          value={
            request.issuer
              ? t("request.wizard.issuerSummary", { name: request.issuer.name, source: request.issuer.source, id: request.issuer.id })
              : t("request.wizard.issuerLegacy")
          }
        />
      </dl>
      <p className="text-caption text-muted-foreground">{t("approvals.design.expiresOn", { date: formatDateTime(request.expires_at) })}</p>
    </section>
  );
}

// A pending rotation can predate structured preview evidence. Keep the
// original refs visible, but never choose one of several fingerprints.
function rotationPreview(row: ApprovalQueueRow): string | null {
  if (row.resource_kind !== "mcp_tool" || row.action !== "execute") return null;
  const operations = row.evidence_refs.filter((ref) => ref.startsWith("operation:"));
  if (!operations.includes("operation:rotateStaticSecret")) return null;
  const refs = row.evidence_refs.filter((ref) => ref.startsWith("preview:"));
  if (operations.length !== 1 || refs.length !== 1 || !/^[1-9][0-9]*$/.test(row.target_version)) return "";
  const digest = refs[0].slice("preview:".length);
  return /^sha256:[0-9a-f]{64}$/.test(digest) ? digest : "";
}

function ReviewedTarget({ row }: { row: ApprovalQueueRow }) {
  const { t } = useTranslation();
  const preview = rotationPreview(row);
  if (preview !== null) {
    return (
      <>
        <ReviewFact label={t("approvals.design.targetVersion")} value={row.target_version} mono />
        {preview ? <ReviewFact label={t("approvals.design.rotationFingerprint")} value={preview} mono className="sm:col-span-2" /> : null}
        <ReviewFact
          label={t("approvals.design.rotationCheck")}
          value={t(preview ? "approvals.design.rotationCompare" : "approvals.design.rotationMissing")}
          className="sm:col-span-2"
        />
      </>
    );
  }
  // Dynamic leases have no numeric revision. Scope this exception to a single
  // immutable MCP operation so zero remains meaningful for versioned targets.
  const operations = row.evidence_refs.filter((ref) => ref.startsWith("operation:"));
  if (
    row.resource_kind !== "mcp_tool" ||
    row.action !== "execute" ||
    row.target_version !== "0" ||
    operations.length !== 1 ||
    (operations[0] !== "operation:renewDynamicSecretLease" && operations[0] !== "operation:revokeDynamicSecretLease")
  ) {
    return <ReviewFact label={t("approvals.design.targetVersion")} value={row.target_version} mono />;
  }
  const leases = row.evidence_refs.filter((ref) => ref.startsWith("lease:"));
  const states = row.evidence_refs.filter((ref) => ref.startsWith("lease-state:"));
  const id = leases.length === 1 ? leases[0].slice("lease:".length) : "";
  const digest = states.length === 1 ? states[0].slice("lease-state:".length) : "";
  if (!/^lease-(?:[0-9a-f]{24}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$/i.test(id) || !/^sha256:[0-9a-f]{64}$/.test(digest)) {
    return <ReviewFact label={t("approvals.design.leaseReference")} value={t("approvals.design.leaseUnknown")} />;
  }
  return (
    <>
      <ReviewFact label={t("approvals.design.reviewedLease")} value={id} mono />
      <ReviewFact label={t("approvals.design.reviewedLeaseState")} value={digest} mono className="sm:col-span-2" />
    </>
  );
}

/** The rule itself: an approver agrees to a text, not to its ID. */
function RuleVersionText({ id }: { id: string }) {
  const { t } = useTranslation();
  const version = useApiQuery(["policy-version", id], () => api.policyVersion(id), { retry: false });
  if (version.error) return <ErrorState title={t("approval.ruleText")}>{t("approval.ruleTextUnavailable")}</ErrorState>;
  if (!version.data) return null;
  return (
    <section className="grid min-w-0 gap-2">
      <h3 className="font-semibold">{t("approval.ruleText")}</h3>
      <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-control border border-border bg-muted/20 p-3 font-mono text-xs">
        {version.data.module}
      </pre>
    </section>
  );
}

/** What was asked for, one fact at a time. The texts come from the request. */
function AskedList({ asked }: { asked: { argument: string; text: string }[] }) {
  const { t } = useTranslation();
  if (asked.length === 0) return null;
  return (
    <section aria-labelledby="approval-asked-heading" className="grid gap-2 rounded-control border border-border p-4">
      <h3 id="approval-asked-heading" className="font-semibold">
        {t("approvals.design.asked")}
      </h3>
      <p className="text-caption text-muted-foreground">{t("approvals.design.askedHelp")}</p>
      <dl className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-[minmax(8rem,auto)_1fr]">
        {asked.map(({ argument, text }, index) => (
          <Fragment key={`${index} ${argument}`}>
            <dt className="text-caption font-medium text-muted-foreground">{argument}</dt>
            <dd className="wrap-anywhere text-sm">
              <bdi>{text}</bdi>
            </dd>
          </Fragment>
        ))}
      </dl>
    </section>
  );
}

/** What waits and is not in this list: requests that only an administrator may see, and key
 * ceremonies, which are decided with their authority. */
function WaitingElsewhere({ canReview, canReadCeremonies }: { canReview: boolean; canReadCeremonies: boolean }) {
  const { t } = useTranslation();
  const administrators = useApiQuery(["approval-requests", "administrators"], api.approvalsForAdministrators, { enabled: canReview, retry: false });
  const ceremonies = useApiQuery(["ca-ceremonies-pending"], () => api.caCeremonies("pending"), { enabled: canReadCeremonies, retry: false });
  const hidden = administrators.data ?? 0;
  const waiting = ceremonies.data?.length ?? 0;
  if (hidden === 0 && waiting === 0) return <ProviderRequestsWaiting />;
  return (
    <ul className="grid gap-2 rounded-control border border-border bg-muted p-3 text-sm">
      <li className="empty:hidden">
        <ProviderRequestsWaiting />
      </li>
      {hidden > 0 ? <li>{t("approvals.design.forAdministrators", { count: hidden })}</li> : null}
      {ceremonies.data?.map((ceremony) => (
        <li key={ceremony.id} className="grid gap-2 rounded-control border border-border bg-card p-3">
          <p className="font-medium">{ceremonyPurposeText(t, ceremony.purpose)}</p>
          <p>{ceremonyApprovalText(t, ceremony)}</p>
          <CeremonyReviewFacts ceremony={ceremony} />
          <CeremonyExecute ceremony={ceremony} withFacts={false} />
        </li>
      ))}
      {waiting > 0 ? (
        <li>
          <Link className="text-brand-accent underline" to="/ca-hierarchy?tab=lifecycle">
            {t("approvals.design.openCeremonies")}
          </Link>
        </li>
      ) : null}
    </ul>
  );
}

function ReviewFact({ label, value, mono = false, className = "" }: { label: string; value: ReactNode; mono?: boolean; className?: string }) {
  return (
    <div className={`min-w-0 ${className}`}>
      <dt className="text-caption font-medium text-muted-foreground">{label}</dt>
      <dd className={`mt-1 wrap-anywhere text-sm ${mono ? "font-mono text-xs" : ""}`}>{value}</dd>
    </div>
  );
}

function actionSummary(row: ApprovalQueueRow): string {
  const resource = row.resource_name || row.resource_id;
  const text = approvalActionText(row);
  if (!text) return translateNow("approvals.design.action.unsupported", { action: row.action, resource });
  const [key] = text;
  return key === "caHierarchy.custody.actions.zeroize.label" ? translateNow(key, { keyId: resource }) : translateNow(key, { resource });
}

// The sign-in's name and address stand beside the identity provider's ID, when known.
function personText(request: { requester: string; requester_person?: string }): string {
  return who(request.requester, request.requester_person);
}

function rowKey(row: ApprovalQueueRow): string {
  return row.id;
}

function issuanceRequesterMatchesPrincipal(request: IssuanceRequest, principal: { subject: string; email?: string } | null): boolean {
  if (!principal) return false;
  const requester = request.requester.trim().toLowerCase();
  return Boolean(requester && [principal.subject, principal.email].some((candidate) => candidate?.trim().toLowerCase() === requester));
}

function profileRequesterMatchesPrincipal(request: ProfileEditApprovalRecord, principal: { subject: string; email?: string } | null): boolean {
  if (!principal) return false;
  const requester = request.requester.trim().toLowerCase();
  return Boolean(requester && [principal.subject, principal.email].some((candidate) => candidate?.trim().toLowerCase() === requester));
}

function ProfileRequestSummary({ request }: { request: ProfileEditApprovalRecord }) {
  const { t } = useTranslation();
  return (
    <section aria-label={t("approvals.design.nextRequest")} className="grid gap-2 rounded-control border border-border bg-muted/20 p-4">
      <Eyebrow as="p">{t("approvals.design.change")}</Eyebrow>
      <h3 className="text-lg font-semibold">{request.profile_name}</h3>
      <p>{t("approvals.profile.consequence")}</p>
    </section>
  );
}

function ApprovalQuorum({ have, need }: { have: number; need: number }) {
  const remaining = Math.max(0, need - have);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="inline-flex items-baseline gap-1" aria-label={translateNow("source.value1.value2.7d8908f134", { value1: have, value2: need })}>
        <Num className="font-medium">{String(have)}</Num>
        <span className="text-caption text-muted-foreground">/</span>
        <Num>{String(need)}</Num>
      </span>
      {remaining > 0 ? (
        <StatusBadge vocabulary="lifecycle" value="pending" label={translateNow("approvals.quorum.remaining", { count: String(remaining) })} tone="warning" />
      ) : (
        <StatusBadge vocabulary="lifecycle" value="approved" label={translateNow("approvals.quorum.met")} tone="success" />
      )}
    </div>
  );
}

function noticeForError(err: unknown): Notice {
  if (isAccessDenied(err)) {
    return { kind: "permission", message: translateNow("source.your.session.cannot.read.tenant.approval.r.220db554b4") };
  }
  return { kind: "error", message: apiProblemMessage(err, "Could not load approvals") };
}

function approvalErrorMessage(err: unknown): string {
  if (err instanceof ApiError && err.isRateLimited) {
    return err.retryAfterSeconds != null
      ? `Approval rate limited — please retry in ${err.retryAfterSeconds}s.`
      : "Approval rate limited — please retry shortly.";
  }
  return apiProblemMessage(err, "Approval failed");
}
