import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { isSignedInPerson, OnlyOperatorOffer, SingleOperatorApproveAction, useSingleOperatorMode } from "@/components/SingleOperatorApproval";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type CAAuthority, type CACeremonyPlanPreview, type CAKeyCeremony } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { ceremonyApprovalText, ceremonyStatusText, rootCeremonyRequest, rootCeremonySpec } from "@/lib/rootCeremony";
import { AuthorityFields, useAuthorityDraft } from "@/pages/cahierarchy/AuthorityFields";
import { CACeremonyReviewDialog } from "@/pages/cahierarchy/CAHierarchyCeremonyParts";

type TrackedCeremony = { id: string; purpose: string; authority_id?: string };
type Principal = { tenant_id: string; subject: string; email?: string };
function activeRoot(root: CAAuthority | undefined, tenant: string): root is CAAuthority {
  return Boolean(
    root?.id &&
    root.tenant_id === tenant &&
    root.kind === "root" &&
    root.status === "active" &&
    root.signer_handle &&
    root.certificate_pem?.startsWith("-----BEGIN CERTIFICATE-----"),
  );
}
export function SetupRootCeremony({
  user,
  onSelect,
  onWorking,
}: {
  user: Principal;
  onSelect: (id: string) => Promise<void>;
  onWorking?: (busy: boolean) => void;
}) {
  const { t } = useTranslation();
  const [opened, setOpened] = useState<TrackedCeremony | null>(null);
  const [closedPredecessor, setClosedPredecessor] = useState("");
  const [creating, setCreating] = useState(false);
  const [recordedRoot, setRecordedRoot] = useState("");
  const draft = useAuthorityDraft(rootCeremonySpec);
  const chosen = draft.spec();
  const request = { ...rootCeremonyRequest, spec: typeof chosen === "string" ? rootCeremonySpec : chosen };
  async function readPlan() {
    const plan = await api.previewCACeremony({ ...request, find_existing_root: true });
    if (
      !plan.ready ||
      plan.operation !== "create_root" ||
      !(Number.isInteger(plan.approval_threshold) && plan.approval_threshold >= 1) ||
      !/^[a-f0-9]{64}$/.test(plan.request_fingerprint) ||
      !/^[a-f0-9]{64}$/.test(plan.root_review_key ?? "") ||
      plan.preview_writes?.length !== 0 ||
      plan.preview_external_effects?.length !== 0
    ) {
      throw new Error(t("wizard.authority.reviewMismatch"));
    }
    if (plan.existing_root_ceremony && (!plan.existing_root_ceremony.id || !/^root:[a-f0-9]{64}$/.test(plan.existing_root_ceremony.purpose))) {
      throw new Error(t("wizard.authority.receiptMismatch"));
    }
    return plan;
  }
  const discovery = useApiQuery(["setup-root-review", user.tenant_id, user.subject], readPlan, { retry: false });
  const [preview, setPreview] = useState<CACeremonyPlanPreview | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const running = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const candidate = opened ?? discovery.data?.existing_root_ceremony;
  const tracked = candidate?.id !== closedPredecessor ? candidate : null;

  function checkCeremony(row: CAKeyCeremony, expected?: TrackedCeremony, reviewedThreshold?: number) {
    if (
      !row.id ||
      row.tenant_id !== user.tenant_id ||
      !isSignedInPerson(row.opener, user) ||
      !(Number.isInteger(row.threshold) && row.threshold >= 1) ||
      (reviewedThreshold !== undefined && row.threshold !== reviewedThreshold) ||
      !/^root:[0-9a-f]{64}$/.test(row.purpose) ||
      (expected && (row.id !== expected.id || row.purpose !== expected.purpose))
    ) {
      throw new Error(t("wizard.authority.receiptMismatch"));
    }
    return row;
  }
  const ceremony = useApiQuery(
    ["setup-root-ceremony", user.tenant_id, user.subject, tracked?.id],
    async () => {
      if (!tracked) throw new Error(t("wizard.authority.receiptMismatch"));
      return checkCeremony(await api.caCeremony(tracked.id), tracked);
    },
    { enabled: Boolean(tracked), retry: false },
  );
  const row = ceremony.data;
  const discoveredRoot = discovery.data?.existing_root_ceremony;
  const recoveredID = row?.status === "completed" && discoveredRoot?.id === tracked?.id ? discoveredRoot?.authority_id : "";
  const resultID = recordedRoot || recoveredID;
  function refresh() {
    discovery.refetch();
    ceremony.refetch();
  }
  const isOpener = isSignedInPerson(row?.opener, user);
  const sole = useSingleOperatorMode(isOpener && row?.status === "pending", { kind: "ca_ceremonies" });
  // Approving with other people is not on offer to somebody who works alone.
  const alone = useSingleOperatorMode(true, { kind: "ca_ceremonies" });
  async function action(operation: () => Promise<void>) {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    onWorking?.(true);
    setError("");
    try {
      await operation();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      running.current = false;
      setBusy(false);
      onWorking?.(false);
    }
  }
  async function review() {
    if (typeof chosen === "string") throw new Error(chosen);
    const plan = await readPlan();
    if (plan.existing_root_ceremony && plan.existing_root_ceremony.id !== closedPredecessor) {
      setOpened(plan.existing_root_ceremony);
      return;
    }
    setPreview(plan);
  }
  async function open() {
    if (!preview?.root_review_key || tracked) return;
    const opened = checkCeremony(
      await api.createCACeremony({ ...request, threshold: preview.approval_threshold }, "setup-root-open-" + preview.root_review_key),
      undefined,
      preview.approval_threshold,
    );
    setOpened({ id: opened.id, purpose: opened.purpose });
    setPreview(null);
  }
  async function approve() {
    if (!tracked || !sole || row?.status !== "pending" || !isOpener) return;
    checkCeremony(await api.approveCACeremony(tracked.id, { singleOperator: true }, "setup-root-sole-" + tracked.id), tracked);
    ceremony.refetch();
  }
  async function selectRecordedRoot(id: string) {
    const current = (await api.caAuthorities()).items.find((item) => item.id === id);
    if (!activeRoot(current, user.tenant_id)) throw new Error(t("wizard.authority.rootUnverified"));
    if (mounted.current) await onSelect(id);
  }
  async function create() {
    if (!tracked) return;
    if (recordedRoot) return selectRecordedRoot(recordedRoot);
    const fresh = checkCeremony(await api.caCeremony(tracked.id), tracked);
    if (recoveredID && fresh.status === "completed") return selectRecordedRoot(recoveredID);
    const ready = fresh.status === "pending" && fresh.approvals >= fresh.threshold;
    if (!ready && !(creating && fresh.status === "completed")) {
      ceremony.refetch();
      throw new Error(t("wizard.authority.approvalsRequired"));
    }
    setCreating(true);
    // What was approved is what is created, also after a reload of this page.
    const spec = fresh.review?.approved_request?.spec ?? request.spec;
    const root = await api.createRootCA({ ceremony_id: tracked.id, spec }, "setup-root-create-" + tracked.id);
    if (!activeRoot(root, user.tenant_id)) throw new Error(t("wizard.authority.rootUnverified"));
    setCreating(false);
    setRecordedRoot(root.id);
    await selectRecordedRoot(root.id);
  }
  const quorum = row?.status === "pending" && row.approvals >= row.threshold;
  const closed = row?.status === "cancelled" || row?.status === "canceled" || row?.status === "expired";
  return (
    <section className="grid gap-3" aria-label={t("wizard.authority.builtIn")}>
      {discovery.error && !opened ? (
        <>
          <p role="alert">{discovery.error}</p>
          <Button type="button" variant="outline" onClick={discovery.refetch}>
            {t("wizard.authority.refresh")}
          </Button>
        </>
      ) : !tracked ? (
        <>
          <AuthorityFields draft={draft} brief />
          <Button type="button" variant="outline" disabled={busy || !discovery.data} onClick={() => void action(review)}>
            {t("wizard.authority.review")}
          </Button>
        </>
      ) : (
        <>
          <p>
            {t("wizard.authority.ceremony")} <code>{tracked.id}</code>
          </p>
          {row && <p>{t("wizard.authority.quorum", { status: ceremonyStatusText(row), progress: ceremonyApprovalText(t, row, "setup") })}</p>}
          {ceremony.error && <p role="alert">{ceremony.error}</p>}
          {row?.status === "completed" && !resultID && !creating && <p role="alert">{t("wizard.authority.unreadable")}</p>}
          <Button type="button" variant="outline" disabled={busy || ceremony.fetching} onClick={refresh}>
            {t("wizard.authority.refresh")}
          </Button>
          {sole && !quorum && <SingleOperatorApproveAction busy={busy} onConfirm={() => action(approve)} />}
          <OnlyOperatorOffer wanted={isOpener && row?.status === "pending" && !quorum} pick={{ kind: "ca_ceremonies" }} />
          <Button type="button" disabled={busy || !row || (!quorum && !creating && !resultID)} onClick={() => void action(create)}>
            {t(recordedRoot ? "wizard.authority.selectCreated" : creating || resultID ? "wizard.authority.recover" : "wizard.authority.create")}
          </Button>
          {closed && !resultID && (
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() =>
                void action(async () => {
                  setClosedPredecessor(tracked.id);
                  setOpened(null);
                  setCreating(false);
                  setRecordedRoot("");
                })
              }
            >
              {t("wizard.authority.restart")}
            </Button>
          )}
        </>
      )}
      {!alone && (
        <Link className="text-link underline" to="/ca-hierarchy?tab=lifecycle">
          {t("wizard.authority.custody")}
        </Link>
      )}
      {error && !preview && <p role="alert">{error}</p>}
      {preview && (
        <CACeremonyReviewDialog
          busy={busy}
          error={error || null}
          preview={preview}
          onClose={() => {
            if (!busy) setPreview(null);
          }}
          onConfirm={() => void action(open)}
        />
      )}
    </section>
  );
}
