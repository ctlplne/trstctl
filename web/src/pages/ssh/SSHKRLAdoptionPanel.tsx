import { useEffect, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { ApprovalWaitNote } from "@/components/ApprovalWaitNote";
import { Dialog } from "@/components/Dialog";
import { ErrorState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { ApprovalRequestList, PendingApprovalRequest, SSHKRLAdoption, SSHKRLAdoptionRecord } from "@/lib/api-types.gen";
import { ApiError, req } from "@/lib/apiTransport";
import { apiProblemMessage } from "@/lib/apiProblem";
import { downloadText } from "@/lib/downloadText";
import { adoptSSHKRL, getSSHKRLAdoption, listSSHKRLAdoptions, resetSSHKRLAdoption } from "@/lib/heldActionsApi";
import { findOwnOpenApproval } from "@/lib/openApproval";
import { readOutcome } from "@/lib/readOutcome";
import { useLoad } from "@/lib/useLoad";
import { useRetryKey } from "@/lib/useRetryKey";
import { who } from "@/lib/people";

const MAX_LIST_BYTES = 4 * 1024 * 1024;

async function sha256Hex(blob: Blob): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  const raw = atob(value);
  const bytes = new Uint8Array(raw.length);
  for (let index = 0; index < raw.length; index += 1) bytes[index] = raw.charCodeAt(index);
  return bytes;
}

type Picked = { file: File; sha256: string };

/** An adoption that waits for another administrator, from this session or found again. */
type OpenAdoption = { approval_request_id?: string; approval_count?: number; required_approvals?: number; status: string; expires_at?: string };

function openAdoptionOf(request: PendingApprovalRequest): OpenAdoption {
  return {
    approval_request_id: request.id,
    approval_count: request.approval_count,
    required_approvals: request.required_approvals,
    status: request.status,
    expires_at: request.expires_at,
  };
}

function Adopt({ onAdopted }: { onAdopted: () => void }) {
  const { t } = useTranslation();
  const [picked, setPicked] = useState<Picked | null>(null);
  const [pickError, setPickError] = useState<string | null>(null);
  const [review, setReview] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<OpenAdoption | null>(null);
  const { user } = useAuth();
  const subject = user?.subject;
  const [earlier, setEarlier] = useState<PendingApprovalRequest[]>([]);
  const [alone, setAlone] = useState(false);
  const [typed, setTyped] = useState("");
  const [done, setDone] = useState<SSHKRLAdoption | null>(null);
  const key = useRetryKey();

  // Requests that wait from before, listed by their list digest, so the person
  // knows which file to choose again.
  useEffect(() => {
    if (!subject) return;
    const controller = new AbortController();
    void Promise.all(
      ["pending", "approved"].map((status) =>
        req<ApprovalRequestList>(`/api/v1/approval-requests?status=${status}&limit=100`, { signal: controller.signal }).then(
          (list) => list.items ?? [],
          () => [] as PendingApprovalRequest[],
        ),
      ),
    ).then((pages) => {
      if (controller.signal.aborted) return;
      setEarlier(pages.flat().filter((item) => item.requester === subject && item.resource_kind === "ssh_krl_adoption" && item.action === "adopt"));
    });
    return () => controller.abort();
  }, [subject]);

  async function pick(file: File | undefined) {
    setPicked(null);
    setPending(null);
    setAlone(false);
    setTyped("");
    setDone(null);
    setError(null);
    setPickError(null);
    if (!file) return;
    if (file.size === 0 || file.size > MAX_LIST_BYTES) {
      setPickError(t("sshAdopt.fileSize"));
      return;
    }
    try {
      const sha256 = await sha256Hex(file);
      setPicked({ file, sha256 });
      // The person's own open request for this exact list survives a reload.
      const open = subject
        ? await findOwnOpenApproval({ requester: subject, kind: "ssh_krl_adoption", actions: ["adopt"], reference: `ssh-krl-adoption:${sha256}` })
        : null;
      if (open) setPending(openAdoptionOf(open));
    } catch {
      setPickError(t("sshAdopt.hashFailed"));
    }
  }

  async function send(options: { approvalRequestID?: string; confirmSHA256?: string }) {
    if (!picked) return;
    setBusy(true);
    setError(null);
    try {
      const result = await adoptSSHKRL(picked.file, options, key.keyFor({ sha: picked.sha256, ...options }));
      key.finish();
      setReview(false);
      if (result.status === "pending_approval") {
        setPending({
          approval_request_id: result.approval_request_id,
          approval_count: result.approval_count,
          required_approvals: result.required_approvals,
          status: "pending",
        });
        return;
      }
      setPending(null);
      setAlone(false);
      setDone(result);
      onAdopted();
    } catch (err) {
      if (err instanceof ApiError && err.status === 400 && /confirm_sha256/.test(err.message)) {
        // The tenant has one administrator: nobody else can approve, so the person confirms the list.
        setReview(false);
        setAlone(true);
      } else setError(apiProblemMessage(err, t("sshAdopt.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-3">
      <Field label={t("sshAdopt.file")} description={t("sshAdopt.fileHelp")}>
        {(control) => <Input {...control} type="file" onChange={(event) => void pick(event.target.files?.[0])} />}
      </Field>
      {earlier.length > 0 && !picked
        ? earlier.map((item) => (
            <p key={item.id} role="note" className="text-sm text-muted-foreground">
              {t("sshAdopt.openRequest", { sha: item.resource_id.replace("ssh-krl-adoption:", "") })}
            </p>
          ))
        : null}
      {pickError ? (
        <p role="alert" className="text-sm text-destructive">
          {pickError}
        </p>
      ) : null}
      {picked ? (
        <dl className="grid gap-1 text-sm">
          <div>
            <dt className="text-caption font-medium text-muted-foreground">{t("sshAdopt.fileName")}</dt>
            <dd>{picked.file.name}</dd>
          </div>
          <div>
            <dt className="text-caption font-medium text-muted-foreground">{t("sshAdopt.fileDigest")}</dt>
            <dd className="break-all font-mono text-xs">{picked.sha256}</dd>
          </div>
        </dl>
      ) : null}
      {error ? <ErrorState title={t("sshAdopt.failed")}>{error}</ErrorState> : null}
      {pending ? (
        <div className="grid gap-2 rounded-control border border-border p-3 text-sm">
          <p>{t("sshAdopt.pending")}</p>
          <ApprovalWaitNote
            status={pending.status}
            count={pending.approval_count ?? 0}
            required={pending.required_approvals ?? 1}
            expiresAt={pending.expires_at}
            who={t("approvalWait.whoAdopt")}
          />
          <div>
            <Button type="button" size="sm" loading={busy} onClick={() => void send({ approvalRequestID: pending.approval_request_id })}>
              {t("sshAdopt.sendAgain")}
            </Button>
          </div>
        </div>
      ) : null}
      {alone && picked ? (
        <div className="grid gap-2 rounded-control border border-border p-3 text-sm">
          <p>{t("sshAdopt.alone")}</p>
          <Field label={t("sshAdopt.typeDigest")} description={t("sshAdopt.typeDigestHelp")}>
            {(control) => <Input {...control} value={typed} autoComplete="off" spellCheck={false} onChange={(event) => setTyped(event.target.value)} />}
          </Field>
          <div>
            <Button
              type="button"
              variant="destructive"
              loading={busy}
              disabled={typed.trim().toLowerCase() !== picked.sha256}
              onClick={() => void send({ confirmSHA256: typed.trim().toLowerCase() })}
            >
              {t("sshAdopt.adoptAlone")}
            </Button>
          </div>
        </div>
      ) : null}
      {done ? (
        <div role="status" className="grid gap-1 rounded-control border border-status-success/30 bg-status-success/10 p-3 text-sm">
          <p className="font-medium">{done.already_carried ? t("sshAdopt.alreadyCarried") : t("sshAdopt.adopted")}</p>
          <p>
            {t("sshAdopt.carried", {
              serials: done.carried.serial_ranges,
              ids: done.carried.key_ids,
              keys: done.carried.keys + done.carried.key_hashes,
              scoped: done.carried.scoped_to_ca,
            })}
          </p>
          <p>{t("sshAdopt.version", { version: done.krl.krl_version })}</p>
          {done.sole_operator ? <p>{t("sshAdopt.soleOperator")}</p> : null}
        </div>
      ) : null}
      <div>
        <Button type="button" disabled={!picked || busy || pending !== null} onClick={() => setReview(true)}>
          {t("sshAdopt.review")}
        </Button>
      </div>

      <Dialog open={review} onClose={() => !busy && setReview(false)} titleId="ssh-adopt-title" descriptionId="ssh-adopt-body">
        <h3 id="ssh-adopt-title" className="text-title">
          {t("sshAdopt.confirmTitle")}
        </h3>
        <div id="ssh-adopt-body" className="grid gap-2 text-sm">
          <p>{t("sshAdopt.confirmBody", { name: picked?.file.name ?? "" })}</p>
          <p className="break-all font-mono text-xs">{picked?.sha256}</p>
          <p className="text-muted-foreground">{t("sshAdopt.confirmPermanent")}</p>
        </div>
        {error ? <ErrorState title={t("sshAdopt.failed")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap gap-2">
          <Button type="button" loading={busy} onClick={() => void send({})}>
            {t("sshAdopt.confirm")}
          </Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => setReview(false)}>
            {t("sshAdopt.cancel")}
          </Button>
        </div>
      </Dialog>
    </div>
  );
}

function Detail({
  id,
  canReset,
  resetKeysConfigured,
  onClose,
  onReset,
}: {
  id: string;
  canReset: boolean;
  resetKeysConfigured: boolean;
  onClose: () => void;
  onReset: () => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const record = useLoad<SSHKRLAdoptionRecord>((signal) => getSSHKRLAdoption(id, signal), [id]);
  const [signed, setSigned] = useState("");
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const key = useRetryKey();
  const data = record.data;

  async function reset() {
    const body = { reset: signed.trim() };
    setBusy(true);
    setError(null);
    try {
      await resetSSHKRLAdoption(id, body, key.keyFor({ id, ...body }));
      key.finish();
      setConfirming(false);
      onReset();
    } catch (err) {
      setError(apiProblemMessage(err, t("sshAdopt.resetFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onClose={() => !busy && onClose()} titleId="ssh-adoption-title" descriptionId="ssh-adoption-body">
      <h3 id="ssh-adoption-title" className="text-title">
        {t("sshAdopt.detailTitle")}
      </h3>
      <div id="ssh-adoption-body" className="grid gap-3 text-sm">
        {record.loading ? (
          <p role="status" className="text-muted-foreground">
            {t("sshAdopt.loading")}
          </p>
        ) : record.error ? (
          <ErrorState title={t("sshAdopt.loadFailed")}>{apiProblemMessage(record.error, t("sshAdopt.loadFailed"))}</ErrorState>
        ) : data ? (
          <>
            <dl className="grid gap-2">
              <div>
                <dt className="text-caption font-medium text-muted-foreground">{t("sshAdopt.col.list")}</dt>
                <dd className="break-all font-mono text-xs">{data.id}</dd>
              </div>
              <div>
                <dt className="text-caption font-medium text-muted-foreground">{t("sshAdopt.col.entries")}</dt>
                <dd>{data.entries}</dd>
              </div>
              <div>
                <dt className="text-caption font-medium text-muted-foreground">{t("sshAdopt.releaseDigest")}</dt>
                <dd className="break-all font-mono text-xs">{data.release_sha256}</dd>
              </div>
            </dl>
            <p className="text-muted-foreground">{t("sshAdopt.releaseHelp")}</p>
            {data.release ? (
              <div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => downloadText(`${data.id}.release.krl`, fromBase64(data.release ?? ""), "application/octet-stream")}
                >
                  {t("sshAdopt.downloadRelease")}
                </Button>
              </div>
            ) : null}
            {data.status === "reset" ? (
              <p>
                {t("sshAdopt.alreadyReset", {
                  by: who(data.reset_by, data.reset_by_person) ?? "",
                  time: data.reset_not_after ? formatDateTime(data.reset_not_after) : "-",
                })}
              </p>
            ) : !canReset ? (
              <p className="text-muted-foreground">{t("sshAdopt.resetNeedsPermission")}</p>
            ) : !resetKeysConfigured ? (
              <p className="text-muted-foreground">{t("sshAdopt.noResetKey")}</p>
            ) : (
              <>
                <p>{t("sshAdopt.resetExplain")}</p>
                <Field label={t("sshAdopt.signed")} description={t("sshAdopt.signedHelp")}>
                  {(control) => (
                    <Textarea
                      {...control}
                      value={signed}
                      spellCheck={false}
                      className="min-h-20 font-mono text-xs"
                      onChange={(event) => setSigned(event.target.value)}
                    />
                  )}
                </Field>
              </>
            )}
          </>
        ) : null}
        {error ? <ErrorState title={t("sshAdopt.resetFailed")}>{error}</ErrorState> : null}
      </div>
      <div className="flex flex-wrap gap-2">
        {data && data.status !== "reset" && canReset && resetKeysConfigured ? (
          <Button type="button" variant="destructive" disabled={signed.trim() === ""} onClick={() => setConfirming(true)}>
            {t("sshAdopt.resetOpen", { entries: data.entries })}
          </Button>
        ) : null}
        <Button type="button" variant="outline" onClick={onClose}>
          {t("sshAdopt.close")}
        </Button>
      </div>
      <Dialog open={confirming} onClose={() => !busy && setConfirming(false)} titleId="ssh-reset-title" descriptionId="ssh-reset-body">
        <h3 id="ssh-reset-title" className="text-title">
          {t("sshAdopt.resetConfirmTitle")}
        </h3>
        <div id="ssh-reset-body" className="grid gap-2 text-sm">
          <p>{t("sshAdopt.resetConfirmBody", { entries: data?.entries ?? 0 })}</p>
          <p className="break-all font-mono text-xs">{id}</p>
          <p className="text-muted-foreground">{t("sshAdopt.resetConfirmAfter")}</p>
        </div>
        {error ? <ErrorState title={t("sshAdopt.resetFailed")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="destructive" loading={busy} onClick={() => void reset()}>
            {t("sshAdopt.resetConfirm")}
          </Button>
          <Button type="button" variant="outline" disabled={busy} onClick={() => setConfirming(false)}>
            {t("sshAdopt.cancel")}
          </Button>
        </div>
      </Dialog>
    </Dialog>
  );
}

/** Carries the revocation list of a predecessor control plane into this one, lists what
 * was carried, and takes one adopted list out again under a reset signed offline. */
export function SSHKRLAdoptionPanel() {
  const { t, formatDateTime } = useTranslation();
  const canAdopt = useCan("ssh:krl.adopt");
  const canReset = useCan("ssh:krl.reset");
  const adoptions = useLoad(canAdopt ? (signal) => listSSHKRLAdoptions(signal) : null, [canAdopt]);
  const [open, setOpen] = useState<string | null>(null);
  const outcome = readOutcome(adoptions.error, canAdopt);
  const items = adoptions.data?.items ?? [];

  return (
    <section aria-labelledby="ssh-adopt-heading" className="grid gap-3 border-y border-border py-4">
      <div>
        <h2 id="ssh-adopt-heading" className="text-title font-semibold">
          {t("sshAdopt.heading")}
        </h2>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("sshAdopt.when")}</p>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("sshAdopt.how")}</p>
      </div>
      {outcome === "denied" ? (
        <p className="text-sm text-muted-foreground">{t("sshAdopt.needsPermission")}</p>
      ) : outcome === "unavailable" ? (
        <p className="text-sm text-muted-foreground">{t("sshAdopt.unavailable")}</p>
      ) : (
        <>
          <Adopt onAdopted={adoptions.reload} />
          <h3 className="text-sm font-semibold">{t("sshAdopt.listHeading")}</h3>
          {outcome === "failed" ? (
            <ErrorState title={t("sshAdopt.loadFailed")}>{apiProblemMessage(adoptions.error, t("sshAdopt.loadFailed"))}</ErrorState>
          ) : adoptions.loading ? (
            <p role="status" className="text-sm text-muted-foreground">
              {t("sshAdopt.loading")}
            </p>
          ) : items.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("sshAdopt.none")}</p>
          ) : (
            <table className="ui-table" aria-label={t("sshAdopt.tableLabel")}>
              <thead>
                <tr>
                  <th scope="col">{t("sshAdopt.col.list")}</th>
                  <th scope="col">{t("sshAdopt.col.version")}</th>
                  <th scope="col">{t("sshAdopt.col.entries")}</th>
                  <th scope="col">{t("sshAdopt.col.state")}</th>
                  <th scope="col">
                    <span className="sr-only">{t("sshAdopt.col.actions")}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td className="font-mono text-xs">{item.id.slice(0, 16)}…</td>
                    <td>{item.predecessor_version}</td>
                    <td>{item.entries}</td>
                    <td>
                      <StatusBadge
                        value={item.status}
                        label={item.status === "reset" ? t("sshAdopt.status.reset") : t("sshAdopt.status.adopted")}
                        tone={item.status === "reset" ? "neutral" : "success"}
                      />
                      {item.status === "reset" && item.reset_not_after ? (
                        <span className="block text-2xs text-muted-foreground">
                          {t("sshAdopt.resetBy", { by: who(item.reset_by, item.reset_by_person) ?? "", time: formatDateTime(item.reset_not_after) })}
                        </span>
                      ) : null}
                    </td>
                    <td>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        aria-label={t("sshAdopt.openLabel", { id: item.id.slice(0, 16) })}
                        onClick={() => setOpen(item.id)}
                      >
                        {t("sshAdopt.open")}
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
      {open ? (
        <Detail
          key={open}
          id={open}
          canReset={canReset}
          resetKeysConfigured={adoptions.data?.reset_keys_configured ?? false}
          onClose={() => setOpen(null)}
          onReset={() => {
            setOpen(null);
            adoptions.reload();
          }}
        />
      ) : null}
    </section>
  );
}
