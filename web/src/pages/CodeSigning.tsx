import { ScrollableTableRegion } from "@/components/ScrollableTableRegion";
import { type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AlertTriangle, CheckCircle2, Clock3, FileSignature, KeyRound, Stamp } from "lucide-react";
import { api, type CodeSigningIdentity } from "@/lib/api";
import { useAuth } from "@/auth/AuthProvider";
import { PageHeader } from "@/components/PageHeader";
import { SectionCard } from "@/components/dashboard";
import { LoadingState } from "@/components/StatePrimitives";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { useApiQuery } from "@/lib/query";
import { useCapabilityExecution } from "@/lib/capabilities";
import { CodeSigningWorkflow } from "@/pages/codesigning/CodeSigningWorkflow";
import { CodeSigningKeys } from "@/pages/codesigning/CodeSigningKeys";
import { CodeSigningKeyCertificate } from "@/pages/codesigning/CodeSigningKeyCertificate";
import { CodeSigningKeyIssueForm } from "@/pages/codesigning/CodeSigningKeyIssue";
import { CodeSigningKeyCSRForm } from "@/pages/codesigning/CodeSigningKeyCSR";
import { CodeSigningRekorEntry } from "@/pages/codesigning/CodeSigningRekorEntry";
import { CompromisedKeys, signingKeysQuery } from "@/pages/codesigning/CodeSigningCompromise";
import { listCodeSigningKeys, listSigningsByKey } from "@/lib/heldActionsApi";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { who, whoAll } from "@/lib/people";

const turnOnUrl = "https://docs.trstctl.com/configuration/#code-signing";

const auditReceipts = [
  "the artifact digest is the signed subject; artifact bytes never enter the browser",
  "approval, policy decision, signer identity, and timestamp become audit evidence",
  "signing key material stays inside the dedicated signer or the keyless provider",
];

/** CodeSigning submits a real signing request to the served code-signing
 * endpoints — key-backed (POST /code-signing/sign) or keyless/Fulcio
 * (POST /code-signing/keyless) — and renders the returned signature receipt.
 * Only the digest is sent; artifact bytes and private keys never touch the SPA. */
export function CodeSigning() {
  const { t } = useTranslation();
  const operationList = useCapabilityExecution("F50", "listCodeSigningIdentities");
  const approvalList = useCapabilityExecution("F33", "listApprovalRequests");
  const operations = useApiQuery(["code-signing", "identities"], api.codeSigningIdentities, {
    enabled: !operationList.checking && operationList.runnable,
    live: { intervalMs: 30_000 },
  });
  const approvals = useApiQuery(["approval-requests"], api.approvalRequests, {
    enabled: !approvalList.checking && approvalList.runnable,
    live: { intervalMs: 30_000 },
  });
  const protocols = useApiQuery(["protocol-statuses"], api.protocolStatuses, { live: { intervalMs: 60_000 } });
  const [search] = useSearchParams();
  const signedBy = search.get("signed_by") ?? "";
  const signed = useApiQuery(["code-signing", "identities", signedBy], ({ signal }) => listSigningsByKey(signedBy, signal), { enabled: signedBy !== "" });
  // Whether code signing is on comes with the operations: the keys are not asked for before.
  const operationsLoading = operationList.checking || (operationList.runnable && operations.loading);
  const signingOn = operationList.runnable && operations.data !== null && operations.data.enabled !== false;
  const keys = useApiQuery(signingKeysQuery, ({ signal }) => listCodeSigningKeys(signal), { enabled: signingOn, live: { intervalMs: 30_000 } });
  const loading =
    operationsLoading || approvalList.checking || (approvalList.runnable && approvals.loading) || protocols.loading || (signingOn && keys.loading);
  const operationsUnavailable = !operationList.runnable || operations.error !== null;
  const approvalsUnavailable = !approvalList.runnable || approvals.error !== null;
  const keysUnavailable = signingOn && keys.error !== null;
  const sourceUnavailable = operationsUnavailable || approvalsUnavailable || protocols.error !== null || keysUnavailable;
  const signingApprovals = (approvals.data ?? []).filter((row) => row.status === "pending" && row.resource_kind === "code_signing");
  // The server counts every operation; the list holds only the newest.
  const failedOperations = (operations.data?.items ?? []).filter((row) => row.status === "failed" || row.transparency === "failed");
  const failedCount = Math.max(operations.data?.failed_count ?? 0, failedOperations.length);
  const tsa = protocols.data?.items.find((row) => row.protocol.toLowerCase() === "tsa");
  const tsaNeedsAction = protocols.data !== null && (!tsa || !tsa.enabled || !tsa.served);
  const keyItems = keys.data?.items ?? [];
  const compromised = keyItems.filter((key) => key.compromised);
  const exposed = compromised.filter(stillToDo);
  const attentionCount = failedCount + signingApprovals.length + (tsaNeedsAction ? 1 : 0) + exposed.length;

  return (
    <section aria-labelledby="codesign-heading" className="grid gap-6">
      <PageHeader titleId="codesign-heading" title={t("nav.item.codeSigning")} description={t("codesign.answer")} technicalDetails={t("codesign.technical")} />

      {loading ? (
        <LoadingState>{t("codesign.overview.loading")}</LoadingState>
      ) : (
        <>
          <section aria-labelledby="codesign-attention-heading" className="ui-panel space-y-3 p-comfortable">
            <div className="flex items-start gap-3">
              {sourceUnavailable || attentionCount > 0 ? (
                <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-status-warning" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-status-success" aria-hidden="true" />
              )}
              <div>
                <h2 id="codesign-attention-heading" className="text-title font-semibold">
                  {sourceUnavailable
                    ? t("codesign.attention.unknown")
                    : attentionCount > 0
                      ? exposed.length === attentionCount
                        ? t("codesign.compromise.headline")
                        : t("codesign.attention.count", { count: String(attentionCount) })
                      : t("codesign.attention.clear")}
                </h2>
                <p className="mt-1 text-sm text-muted-foreground">{sourceUnavailable ? t("codesign.attention.unknownHelp") : t("codesign.attention.help")}</p>
              </div>
            </div>
            {sourceUnavailable ? (
              <ul className="grid gap-1 text-sm text-muted-foreground">
                {operationsUnavailable ? <li>{t("codesign.source.operationsUnavailable")}</li> : null}
                {approvalsUnavailable ? <li>{t("codesign.source.approvalsUnavailable")}</li> : null}
                {protocols.error ? <li>{t("codesign.source.tsaUnavailable")}</li> : null}
                {keysUnavailable ? <li>{t("codesign.health.keysUnavailable")}</li> : null}
              </ul>
            ) : null}
          </section>

          <CompromisedKeys keys={exposed} />

          <section aria-labelledby="codesign-health-heading" className="space-y-3">
            <div>
              <h2 id="codesign-health-heading" className="text-title font-semibold">
                {t("codesign.health.title")}
              </h2>
              <p className="mt-1 text-sm text-muted-foreground">{t("codesign.health.help")}</p>
            </div>
            <ul aria-label={t("codesign.health.label")} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <SoftwareHealth
                icon={<FileSignature className="h-4 w-4" aria-hidden="true" />}
                urgent={operationsUnavailable || failedCount > 0}
                label={
                  operationsUnavailable
                    ? t("codesign.health.operationsUnavailable")
                    : failedCount === 1
                      ? t("codesign.health.failures.one")
                      : t("codesign.health.failures.many", { count: String(failedCount) })
                }
              />
              <SoftwareHealth
                icon={<Clock3 className="h-4 w-4" aria-hidden="true" />}
                urgent={approvalsUnavailable || signingApprovals.length > 0}
                label={
                  approvalsUnavailable
                    ? t("codesign.health.approvalsUnavailable")
                    : signingApprovals.length === 1
                      ? t("codesign.health.approvals.one")
                      : t("codesign.health.approvals.many", { count: String(signingApprovals.length) })
                }
                to="/operations?type=approval"
              />
              <SoftwareHealth
                icon={<Stamp className="h-4 w-4" aria-hidden="true" />}
                urgent={protocols.error !== null || tsaNeedsAction}
                label={
                  protocols.error
                    ? t("codesign.health.tsaUnavailable")
                    : tsa?.enabled && tsa.served
                      ? t("codesign.health.tsaServing")
                      : t("codesign.health.tsaReview")
                }
                to="/protocols"
              />
              {signingOn ? (
                <SoftwareHealth
                  icon={<KeyRound className="h-4 w-4" aria-hidden="true" />}
                  urgent={keysUnavailable || exposed.length > 0}
                  label={
                    keysUnavailable
                      ? t("codesign.health.keysUnavailable")
                      : keyItems.length === 1
                        ? t("codesign.health.keys.one")
                        : t("codesign.health.keys.many", { count: String(keyItems.length) })
                  }
                />
              ) : null}
              <SoftwareHealth
                icon={<CheckCircle2 className="h-4 w-4" aria-hidden="true" />}
                urgent={operationsUnavailable}
                label={
                  operationsUnavailable
                    ? t("codesign.health.operationsUnavailable")
                    : operations.data?.total === 1
                      ? t("codesign.health.operations.one")
                      : t("codesign.health.operations.many", { count: String(operations.data?.total ?? 0) })
                }
              />
            </ul>
          </section>

          {signedBy !== "" && signed.data ? (
            <>
              <div>
                <h2 className="text-title font-semibold">{t("codesign.signedBy.title", { key: signedBy })}</h2>
                <p className="text-sm text-muted-foreground">
                  {t("codesign.signedBy.count", { count: String(signed.data.total) })}{" "}
                  <Link className="text-link underline" to="/codesign">
                    {t("codesign.signedBy.all")}
                  </Link>
                </p>
              </div>
              <SigningOutcomes items={signed.data.items} serverCut={signed.data.total > signed.data.items.length} />
            </>
          ) : null}
          {signedBy === "" && (operations.data?.items ?? []).length > 0 ? (
            <SigningOutcomes items={operations.data?.items ?? []} serverCut={(operations.data?.total ?? 0) > (operations.data?.items ?? []).length} />
          ) : null}
        </>
      )}

      {operations.data?.enabled === false ? (
        <SectionCard title={t("codesign.off.title")} description={t("codesign.off.body")}>
          <CodeSigningSetup />
          <a className="text-sm text-link underline" href={turnOnUrl} target="_blank" rel="noopener noreferrer">
            {t("codesign.off.link")}
          </a>
        </SectionCard>
      ) : (
        <>
          <SectionCard title={t("codesign.workflow.title")} description={t("codesign.workflow.description")}>
            <CodeSigningWorkflow />
          </SectionCard>

          <SectionCard title={t("codesign.keys.title")} description={t("codesign.keys.description")}>
            {operationsLoading ? <LoadingState>{t("codesign.keys.loading")}</LoadingState> : <CodeSigningKeys />}
          </SectionCard>

          <SectionCard title={t("codesign.keyCertificate.title")} description={t("codesign.keyCertificate.description")}>
            <CodeSigningKeyCertificate />
          </SectionCard>

          <SectionCard title={t("codesign.issue.title")} description={t("codesign.issue.description")}>
            <CodeSigningKeyIssueForm />
          </SectionCard>

          <SectionCard title={t("codesign.csr.title")} description={t("codesign.csr.description")}>
            <CodeSigningKeyCSRForm />
          </SectionCard>
        </>
      )}

      <SectionCard title={translateNow("source.audit.and.key.boundary.1ff2138216")} description="What the browser can and cannot see during signing.">
        <ul className="grid gap-2 md:grid-cols-3">
          {auditReceipts.map((receipt) => (
            <li key={receipt} className="rounded-panel border border-border p-3 text-sm text-muted-foreground">
              {receipt}
            </li>
          ))}
        </ul>
      </SectionCard>
    </section>
  );
}

// A compromise keeps its steps in view until another key took the place, and for a month after
// the revocation, while the people who verify signatures are told.
const stillToDo = (key: { replaced_by?: string; certificate_revoked_at?: string }) =>
  !key.replaced_by || Date.now() - Date.parse(key.certificate_revoked_at ?? "") < 30 * 24 * 60 * 60 * 1000;

function SoftwareHealth({ icon, label, urgent, to }: { icon: ReactNode; label: string; urgent: boolean; to?: string }) {
  const content = (
    <>
      <span className={urgent ? "text-status-warning" : "text-status-success"}>{icon}</span>
      <span className="text-sm font-semibold">{label}</span>
    </>
  );
  return (
    <li>
      {to ? (
        <Link to={to} className="ui-panel flex min-h-20 items-center gap-3 p-4 hover:border-brand-accent/50">
          {content}
        </Link>
      ) : (
        <div className="ui-panel flex min-h-20 items-center gap-3 p-4">{content}</div>
      )}
    </li>
  );
}

// What to add to the server's settings file, ready to copy. It starts as it
// stands with no transparency log; a log of one's own replaces that line.
function CodeSigningSetup() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const settings = {
    code_signing: {
      enabled: true,
      transparency: "off",
      keys: [{ tenant_id: user?.tenant_id ?? "TENANT_ID", id: "release", algorithm: "ecdsa-p256", create_if_missing: true }],
    },
  };
  const withLog = {
    rekor: {
      endpoint: "https://rekor.example.internal/api/v1/log/entries",
      log_public_key_file: "/etc/trstctl/rekor-log-public-key.pem",
      allow_private_cidrs: ["10.0.0.0/24"],
    },
  };
  return (
    <div className="grid grid-cols-1 gap-2 text-sm">
      <p>{t("codesign.off.minimal")}</p>
      <pre aria-label={t("codesign.off.settingsLabel")} className="whitespace-pre-wrap wrap-anywhere rounded-control bg-muted p-2 text-xs">
        <code>{JSON.stringify(settings, null, 2)}</code>
      </pre>
      <p>{t("codesign.off.withLog")}</p>
      <pre aria-label={t("codesign.off.logLabel")} className="whitespace-pre-wrap wrap-anywhere rounded-control bg-muted p-2 text-xs">
        <code>{JSON.stringify(withLog, null, 2)}</code>
      </pre>
    </div>
  );
}

// transparencyErrorText says what refused the log entry in the console's own
// words; a class it does not know shows as the stored text.
function transparencyErrorText(code: string | undefined, t: ReturnType<typeof useTranslation>["t"]): string {
  switch (code) {
    case "rekor_address_private":
      return t("codesign.logError.private");
    case "rekor_connection_failed":
      return t("codesign.logError.connection");
    case "rekor_answer_refused":
      return t("codesign.logError.refused");
    case "rekor_receipt_not_matched":
      return t("codesign.logError.receipt");
    default:
      return code ?? "";
  }
}

function SigningOutcomes({ items, serverCut }: { items: CodeSigningIdentity[]; serverCut: boolean }) {
  const { t, formatDateTime } = useTranslation();
  const more = useShowMore(items, 10);
  return (
    <section aria-labelledby="codesign-outcomes-heading" className="min-w-0 space-y-3">
      <div>
        <h2 id="codesign-outcomes-heading" className="text-title font-semibold">
          {t("codesign.outcomes.title")}
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">{t("codesign.outcomes.help")}</p>
      </div>
      <ScrollableTableRegion label={t("codesign.outcomes.label")}>
        <table aria-label={t("codesign.outcomes.label")} className="ui-table min-w-full">
          <thead>
            <tr>
              <th scope="col">{t("codesign.outcomes.operation")}</th>
              <th scope="col">{t("codesign.outcomes.key")}</th>
              <th scope="col">{t("codesign.outcomes.artifactType")}</th>
              <th scope="col">{t("codesign.outcomes.people")}</th>
              <th scope="col">{t("codesign.outcomes.when")}</th>
              <th scope="col">{t("codesign.outcomes.mode")}</th>
              <th scope="col">{t("codesign.outcomes.result")}</th>
              <th scope="col">{t("codesign.outcomes.transparency")}</th>
              <th scope="col">{t("codesign.outcomes.evidence")}</th>
              <th scope="col">{t("codesign.outcomes.logEntry")}</th>
            </tr>
          </thead>
          <tbody>
            {more.visible.map((item, index) => (
              <tr key={item.operation_id} {...more.itemProps(index)}>
                <td className="font-mono text-xs">{item.operation_id}</td>
                <td className="font-mono text-xs">{item.key_id || "-"}</td>
                <td>
                  {item.artifact_name ? <div>{item.artifact_name}</div> : null}
                  <div>{item.artifact_type || "-"}</div>
                  {item.certificate_serial ? (
                    <div className="text-caption text-muted-foreground">{t("codesign.outcomes.serial", { serial: item.certificate_serial })}</div>
                  ) : null}
                </td>
                <td className="text-sm">
                  {item.requested_by ? <div>{t("codesign.outcomes.askedBy", { name: who(item.requested_by, item.requested_by_person) })}</div> : null}
                  <div className="text-muted-foreground">
                    {item.approved_by?.length
                      ? t("codesign.outcomes.approvedBy", { names: whoAll(item.approved_by, item.approved_by_people) })
                      : t("codesign.outcomes.noApproval")}
                  </div>
                </td>
                <td className="whitespace-nowrap text-sm">{formatDateTime(item.approved_at ?? item.created_at)}</td>
                <td>{t(item.mode === "managed" ? "codesign.mode.managed" : item.mode === "keyless" ? "codesign.mode.keyless" : "codesign.mode.unknown")}</td>
                <td>{item.status}</td>
                <td>
                  {t(
                    item.transparency === "verified"
                      ? "codesign.transparency.verified"
                      : item.transparency === "not_logged"
                        ? "codesign.transparency.notLogged"
                        : item.transparency === "pending"
                          ? "codesign.transparency.pending"
                          : item.transparency === "failed"
                            ? "codesign.transparency.failed"
                            : "codesign.transparency.notPublished",
                  )}
                </td>
                <td className="max-w-sm text-sm text-muted-foreground">
                  {item.last_error || transparencyErrorText(item.transparency_error, t) || t("codesign.outcomes.noError")}
                </td>
                <td>
                  {item.transparency === "not-published" || item.transparency === "not_logged" ? (
                    <span className="text-caption text-muted-foreground">{t("codesign.outcomes.noLogEntry")}</span>
                  ) : (
                    <CodeSigningRekorEntry operationId={item.operation_id} />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollableTableRegion>
      <ShowMore state={more} capped={serverCut} />
    </section>
  );
}
