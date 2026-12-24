/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The wide GitOps comparison viewport must be keyboard-scrollable. */
import { readAllDiscoverySources } from "@/lib/discoverySources";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, BookOpen, Clipboard, Download, ShieldCheck } from "lucide-react";
import { CMDBCertificateExportPanel } from "@/pages/integrate/CMDBCertificateExportPanel";
import { ExternalObserversPanel } from "@/pages/integrate/ExternalObserversPanel";
import { Dialog } from "@/components/Dialog";
import { PageHeader } from "@/components/PageHeader";
import { SectionCard } from "@/components/dashboard";
import { Button } from "@/components/ui/button";
import { formatMessage, useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { api, ApiError, type DiscoverySource, type NotificationRoutingPolicy, type PolicyDryRun, type Profile } from "@/lib/api";
import gitOpsValidationModule from "@/policies/gitops-validation.rego?raw";

const protocols = [
  { name: "ACME", reference: "/acme/{profile}/directory", note: "RFC 8555 — cert-manager, Caddy, certbot, Traefik." },
  { name: "EST", reference: "/.well-known/est/{profile}/cacerts", note: "RFC 7030 — routers, switches, and embedded fleets." },
  { name: "SCEP", reference: "/scep/{profile}", note: "MDM enrollment for laptops and mobile devices." },
];

const sdks: Array<{ name: string; reference: string; statusKey: MessageKey }> = [
  { name: "Python SDK", reference: "python -m pip install ./trstctl/clients/sdk/python", statusKey: "integrate.sdks.sourceReady" },
  {
    name: "Go SDK",
    reference: "go mod edit -replace trstctl.com/sdk/go=./trstctl/clients/sdk/go",
    statusKey: "integrate.sdks.sourceReady",
  },
  { name: "TypeScript SDK", reference: "npm install ./trstctl/clients/sdk/typescript", statusKey: "integrate.sdks.sourceReady" },
  { name: "Java SDK", reference: "mvn -f ./trstctl/clients/sdk/java/pom.xml install", statusKey: "integrate.sdks.sourceReady" },
];

const iac: Array<{ name: string; reference: string; statusKey?: MessageKey }> = [
  {
    name: "Terraform provider",
    reference: './scripts/install-terraform-provider-local.sh "$HOME/.local/share/trstctl/terraform-provider"',
    statusKey: "integrate.iac.terraformSourceReady",
  },
  { name: "cert-manager issuer", reference: "kind: ClusterIssuer  # external-issuer: trstctl-acme" },
  { name: "SPIRE upstream authority", reference: 'UpstreamAuthority "trstctl" { ... }' },
];

type ManifestType = "profile" | "discovery-source" | "routing-policy" | "install-inventory";

type DriftStatus = "In sync" | "Drift";

interface DriftRow {
  path: string;
  live: string;
  declared: string;
  status: DriftStatus;
}

type IntegrateDisclosure = "developer" | "gitops" | "delivery" | "observers";

const closedDisclosures: Record<IntegrateDisclosure, boolean> = {
  developer: false,
  gitops: false,
  delivery: false,
  observers: false,
};

const manifestTypes: Array<{ value: ManifestType; labelKey: MessageKey }> = [
  { value: "profile", labelKey: "integrate.gitops.manifest.profile" },
  { value: "discovery-source", labelKey: "integrate.gitops.manifest.discoverySource" },
  { value: "routing-policy", labelKey: "integrate.gitops.manifest.routingPolicy" },
  { value: "install-inventory", labelKey: "integrate.gitops.manifest.installInventory" },
];

function gitOpsResultMessage(result: PolicyDryRun): MessageKey {
  if (!result.valid) return "integrate.gitops.moduleInvalid";
  if (result.deny) return "integrate.gitops.envelopeDenied";
  if (result.allow) return "integrate.gitops.envelopeAccepted";
  return "integrate.gitops.noDecision";
}

function CopyRef({ value }: { value: string }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  return (
    <span className="flex min-w-0 items-center gap-2">
      <code className="min-w-0 flex-1 truncate rounded-sm bg-muted px-2 py-1 font-mono text-xs">{value}</code>
      <Button
        type="button"
        size="sm"
        variant="outline"
        aria-label={t("integrate.copy.value", { value })}
        onClick={() => {
          void globalThis.navigator?.clipboard?.writeText(value);
          setCopied(true);
        }}
      >
        {copied ? t("integrate.copy.copied") : t("integrate.copy.copy")}
      </Button>
    </span>
  );
}

/** Integrate routes operators to the served endpoints and source-ready clients.
 * The Terraform entry uses a local mirror until a Registry release is published. */
export function Integrate() {
  const { locale, t } = useTranslation();
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [sources, setSources] = useState<DiscoverySource[]>([]);
  const [policies, setPolicies] = useState<NotificationRoutingPolicy[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [manifestType, setManifestType] = useState<ManifestType>("profile");
  const [profileID, setProfileID] = useState("");
  const [sourceID, setSourceID] = useState("");
  const [policyID, setPolicyID] = useState("");
  const [manifestText, setManifestText] = useState("");
  const [validationBusy, setValidationBusy] = useState(false);
  const [validationError, setValidationError] = useState("");
  const [validationResult, setValidationResult] = useState<PolicyDryRun | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [open, setOpen] = useState<Record<IntegrateDisclosure, boolean>>(closedDisclosures);
  const gitOpsRequested = useRef(false);
  const addButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open.gitops || gitOpsRequested.current) return;
    gitOpsRequested.current = true;
    let active = true;
    setLoading(true);
    setLoadError("");
    Promise.all([api.profiles(), readAllDiscoverySources(api.discoverySources), api.notificationRoutingPolicies()])
      .then(([nextProfiles, nextSources, nextPolicies]) => {
        if (!active) return;
        setProfiles(nextProfiles);
        setSources(nextSources);
        setPolicies(nextPolicies.items ?? []);
      })
      .catch((err: unknown) => {
        if (active) {
          gitOpsRequested.current = false;
          setLoadError(describeIntegrateError(err, formatMessage("integrate.gitops.loadUnavailable", undefined, locale)));
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [locale, open.gitops]);

  useEffect(() => {
    if (!profileID && profiles[0]) setProfileID(profiles[0].id);
  }, [profileID, profiles]);

  useEffect(() => {
    if (!sourceID && sources[0]) setSourceID(sources[0].id);
  }, [sourceID, sources]);

  useEffect(() => {
    if (!policyID && policies[0]) setPolicyID(policies[0].id);
  }, [policies, policyID]);

  const selectedProfile = profiles.find((profile) => profile.id === profileID) ?? profiles[0];
  const selectedSource = sources.find((source) => source.id === sourceID) ?? sources[0];
  const selectedPolicy = policies.find((policy) => policy.id === policyID) ?? policies[0];
  const liveManifest = useMemo(
    () => buildLiveManifest(manifestType, selectedProfile, selectedSource, selectedPolicy, profiles, sources, policies),
    [manifestType, policies, profiles, selectedPolicy, selectedProfile, selectedSource, sources],
  );
  const parsedManifest = useMemo(() => parseManifest(manifestText), [manifestText]);
  const driftRows = useMemo(
    () => (manifestType !== "install-inventory" && liveManifest && parsedManifest.value ? diffManifests(liveManifest, parsedManifest.value) : []),
    [liveManifest, manifestType, parsedManifest.value],
  );
  const driftCount = driftRows.filter((row) => row.status === "Drift").length;
  const exportHref = useMemo(() => `data:application/json;charset=utf-8,${encodeURIComponent(manifestText)}`, [manifestText]);

  useEffect(() => {
    setManifestText(liveManifest ? JSON.stringify(liveManifest, null, 2) : "");
    setValidationError("");
    setValidationResult(null);
  }, [liveManifest]);

  async function validateDeclaration() {
    setValidationError("");
    setValidationResult(null);
    if (!parsedManifest.value) {
      setValidationError(parsedManifest.error || "Declaration must be valid JSON.");
      return;
    }
    setValidationBusy(true);
    try {
      const declarationKind = typeof parsedManifest.value.kind === "string" ? parsedManifest.value.kind : "";
      const subject = manifestName(parsedManifest.value) || manifestType;
      const result = await api.policyDryRun({
        kind: "abac",
        module: gitOpsValidationModule,
        input: {
          action: "gitops.validate",
          permission: "gitops:apply",
          subject,
          declaration_kind: declarationKind,
          declaration: parsedManifest.value,
          drift_count: driftCount,
          target_type: manifestType,
        },
        trace_limit: 20,
      });
      setValidationResult(result);
    } catch (err) {
      setValidationError(describeIntegrateError(err, "GitOps validation failed"));
    } finally {
      setValidationBusy(false);
    }
  }

  return (
    <section aria-labelledby="integrate-heading" className="grid min-w-0 gap-6">
      <PageHeader
        titleId="integrate-heading"
        title={t("integrate.title")}
        description={t("integrate.description")}
        technicalDetails={t("integrate.design.technicalDetails")}
        actions={
          <Button ref={addButtonRef} type="button" onClick={() => setAddOpen(true)}>
            {t("integrate.design.primaryAction")}
          </Button>
        }
      />

      <section aria-labelledby="integrate-map-heading" className="ui-panel grid gap-4 p-comfortable">
        <div className="grid gap-1">
          <h2 id="integrate-map-heading" className="text-title font-semibold">
            {t("integrate.design.summaryTitle")}
          </h2>
          <p className="max-w-3xl text-body text-muted-foreground">{t("integrate.design.summaryDescription")}</p>
        </div>
        <dl className="grid gap-3 md:grid-cols-3">
          <IntegrationFact label={t("integrate.design.inboundLabel")} value={t("integrate.design.inboundValue")} />
          <IntegrationFact label={t("integrate.design.outboundLabel")} value={t("integrate.design.outboundValue")} />
          <IntegrationFact label={t("integrate.design.automationLabel")} value={t("integrate.design.automationValue")} />
        </dl>
      </section>

      <IntegrationDisclosurePanel
        title={t("integrate.design.disclosure.developer")}
        open={open.developer}
        onToggle={(value) => setOpen((current) => ({ ...current, developer: value }))}
      >
        <div className="grid min-w-0 gap-4">
          <SectionCard title={t("integrate.protocols.title")} description={t("integrate.protocols.description")}>
            <ul className="grid gap-3">
              {protocols.map((protocol) => (
                <li key={protocol.name} className="grid gap-1">
                  <span className="text-sm font-medium">{protocol.name}</span>
                  <CopyRef value={protocol.reference} />
                  <span className="text-caption text-muted-foreground">{protocol.note}</span>
                </li>
              ))}
            </ul>
          </SectionCard>

          <SectionCard title={t("integrate.sdks.title")} description={t("integrate.sdks.description")}>
            <ul className="grid gap-3 md:grid-cols-2">
              {sdks.map((sdk) => (
                <li key={sdk.name} className="grid gap-1">
                  <span className="text-sm font-medium">{sdk.name}</span>
                  <CopyRef value={sdk.reference} />
                  <span className="text-caption text-muted-foreground">{t(sdk.statusKey)}</span>
                </li>
              ))}
            </ul>
          </SectionCard>

          <SectionCard title={t("integrate.iac.title")} description={t("integrate.iac.description")}>
            <ul className="grid gap-3">
              {iac.map((entry) => (
                <li key={entry.name} className="grid gap-1">
                  <span className="text-sm font-medium">{entry.name}</span>
                  <CopyRef value={entry.reference} />
                  {entry.statusKey && <span className="text-caption text-muted-foreground">{t(entry.statusKey)}</span>}
                </li>
              ))}
            </ul>
          </SectionCard>

          <Link className="inline-flex items-center gap-2 text-sm font-medium underline" to="/integrate/api">
            <BookOpen className="h-4 w-4" aria-hidden="true" />
            {t("integrate.design.openApiExplorer")}
          </Link>
        </div>
      </IntegrationDisclosurePanel>

      <IntegrationDisclosurePanel
        title={t("integrate.design.disclosure.gitops")}
        open={open.gitops}
        onToggle={(value) => setOpen((current) => ({ ...current, gitops: value }))}
      >
        <SectionCard title={t("integrate.gitops.title")} description={t("integrate.gitops.description")}>
          <div className="grid min-w-0 gap-4">
            {loadError && (
              <div className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm text-warning-foreground" role="status">
                {loadError}
              </div>
            )}
            <div className="grid gap-3 lg:grid-cols-[minmax(11rem,14rem)_minmax(0,1fr)]">
              <label className="grid gap-1 text-sm">
                <span className="font-medium">{t("integrate.gitops.manifestType")}</span>
                <select
                  className="ui-input"
                  value={manifestType}
                  onChange={(event) => {
                    setManifestType(event.target.value as ManifestType);
                    setValidationError("");
                    setValidationResult(null);
                  }}
                >
                  {manifestTypes.map((option) => (
                    <option key={option.value} value={option.value}>
                      {t(option.labelKey)}
                    </option>
                  ))}
                </select>
              </label>
              {manifestType !== "install-inventory" && (
                <label className="grid gap-1 text-sm">
                  <span className="font-medium">{t("integrate.gitops.liveObject")}</span>
                  <select
                    className="ui-input"
                    value={selectedObjectID(manifestType, profileID, sourceID, policyID)}
                    onChange={(event) => updateSelectedObject(manifestType, event.target.value, setProfileID, setSourceID, setPolicyID)}
                  >
                    {objectOptions(manifestType, profiles, sources, policies).map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </label>
              )}
            </div>

            {loading && <p className="text-sm text-muted-foreground">{t("integrate.gitops.loading")}</p>}

            {manifestType === "install-inventory" && (
              <div className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm" role="note">
                <p>{t("integrate.gitops.installInventoryNotice")}</p>
                <a
                  className="mt-2 inline-block font-medium underline"
                  href="https://github.com/ctlplne/trstctl/blob/main/docs/install.md#kubernetes-control-plane-via-helm"
                  target="_blank"
                  rel="noreferrer"
                >
                  {t("integrate.gitops.openHelmGuide")}
                </a>
              </div>
            )}

            <div className="grid min-w-0 gap-4 xl:grid-cols-[minmax(0,1.1fr)_minmax(22rem,0.9fr)]">
              <label className="grid gap-1 text-sm">
                <span className="font-medium">{t("integrate.gitops.declarativeManifest")}</span>
                <textarea
                  className="min-h-80 resize-y rounded-md border border-border bg-background px-3 py-2 font-mono text-xs"
                  spellCheck={false}
                  value={manifestText}
                  onChange={(event) => {
                    setManifestText(event.target.value);
                    setValidationError("");
                    setValidationResult(null);
                  }}
                />
              </label>

              <div className="grid min-w-0 content-start gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Button type="button" onClick={() => void validateDeclaration()} disabled={validationBusy || !manifestText.trim()}>
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    {validationBusy ? t("integrate.gitops.validating") : t("integrate.gitops.validateDeclaration")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => {
                      void globalThis.navigator?.clipboard?.writeText(manifestText);
                    }}
                    disabled={!manifestText.trim()}
                  >
                    <Clipboard className="h-4 w-4" aria-hidden="true" />
                    {t("integrate.gitops.copyDeclaration")}
                  </Button>
                  <a
                    className="inline-flex min-h-10 items-center justify-center gap-2 rounded-md border border-border bg-background px-3 py-2 text-sm font-medium hover:border-brand-accent/40 hover:bg-muted/60"
                    href={exportHref}
                    download={downloadName(manifestType)}
                  >
                    <Download className="h-4 w-4" aria-hidden="true" />
                    {t("integrate.gitops.exportDeclaration")}
                  </a>
                  <Link className="text-sm underline" to="/integrate/api?operation=dryRunPolicy">
                    {t("integrate.gitops.openApiExplorer")}
                  </Link>
                </div>

                {parsedManifest.error && <p className="text-sm text-destructive">{parsedManifest.error}</p>}
                {validationError && <p className="text-sm text-destructive">{validationError}</p>}
                {validationResult && (
                  <section className="rounded-md border border-border p-3 text-sm" role="status" aria-label={t("integrate.gitops.validationResult")}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="font-medium">{t(gitOpsResultMessage(validationResult))}</p>
                      <span className="font-mono text-xs text-muted-foreground">{validationResult.audit_event}</span>
                    </div>
                    {validationResult.reason && <p className="mt-2 text-sm text-muted-foreground">{validationResult.reason}</p>}
                    {validationResult.error && <p className="mt-2 text-sm text-destructive">{validationResult.error}</p>}
                    <dl className="mt-3 grid gap-2 sm:grid-cols-2">
                      <Metric
                        label={t("integrate.gitops.moduleStatus")}
                        value={validationResult.valid ? t("integrate.gitops.valid") : t("integrate.gitops.invalid")}
                      />
                      <Metric label={t("integrate.gitops.decision")} value={validationResult.allow ? "allow" : validationResult.deny ? "deny" : "none"} />
                      <Metric label={t("integrate.gitops.moduleDigest")} value={validationResult.module_sha256} mono />
                      <Metric label={t("integrate.gitops.query")} value={validationResult.query} mono />
                      <Metric label={t("integrate.gitops.idempotency")} value={validationResult.idempotency_key} mono />
                    </dl>
                  </section>
                )}

                {manifestType !== "install-inventory" ? (
                  <>
                    <div
                      className="overflow-x-auto rounded-md border border-border"
                      role="region"
                      aria-label={t("integrate.design.gitopsScrollArea")}
                      tabIndex={0}
                    >
                      <table className="ui-table min-w-160">
                        <caption className="sr-only">{t("integrate.gitops.driftComparison")}</caption>
                        <thead>
                          <tr>
                            <th scope="col">{t("integrate.gitops.path")}</th>
                            <th scope="col">{t("integrate.gitops.live")}</th>
                            <th scope="col">{t("integrate.gitops.declared")}</th>
                            <th scope="col">{t("integrate.gitops.status")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {driftRows.length > 0 ? (
                            driftRows.map((row) => (
                              <tr key={row.path} className="align-top">
                                <td className="font-mono text-xs">{row.path}</td>
                                <td className="font-mono text-xs">{row.live}</td>
                                <td className="font-mono text-xs">{row.declared}</td>
                                <td>{row.status}</td>
                              </tr>
                            ))
                          ) : (
                            <tr>
                              <td colSpan={4} className="text-muted-foreground">
                                {t("integrate.gitops.noComparableDeclaration")}
                              </td>
                            </tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                    <p className="text-caption text-muted-foreground">
                      {t("integrate.gitops.driftSummary", {
                        count: driftCount,
                        fields: driftCount === 1 ? t("integrate.gitops.fieldSingular") : t("integrate.gitops.fieldPlural"),
                      })}
                    </p>
                  </>
                ) : (
                  <p className="text-caption text-muted-foreground">{t("integrate.gitops.noInstallComparison")}</p>
                )}
              </div>
            </div>
          </div>
        </SectionCard>
      </IntegrationDisclosurePanel>

      <IntegrationDisclosurePanel
        title={t("integrate.design.disclosure.delivery")}
        open={open.delivery}
        onToggle={(value) => setOpen((current) => ({ ...current, delivery: value }))}
      >
        <SectionCard title={t("integrate.design.deliveryTitle")} description={t("integrate.design.deliveryDescription")}>
          <dl className="grid gap-3 md:grid-cols-2">
            <IntegrationFact label={t("integrate.design.scopeLabel")} value={t("integrate.design.scopeValue")} />
            <IntegrationFact label={t("integrate.design.webhookLabel")} value={t("integrate.design.webhookValue")} />
            <IntegrationFact label={t("integrate.design.capabilityLabel")} value={t("integrate.design.capabilityValue")} />
            <IntegrationFact label={t("integrate.design.outboxLabel")} value={t("integrate.design.outboxValue")} />
          </dl>
          <div className="mt-4 flex flex-wrap gap-x-4 gap-y-2 text-sm">
            <Link className="font-medium underline" to="/connectors">
              {t("integrate.design.reviewDestinations")}
            </Link>
            <Link className="font-medium underline" to="/notifications">
              {t("integrate.design.reviewDelivery")}
            </Link>
            <Link className="font-medium underline" to="/integrate/api">
              {t("integrate.design.reviewScopes")}
            </Link>
          </div>
        </SectionCard>
        <CMDBCertificateExportPanel />
      </IntegrationDisclosurePanel>

      <IntegrationDisclosurePanel
        title={t("integrate.design.disclosure.observers")}
        open={open.observers}
        onToggle={(value) => setOpen((current) => ({ ...current, observers: value }))}
      >
        <ExternalObserversPanel />
      </IntegrationDisclosurePanel>

      <Dialog
        open={addOpen}
        onClose={() => setAddOpen(false)}
        titleId="add-integration-title"
        descriptionId="add-integration-description"
        returnFocusRef={addButtonRef}
        panelClassName="relative mx-auto mt-[8vh] grid max-h-[84vh] w-[min(94vw,42rem)] gap-4 overflow-y-auto rounded-panel border border-border bg-background p-5 shadow-elevation3"
      >
        <div className="grid gap-1">
          <h2 id="add-integration-title" className="text-title font-semibold">
            {t("integrate.design.primaryAction")}
          </h2>
          <p id="add-integration-description" className="text-sm text-muted-foreground">
            {t("integrate.design.addDescription")}
          </p>
        </div>
        <div className="grid gap-2">
          <AddIntegrationLink to="/connectors" label={t("integrate.design.addDestination")} description={t("integrate.design.addDestinationDescription")} />
          <AddIntegrationLink to="/notifications" label={t("integrate.design.addAlerts")} description={t("integrate.design.addAlertsDescription")} />
          <AddIntegrationLink to="/secrets/sync" label={t("integrate.design.addSecretSync")} description={t("integrate.design.addSecretSyncDescription")} />
          <AddIntegrationLink to="/ca-hierarchy" label={t("integrate.design.addCA")} description={t("integrate.design.addCADescription")} />
          <AddIntegrationLink to="/integrate/api" label={t("integrate.design.addAPI")} description={t("integrate.design.addAPIDescription")} />
        </div>
        <div className="flex justify-end">
          <Button type="button" variant="ghost" onClick={() => setAddOpen(false)}>
            {t("integrate.design.close")}
          </Button>
        </div>
      </Dialog>
    </section>
  );
}

function IntegrationDisclosurePanel({
  children,
  onToggle,
  open,
  title,
}: {
  children: ReactNode;
  onToggle: (open: boolean) => void;
  open: boolean;
  title: string;
}) {
  return (
    <details
      className="min-w-0 rounded-panel border border-border bg-card shadow-elevation1"
      open={open}
      onToggle={(event) => onToggle(event.currentTarget.open)}
    >
      <summary className="cursor-pointer px-4 py-3 font-semibold text-foreground">{title}</summary>
      {open ? <div className="min-w-0 border-t border-border p-4">{children}</div> : null}
    </details>
  );
}

function IntegrationFact({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="min-w-0 rounded-control border border-border bg-muted/20 p-3">
      <dt className="text-caption font-medium text-muted-foreground">{label}</dt>
      <dd className="mt-1 wrap-break-word text-sm font-medium text-foreground">{value}</dd>
    </div>
  );
}

function AddIntegrationLink({ description, label, to }: { description: string; label: string; to: string }) {
  return (
    <Link
      className="group flex min-w-0 items-center justify-between gap-3 rounded-control border border-border p-3 hover:border-brand-accent/50 hover:bg-muted/40"
      to={to}
    >
      <span className="min-w-0">
        <span className="block font-medium text-foreground">{label}</span>
        <span className="mt-0.5 block text-caption text-muted-foreground">{description}</span>
      </span>
      <ArrowRight className="h-4 w-4 shrink-0 text-muted-foreground group-hover:text-foreground" aria-hidden="true" />
    </Link>
  );
}

function Metric({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className={mono ? "break-all font-mono text-xs" : "text-sm"}>{value || "-"}</dd>
    </div>
  );
}

function selectedObjectID(type: ManifestType, profileID: string, sourceID: string, policyID: string): string {
  if (type === "profile") return profileID;
  if (type === "discovery-source") return sourceID;
  if (type === "routing-policy") return policyID;
  return "";
}

function updateSelectedObject(
  type: ManifestType,
  id: string,
  setProfileID: (id: string) => void,
  setSourceID: (id: string) => void,
  setPolicyID: (id: string) => void,
) {
  if (type === "profile") setProfileID(id);
  if (type === "discovery-source") setSourceID(id);
  if (type === "routing-policy") setPolicyID(id);
}

function objectOptions(
  type: ManifestType,
  profiles: Profile[],
  sources: DiscoverySource[],
  policies: NotificationRoutingPolicy[],
): Array<{ value: string; label: string }> {
  if (type === "profile") return profiles.map((profile) => ({ value: profile.id, label: `${profile.name} v${profile.version}` }));
  if (type === "discovery-source") return sources.map((source) => ({ value: source.id, label: `${source.name} (${source.kind})` }));
  if (type === "routing-policy") return policies.map((policy) => ({ value: policy.id, label: policy.name }));
  return [];
}

function buildLiveManifest(
  type: ManifestType,
  profile: Profile | undefined,
  source: DiscoverySource | undefined,
  policy: NotificationRoutingPolicy | undefined,
  profiles: Profile[],
  sources: DiscoverySource[],
  policies: NotificationRoutingPolicy[],
): Record<string, unknown> | null {
  if (type === "profile") {
    if (!profile) return null;
    return {
      apiVersion: "trstctl.com/v1",
      kind: "TrstctlProfile",
      metadata: { name: profile.name },
      spec: { version: profile.version, active: profile.active !== false, spec: profile.spec ?? {} },
    };
  }
  if (type === "discovery-source") {
    if (!source) return null;
    return {
      apiVersion: "trstctl.com/v1",
      kind: "TrstctlDiscoverySource",
      metadata: { name: source.name },
      spec: { kind: source.kind, config: source.config ?? {} },
    };
  }
  if (type === "routing-policy") {
    if (!policy) return null;
    return {
      apiVersion: "trstctl.com/v1",
      kind: "TrstctlNotificationRoutingPolicy",
      metadata: { name: policy.name },
      spec: {
        default_channels: policy.default_channels ?? [],
        channels_by_severity: policy.channels_by_severity ?? {},
        owner_ref: policy.owner_ref ?? "",
        owner_email: policy.owner_email ?? "",
        digest_interval_seconds: policy.digest_interval_seconds,
        digest_timezone: policy.digest_timezone,
      },
    };
  }
  return {
    apiVersion: "trstctl.com/v1",
    kind: "TrstctlInstallInventory",
    metadata: { name: "trstctl-inventory" },
    spec: {
      chart: "deploy/helm/trstctl",
      profiles: profiles.map((item) => ({ name: item.name, version: item.version })),
      discovery_sources: sources.map((item) => ({ name: item.name, kind: item.kind })),
      notification_policies: policies.map((item) => ({ name: item.name, default_channels: item.default_channels ?? [] })),
    },
  };
}

function parseManifest(text: string): { value?: Record<string, unknown>; error?: string } {
  if (!text.trim()) return {};
  try {
    const value = JSON.parse(text) as unknown;
    if (!isRecord(value)) return { error: "Declaration must be a JSON object." };
    return { value };
  } catch (err) {
    return { error: err instanceof Error ? err.message : "Declaration must be valid JSON." };
  }
}

function diffManifests(live: Record<string, unknown>, declared: Record<string, unknown>): DriftRow[] {
  const liveValues = flattenManifest(live);
  const declaredValues = flattenManifest(declared);
  const keys = Array.from(new Set([...liveValues.keys(), ...declaredValues.keys()])).sort();
  return keys.map((path) => {
    const liveValue = liveValues.get(path) ?? "-";
    const declaredValue = declaredValues.get(path) ?? "-";
    return { path, live: liveValue, declared: declaredValue, status: liveValue === declaredValue ? "In sync" : "Drift" };
  });
}

function flattenManifest(value: unknown, prefix = "", out = new Map<string, string>()): Map<string, string> {
  if (Array.isArray(value)) {
    out.set(prefix, JSON.stringify(value));
    return out;
  }
  if (isRecord(value)) {
    const entries = Object.entries(value).sort(([a], [b]) => a.localeCompare(b));
    if (entries.length === 0 && prefix) out.set(prefix, "{}");
    for (const [key, child] of entries) {
      flattenManifest(child, prefix ? `${prefix}.${key}` : key, out);
    }
    return out;
  }
  if (prefix) out.set(prefix, formatManifestValue(value));
  return out;
}

function formatManifestValue(value: unknown): string {
  if (value == null) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

function manifestName(manifest: Record<string, unknown>): string {
  const metadata = manifest.metadata;
  if (!isRecord(metadata)) return "";
  return typeof metadata.name === "string" ? metadata.name : "";
}

function downloadName(type: ManifestType): string {
  return `trstctl-gitops-${type}.json`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function describeIntegrateError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    try {
      const problem = JSON.parse(err.body) as { detail?: string; title?: string };
      return problem.detail || problem.title || err.message;
    } catch {
      return err.body || err.message;
    }
  }
  if (err instanceof Error) return err.message;
  return fallback;
}
