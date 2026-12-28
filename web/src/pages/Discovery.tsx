import { shortPath } from "@/lib/shortPath";
import { findingWords, inspectionFindings } from "@/lib/orderedRolloutView";
import { useIdentityNames } from "@/components/identityNames";
import { useAuth } from "@/auth/AuthProvider";
import { SourceEdit, editableSource } from "./discovery/SourceEdit";
import { plainValue } from "@/lib/plainValues";
import { CapabilityTag } from "@/components/CapabilityTag";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { hasPermission } from "@/lib/access";
import { discoveryAlertScope } from "@/lib/discoveryAlert";
import { ReviewedFindingClaims, canReviewClaim } from "./discovery/ReviewedFindingClaims";
import { AzureMachineFindingParts } from "./discovery/AzureMachineFindingParts";
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ChangeEvent, FormEvent, RefObject } from "react";
import { CheckCircle2, Activity, ClipboardList, Code2, Play, Plus, RefreshCw, Search, ShieldCheck, Sparkles, Tag, Trash2, Upload, XCircle } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { moveCertificatesPath } from "@/lib/issuerMovesApi";
import { EmptyState } from "@/components/EmptyState";
import { PageTabs, tabPanelProps } from "@/components/PageTabs";
import { ErrorState, LoadingState, PermissionDeniedState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { SourceActivityCell, SourceFindingsCell, sourceActivityByID, useFindingDirectory, type SourceActivity } from "./discovery/DiscoveryPageParts";
import { ADCSSourceFields, parseADCSEnrollmentEndpoints, parseADCSPrivateEgressCIDRs } from "./discovery/ADCSSourceFields";
import { PAMSignInSourceFields } from "./discovery/PAMSignInSourceFields";
import { KubernetesDeliveryFields, emptyKubernetesDelivery, kubernetesDeliveryConfig, type KubernetesDelivery } from "./discovery/KubernetesDeliveryFields";
import { DiscoveryRunScopeNotice } from "./discovery/DiscoveryRunScopeNotice";
import { DiscoveryFingerprintScopeNotice } from "./discovery/DiscoveryFingerprintScopeNotice";
import { OAuthGrantProviderActions, type OAuthProviderAction } from "./discovery/OAuthGrantProviderActions";
import { CloudKeyReplacement, isAWSKeyFinding } from "./discovery/CloudKeyReplacement";
import { GCPMachineFindingParts } from "./discovery/GCPMachineFindingParts";
import { CloudMachineFindingParts } from "./discovery/CloudMachineFindingParts";
import { FindingAnnotation } from "./discovery/FindingAnnotation";
import { FindingHistoryResidue } from "./discovery/FindingHistoryResidue";
import { FindingSecretMove } from "./discovery/FindingSecretMove";
import { CoverageCandidatesPanel } from "./discovery/CoverageCandidatesPanel";
import { DiscoveryScheduleTable } from "./discovery/DiscoveryScheduleTableParts";
import { RunTable } from "./discovery/DiscoveryRunTableParts";

import { suggestedIdentityName } from "./discovery/identityName";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { PageHeader } from "@/components/PageHeader";
import { useDiscoveryFindings, type FindingView } from "./discovery/useDiscoveryFindings";
import { DataGrid, type DataGridColumn, type DataGridSort, type DataGridToolbarControls } from "@/components/DataGrid";
import { DataGridToolbar } from "@/components/DataGridToolbar";
import { DiscoveryHero, CTMonitoringPanel, DriftPanel } from "@/components/discovery";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { apiProblemMessage } from "@/lib/apiProblem";
import {
  api,
  ApiError,
  type DiscoveryCoverage,
  type DiscoveryFinding,
  type DiscoveryMonitoring,
  type DynamicSecretConfiguredProvider,
  type DiscoveryPlanPreview,
  type DiscoveryRun,
  type DiscoverySchedule,
  type DiscoverySource,
  type DiscoverySourceRequest,
  type Identity,
  type NHIDecommissionRequest,
  type NHIShadowPosture,
  type Owner,
  type RemediationPlaybookRunRequest,
} from "@/lib/api";
import { formatDateTime as formatDateTimePolicy } from "@/i18n/format";
import type { MessageKey } from "@/i18n/messages";
import type { GridViewPrimitive } from "@/lib/gridViews";
import { invalidateAppQueryKeys } from "@/lib/query";

type Notice = { kind: "permission" | "error" | "success"; message: string };
type SourceKind = DiscoverySourceRequest["kind"];
type FindingTriageStatus = NonNullable<DiscoveryFinding["triage_status"]>;

// Q6-L4: a scan finding whose line holds a live decoy secret's value is that
// decoy, planted on purpose: the finding names it.
function knownDecoyName(finding: DiscoveryFinding): string {
  const metadata = finding.metadata as Record<string, unknown> | undefined;
  const decoy = metadata?.known_decoy as { name?: unknown } | undefined;
  return typeof decoy?.name === "string" ? decoy.name : "";
}
// A certificate file can hold a leaf and its issuer chain under one path. The
// subject and a CA marker tell those findings apart.
function certificateIdentity(finding: DiscoveryFinding): { subject: string; ca: boolean } {
  if (finding.kind !== "x509_certificate") return { subject: "", ca: false };
  const metadata = finding.metadata as Record<string, unknown> | undefined;
  const subject = typeof metadata?.subject === "string" ? metadata.subject : "";
  return { subject, ca: metadata?.is_ca === "true" || metadata?.is_ca === true };
}
type FindingTriageFilter = "all" | "removed" | FindingTriageStatus;
type FindingFacetFilter = string;
type FindingFilters = { triage: FindingTriageFilter; owner: FindingFacetFilter; team: FindingFacetFilter; tag: FindingFacetFilter };
type FindingLifecycleAction = "rotate" | "revoke" | "decommission" | "remediate";

// A distrusted root an agent found in a host trust store (eMudhra, Part 4):
// the finding the control plane can queue for removal from that host. The
// server re-checks every condition; this only decides whether to offer it.
type DistrustedRootRemoval = { anchorPath: string; fingerprint: string; entry: string; host: string };

function distrustedRootRemoval(finding: DiscoveryFinding): DistrustedRootRemoval | null {
  const meta = finding.metadata ?? {};
  const text = (key: string) => (typeof meta[key] === "string" ? (meta[key] as string).trim() : "");
  if (finding.kind !== "trust-store" || text("distrust_how") !== "itself" || text("trust_store_kind") !== "os" || !text("agent_id")) {
    return null;
  }
  if (!finding.ref.startsWith("os//") || !finding.fingerprint) {
    return null;
  }
  return { anchorPath: finding.ref.slice("os/".length), fingerprint: finding.fingerprint, entry: text("distrust_entry"), host: text("host") };
}

// An encrypted key file rates below a plain one, and the number says why.
function riskLabel(t: ReturnType<typeof useTranslation>["t"], finding: DiscoveryFinding): string {
  const score = String(finding.risk_score ?? 0);
  const locked = finding.kind === "private_key" && (finding.metadata ?? {})["encrypted"] === "true";
  return locked ? t("discovery.findings.riskNeedsPassphrase", { score }) : score;
}

// A172-L1: a leaked secret that holds a credential a secret store also holds
// names that credential's fingerprint; the fingerprint filter lists the
// stored copies beside the leak.
function leakedCredentialFingerprint(finding: DiscoveryFinding): string {
  const value = (finding.metadata ?? {})["credential_fingerprint"];
  return typeof value === "string" ? value.trim() : "";
}

const remediationPlaybookRevokeIdentity = "identity-revoke";
const remediationPlaybookRotateIdentity = "credential-rotate";
const identityKinds: Identity["kind"][] = ["x509_certificate", "ssh_certificate", "ssh_key", "secret", "api_key", "workload_identity"];

const sourceKinds: SourceKind[] = [
  "api_key",
  "nhi_cross_surface",
  "oauth_grant",
  "service_account",
  "nhi_behavior",
  "credential_compromise",
  "k8s_ingress_gateway",
  "pam_signin",
];
const sourceKindLabels: Record<SourceKind, string> = {
  network: "Network",
  ssh: "SSH",
  ssh_trust: translateNow("discovery.setup.sshCollection.label"),
  tls_inspection: translateNow("discovery.sourceKind.tlsInspection"),
  adcs: translateNow("source.adcs.heading.f1adcs0001"),
  cloud_certificate: "Cloud certificates",
  cloud_network_path: translateNow("discovery.sourceKind.cloudNetworkPath"),
  cloud_access_key: translateNow("discovery.sourceKind.cloudAccessKey"),
  cloud_machine_entitlement: translateNow("discovery.machine.title"),
  azure_machine_identity: translateNow("discovery.azure.title"),
  gcp_machine_identity: translateNow("discovery.gcp.title"),
  cloud_kms_key: translateNow("discovery.sourceKind.cloudKmsKey"),
  load_balancer_tls: translateNow("discovery.sourceKind.loadBalancerTls"),
  cloud_secret: "Cloud secrets",
  ct_log: "Certificate Transparency",
  drift: "Drift",
  secret_store: "Secret stores",
  api_key: "API keys",
  agent: "Agent",
  manual: "Manual",
  nhi_cross_surface: "NHI surfaces",
  oauth_grant: "OAuth grants",
  service_account: "Service accounts",
  nhi_behavior: "NHI behavior",
  credential_compromise: "Compromised credentials",
  k8s_ingress_gateway: "Kubernetes TLS",
  pam_signin: translateNow("discovery.sourceKind.pamSignIn"),
};
const structuredSourceKinds = [
  "nhi_cross_surface",
  "api_key",
  "oauth_grant",
  "service_account",
  "nhi_behavior",
  "credential_compromise",
  "k8s_ingress_gateway",
] as const;
type StructuredSourceKind = (typeof structuredSourceKinds)[number];
type StructuredFieldKind = "text" | "select" | "list" | "number" | "checkbox";
type StructuredField = {
  key: string;
  fieldName: string;
  inputKind?: StructuredFieldKind;
  required?: boolean;
  placeholder?: string;
  choices?: Array<{ value: string; displayName: string }>;
  defaultValue?: string | boolean;
};
type StructuredRow = Record<string, string | boolean>;
type SourceTemplate = {
  id: string;
  templateName: string;
  rows: Array<Record<string, string | boolean | number | string[]>>;
};
type StructuredSourceConfig = {
  payloadKey: "observations" | "grants" | "accounts" | "events" | "signals" | "resources";
  rowName: string;
  fields: StructuredField[];
  templates: SourceTemplate[];
  fixedConfig?: Record<string, unknown>;
};

const surfaceChoices = [
  { value: "idp", displayName: "IdP" },
  { value: "cloud", displayName: "Cloud" },
  { value: "saas", displayName: "SaaS" },
  { value: "on_prem", displayName: "On-prem" },
  { value: "code", displayName: "Code" },
  { value: "ci", displayName: "CI" },
];
const requiredNHISurfaces = surfaceChoices.map((surface) => surface.value);
const nhiSurfaceDisplayNames = Object.fromEntries(surfaceChoices.map((surface) => [surface.value, surface.displayName])) as Record<string, string>;
const structuredSourceConfigs: Record<StructuredSourceKind, StructuredSourceConfig> = {
  nhi_cross_surface: {
    payloadKey: "observations",
    rowName: "NHI observation",
    fields: [
      { key: "surface", fieldName: "Surface", inputKind: "select", required: true, choices: surfaceChoices },
      { key: "system", fieldName: "System", required: true, placeholder: "okta" },
      { key: "external_id", fieldName: "External ID", required: true, placeholder: "app/payments" },
      { key: "principal", fieldName: "Principal", required: true, placeholder: "payments-api" },
      { key: "owner", fieldName: "Owner", placeholder: "platform" },
      { key: "credential_kind", fieldName: "Credential kind", placeholder: "oauth_client" },
      { key: "credential_ref", fieldName: "Credential reference", placeholder: "okta:app/payments" },
      { key: "evidence_refs", fieldName: "Evidence refs", inputKind: "list", placeholder: "okta:audit/app-42" },
    ],
    templates: [
      {
        id: "complete-six-surface",
        templateName: "Complete six-surface sample",
        rows: [
          {
            surface: "idp",
            system: "okta",
            external_id: "app/payments",
            principal: "payments-api",
            owner: "platform",
            credential_kind: "oauth_client",
            evidence_refs: ["okta:audit/app-42"],
          },
          {
            surface: "cloud",
            system: "aws-iam",
            external_id: "role/payments-prod",
            principal: "payments-api",
            owner: "platform",
            credential_kind: "iam_role",
            evidence_refs: ["aws-iam:credential-report"],
          },
          {
            surface: "saas",
            system: "github",
            external_id: "app/installations/42",
            principal: "payments-api",
            owner: "platform",
            credential_kind: "github_app",
            evidence_refs: ["github:audit/app-42"],
          },
          {
            surface: "on_prem",
            system: "ldap",
            external_id: "svc-payments",
            principal: "payments-api",
            owner: "platform",
            credential_kind: "service_account",
            evidence_refs: ["ldap:audit/svc-payments"],
          },
          {
            surface: "code",
            system: "github-code-search",
            external_id: "repo/payments/path/deploy.yaml",
            principal: "payments-api",
            owner: "platform",
            credential_kind: "deploy_key",
            evidence_refs: ["github:code-search/deploy-key"],
          },
          {
            surface: "ci",
            system: "github-actions",
            external_id: "repo/payments/env/prod",
            principal: "payments-api",
            owner: "platform",
            credential_kind: "workflow_token",
            evidence_refs: ["github-actions:audit/workflow-token"],
          },
        ],
      },
    ],
  },
  api_key: {
    payloadKey: "observations",
    rowName: "API key observation",
    fields: [
      { key: "surface", fieldName: "Surface", inputKind: "select", required: true, choices: surfaceChoices },
      { key: "system", fieldName: "System", required: true, placeholder: "github" },
      { key: "external_id", fieldName: "External ID", required: true, placeholder: "user/payments-ci/pat" },
      { key: "principal", fieldName: "Principal", required: true, placeholder: "payments-ci" },
      {
        key: "credential_kind",
        fieldName: "Credential kind",
        inputKind: "select",
        required: true,
        choices: [
          { value: "personal_access_token", displayName: "Personal access token" },
          { value: "access_key", displayName: "Access key" },
          { value: "api_token", displayName: "API token" },
        ],
      },
      { key: "credential_ref", fieldName: "Credential reference", required: true, placeholder: "github:user/payments-ci/pat" },
      { key: "masked_fingerprint", fieldName: "Masked fingerprint", placeholder: "sha256:github-pat-ref" },
      { key: "evidence_refs", fieldName: "Evidence refs", inputKind: "list", placeholder: "github:audit/pat-1" },
    ],
    templates: [
      {
        id: "github-pat",
        templateName: "GitHub token",
        rows: [
          {
            surface: "saas",
            system: "github",
            external_id: "user/payments-ci/pat",
            principal: "payments-ci",
            credential_kind: "personal_access_token",
            credential_ref: "github:user/payments-ci/pat",
            masked_fingerprint: "sha256:github-pat-ref",
            evidence_refs: ["github:audit/pat-1"],
          },
        ],
      },
      {
        id: "aws-access-key",
        templateName: "AWS access key",
        rows: [
          {
            surface: "cloud",
            system: "aws-iam",
            external_id: "access-key/AKIAEXAMPLE",
            principal: "arn:aws:iam::111111111111:user/payments-deploy",
            credential_kind: "access_key",
            credential_ref: "aws-iam:111111111111:access-key/AKIAEXAMPLE",
            masked_fingerprint: "sha256:aws-access-key-ref",
            evidence_refs: ["aws-iam:credential-report"],
          },
        ],
      },
    ],
  },
  oauth_grant: {
    payloadKey: "grants",
    rowName: "OAuth grant",
    fields: [
      { key: "provider", fieldName: "Provider", required: true, placeholder: "okta" },
      { key: "app_id", fieldName: "App ID", required: true, placeholder: "0oa-payments" },
      { key: "app_name", fieldName: "App name", placeholder: "Payments BI Export" },
      { key: "principal", fieldName: "Principal", required: true, placeholder: "payments-bi-export" },
      { key: "resource", fieldName: "Resource", required: true, placeholder: "google-workspace" },
      { key: "scopes", fieldName: "Scopes", inputKind: "list", required: true, placeholder: "drive.readonly, admin.directory.user.readonly" },
      {
        key: "consent_type",
        fieldName: "Consent type",
        inputKind: "select",
        required: true,
        choices: [
          { value: "admin", displayName: "Admin" },
          { value: "user", displayName: "User" },
        ],
      },
      { key: "third_party", fieldName: "Third party", inputKind: "checkbox", defaultValue: true },
      { key: "owner", fieldName: "Owner", placeholder: "finance-platform" },
      { key: "publisher_verified", fieldName: "Publisher verified", inputKind: "checkbox" },
      { key: "threat_signals", fieldName: "Threat signals", inputKind: "list", placeholder: "consent_phishing" },
      { key: "evidence_refs", fieldName: "Evidence refs", inputKind: "list", placeholder: "okta:audit/consent-42" },
    ],
    templates: [
      {
        id: "admin-consent",
        templateName: "Admin consent app",
        rows: [
          {
            provider: "okta",
            app_id: "0oa-payments",
            app_name: "Payments BI Export",
            principal: "payments-bi-export",
            resource: "google-workspace",
            scopes: ["drive.readonly", "admin.directory.user.readonly"],
            consent_type: "admin",
            third_party: true,
            owner: "finance-platform",
            publisher_verified: false,
            threat_signals: ["consent_phishing"],
            evidence_refs: ["okta:audit/consent-42"],
          },
        ],
      },
      {
        id: "entra-third-party",
        templateName: "Entra third-party grant",
        rows: [
          {
            provider: "entra-id",
            app_id: "evil-consent-app",
            principal: "legacy-mail-archive",
            resource: "microsoft-graph",
            scopes: ["offline_access", "Directory.ReadWrite.All", "*.default"],
            consent_type: "admin",
            third_party: true,
            publisher_verified: false,
            threat_signals: ["consent_phishing"],
            evidence_refs: ["entra:audit/consent-42"],
          },
        ],
      },
    ],
  },
  service_account: {
    payloadKey: "accounts",
    rowName: "Service account",
    fields: [
      {
        key: "surface",
        fieldName: "Surface",
        inputKind: "select",
        required: true,
        choices: [
          { value: "active_directory", displayName: "Active Directory" },
          { value: "cloud", displayName: "Cloud" },
          { value: "saas", displayName: "SaaS" },
        ],
      },
      { key: "provider", fieldName: "Provider", required: true, placeholder: "ad" },
      { key: "directory", fieldName: "Directory", required: true, placeholder: "corp.example" },
      { key: "account_id", fieldName: "Account ID", required: true, placeholder: "S-1-5-21-1000" },
      { key: "principal", fieldName: "Principal", required: true, placeholder: "svc-payments@corp.example" },
      { key: "owner", fieldName: "Owner", placeholder: "identity" },
      { key: "privileged", fieldName: "Privileged", inputKind: "checkbox" },
      { key: "groups", fieldName: "Groups", inputKind: "list", placeholder: "CN=Payments,OU=Service Accounts,DC=corp,DC=example" },
      { key: "roles", fieldName: "Roles", inputKind: "list", placeholder: "AdministratorAccess" },
      { key: "credential_refs", fieldName: "Credential refs", inputKind: "list", placeholder: "ad:corp.example:svc-payments" },
    ],
    templates: [
      {
        id: "active-directory",
        templateName: "Active Directory account",
        rows: [
          {
            surface: "active_directory",
            provider: "ad",
            directory: "corp.example",
            account_id: "S-1-5-21-1000",
            principal: "svc-payments@corp.example",
            owner: "identity",
            groups: ["CN=Payments,OU=Service Accounts,DC=corp,DC=example"],
            credential_refs: ["ad:corp.example:svc-payments"],
          },
        ],
      },
      {
        id: "cloud-role",
        templateName: "Cloud privileged role",
        rows: [
          {
            surface: "cloud",
            provider: "aws-iam",
            directory: "111111111111",
            account_id: "role/payments-prod",
            principal: "arn:aws:iam::111111111111:role/payments-prod",
            owner: "platform",
            privileged: true,
            roles: ["AdministratorAccess"],
            credential_refs: ["aws:iam:role/payments-prod"],
          },
        ],
      },
    ],
  },
  nhi_behavior: {
    payloadKey: "events",
    rowName: "Behavior event",
    fixedConfig: { business_hours: { start_hour: 8, end_hour: 18 } },
    fields: [
      { key: "principal", fieldName: "Principal", required: true, placeholder: "payments-api" },
      { key: "occurred_at", fieldName: "Occurred at", required: true, placeholder: "2026-06-01T10:00:00Z" },
      { key: "ip", fieldName: "IP address", required: true, placeholder: "198.51.100.10" },
      { key: "geo", fieldName: "Geo", required: true, placeholder: "US" },
      { key: "user_agent", fieldName: "User agent", placeholder: "payments-agent/1.0" },
      { key: "usage_count", fieldName: "Usage count", inputKind: "number", required: true, placeholder: "10" },
      { key: "baseline", fieldName: "Baseline", inputKind: "checkbox" },
    ],
    templates: [
      {
        id: "baseline",
        templateName: "Baseline activity",
        rows: [
          {
            principal: "payments-api",
            occurred_at: "2026-06-01T10:00:00Z",
            ip: "198.51.100.10",
            geo: "US",
            user_agent: "payments-agent/1.0",
            usage_count: 10,
            baseline: true,
          },
        ],
      },
      {
        id: "anomalous",
        templateName: "Anomalous activity",
        rows: [
          {
            principal: "payments-api",
            occurred_at: "2026-06-02T02:15:00Z",
            ip: "203.0.113.9",
            geo: "DE",
            user_agent: "curl/8.7",
            usage_count: 90,
          },
        ],
      },
    ],
  },
  credential_compromise: {
    payloadKey: "signals",
    rowName: "Compromise signal",
    fields: [
      { key: "principal", fieldName: "Principal", required: true, placeholder: "payments-api" },
      { key: "credential_ref", fieldName: "Credential reference", required: true, placeholder: "api-token:payments-ci" },
      { key: "credential_kind", fieldName: "Credential kind", required: true, placeholder: "api_token" },
      { key: "provider", fieldName: "Provider", required: true, placeholder: "github-actions" },
      { key: "detector", fieldName: "Detector", required: true, placeholder: "honeytoken" },
      { key: "observed_at", fieldName: "Observed at", required: true, placeholder: "2026-06-03T03:15:00Z" },
      { key: "reason", fieldName: "Reason", required: true, placeholder: "revoked token replayed from unfamiliar network" },
      {
        key: "confidence",
        fieldName: "Confidence",
        inputKind: "select",
        required: true,
        choices: [
          { value: "low", displayName: "Low" },
          { value: "medium", displayName: "Medium" },
          { value: "high", displayName: "High" },
          { value: "critical", displayName: "Critical" },
        ],
      },
      { key: "evidence_refs", fieldName: "Evidence refs", inputKind: "list", placeholder: "audit:api-token-use/evt-42" },
    ],
    templates: [
      {
        id: "honeytoken",
        templateName: "Honeytoken replay",
        rows: [
          {
            principal: "payments-api",
            credential_ref: "api-token:payments-ci",
            credential_kind: "api_token",
            provider: "github-actions",
            detector: "honeytoken",
            observed_at: "2026-06-03T03:15:00Z",
            reason: "revoked token replayed from unfamiliar network",
            confidence: "critical",
            evidence_refs: ["audit:api-token-use/evt-42"],
          },
        ],
      },
    ],
  },
  k8s_ingress_gateway: {
    payloadKey: "resources",
    rowName: "Kubernetes TLS resource",
    fields: [
      {
        key: "kind",
        fieldName: "Kind",
        inputKind: "select",
        required: true,
        choices: [
          { value: "Ingress", displayName: "Ingress" },
          { value: "Gateway", displayName: "Gateway" },
        ],
      },
      { key: "namespace", fieldName: "Namespace", required: true, placeholder: "payments" },
      { key: "name", fieldName: "Name", required: true, placeholder: "payments-web" },
      { key: "tls_secret_name", fieldName: "TLS secret", required: true, placeholder: "payments-web-tls" },
      { key: "hosts", fieldName: "Hosts", inputKind: "list", required: true, placeholder: "payments.example.com" },
      { key: "auto_issue", fieldName: "Auto issue", inputKind: "checkbox", defaultValue: true },
    ],
    templates: [
      {
        id: "ingress",
        templateName: "Ingress TLS",
        rows: [
          {
            kind: "Ingress",
            namespace: "payments",
            name: "payments-web",
            tls_secret_name: "payments-web-tls",
            hosts: ["payments.example.com"],
            auto_issue: true,
          },
        ],
      },
      {
        id: "gateway",
        templateName: "Gateway TLS",
        rows: [
          {
            kind: "Gateway",
            namespace: "edge",
            name: "public",
            tls_secret_name: "edge-public-tls",
            hosts: ["edge.example.com", "api.example.com"],
            auto_issue: true,
          },
        ],
      },
    ],
  },
};
const triageFilterOptions = [
  { value: "all", labelKey: "discovery.findings.filterStatusAll" },
  { value: "removed", labelKey: "discovery.findings.historical" },
  { value: "unmanaged", labelKey: "discovery.findings.statusUnmanaged" },
  { value: "investigating", labelKey: "discovery.findings.statusInvestigating" },
  { value: "managed", labelKey: "discovery.findings.statusManaged" },
  { value: "dismissed", labelKey: "discovery.findings.statusDismissed" },
  { value: "remediated", labelKey: "discovery.findings.statusRemediated" },
  { value: "accepted_risk", labelKey: "discovery.findings.statusAcceptedRisk" },
] as const;
const triageStatusLabelKeys: Record<FindingTriageStatus, MessageKey> = {
  unmanaged: "discovery.findings.statusUnmanaged",
  investigating: "discovery.findings.statusInvestigating",
  managed: "discovery.findings.statusManaged",
  dismissed: "discovery.findings.statusDismissed",
  remediated: "discovery.findings.statusRemediated",
  accepted_risk: "discovery.findings.statusAcceptedRisk",
};

function gridControlsToolbar({ columnChooser, savedViews }: DataGridToolbarControls) {
  return <DataGridToolbar columnChooser={columnChooser} savedViews={savedViews} />;
}

function gridMetadataString(metadata: Record<string, GridViewPrimitive>, key: string, fallback = "all"): string {
  const value = metadata[key];
  return typeof value === "string" && value ? value : fallback;
}

function isStructuredSourceKind(kind: SourceKind): kind is StructuredSourceKind {
  return structuredSourceKinds.includes(kind as StructuredSourceKind);
}

function initialStructuredRows(): Record<StructuredSourceKind, StructuredRow[]> {
  return Object.fromEntries(structuredSourceKinds.map((kind) => [kind, [emptyStructuredRow(structuredSourceConfigs[kind])]])) as Record<
    StructuredSourceKind,
    StructuredRow[]
  >;
}

function initialStructuredTemplates(): Record<StructuredSourceKind, string> {
  return Object.fromEntries(structuredSourceKinds.map((kind) => [kind, structuredSourceConfigs[kind].templates[0]?.id ?? ""])) as Record<
    StructuredSourceKind,
    string
  >;
}

function initialStructuredJSONImports(): Record<StructuredSourceKind, string> {
  return Object.fromEntries(structuredSourceKinds.map((kind) => [kind, ""])) as Record<StructuredSourceKind, string>;
}

/** Findings render on the default tab; sources, schedules, and runs each get
 * their own workspace tab with the matching create form (audit P0: the page
 * previously stacked four KPI strips, two inline forms, and four tables). */
// Following an alert only needs the inventory. Fetch provider forms and
// their validation schemas when an operator opens Sources.
const SourceSetup = lazy(() => import("./discovery/SourceSetup").then(({ SourceSetup }) => ({ default: SourceSetup })));

type DiscoveryTab = "findings" | "sources" | "schedules" | "runs";
const discoveryTabIds: readonly DiscoveryTab[] = ["findings", "sources", "schedules", "runs"];

function discoveryTabFromSearchParam(value: string | null): DiscoveryTab {
  return discoveryTabIds.includes(value as DiscoveryTab) ? (value as DiscoveryTab) : "findings";
}

export function Discovery() {
  const { user } = useAuth();
  return <DiscoveryWorkspace key={JSON.stringify([user?.tenant_id, user?.subject, user?.permissions])} />;
}

function DiscoveryWorkspace() {
  const { formatDateTime, t } = useTranslation();
  const [searchParams, setSearchParams] = useSearchParams();
  const requestedRunID = searchParams.get("run_id")?.trim() ?? "";
  const requestedFindingID = discoveryAlertScope(searchParams);
  // A172-L2: a deep link (or a finding's detail) narrows the list to one fingerprint.
  const requestedFingerprint = searchParams.get("fingerprint")?.trim() ?? "";
  const [tab, setTab] = useState<DiscoveryTab>(() => discoveryTabFromSearchParam(searchParams.get("tab")));
  const [pendingFocus, setPendingFocus] = useState<"source" | "schedule" | "run" | null>(null);
  const [sources, setSources] = useState<DiscoverySource[]>([]);
  const [deletingSource, setDeletingSource] = useState<DiscoverySource | null>(null);
  const [editingSource, setEditingSource] = useState<DiscoverySource | null>(null);
  const [schedules, setSchedules] = useState<DiscoverySchedule[]>([]);
  const [runs, setRuns] = useState<DiscoveryRun[]>([]);
  const [runCursor, setRunCursor] = useState("");
  const [runsLoadingMore, setRunsLoadingMore] = useState(false);
  const { user } = useAuth();
  const [findingView, setFindingView] = useState<FindingView>("open");
  const inventory = useDiscoveryFindings(
    [user?.tenant_id, user?.subject, user?.permissions],
    requestedRunID,
    requestedFingerprint,
    requestedFindingID,
    findingView,
  );
  const { findings, refresh: refreshFindings } = inventory;
  const directory = useFindingDirectory(findings, tab === "findings" && findings.length > 0);
  const [monitoring, setMonitoring] = useState<DiscoveryMonitoring | null>(null);
  const [monitoringLoadingMore, setMonitoringLoadingMore] = useState(false);
  const [coverageReport, setCoverageReport] = useState<DiscoveryCoverage | null>(null);
  const [shadowPosture, setShadowPosture] = useState<NHIShadowPosture | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [loading, setLoading] = useState(true);
  const [ctRefreshToken, setCTRefreshToken] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [sourceName, setSourceName] = useState("");
  const [sourceKind, setSourceKind] = useState<SourceKind>("nhi_cross_surface");
  const [pamSignInProvider, setPAMSignInProvider] = useState("");
  const [pamSignInLookback, setPAMSignInLookback] = useState("");
  const [targets, setTargets] = useState("");
  const [segment, setSegment] = useState("");
  const [relayAgentID, setRelayAgentID] = useState("");
  const [adcsURL, setADCSURL] = useState("ldaps://");
  const [adcsConfigurationDN, setADCSConfigurationDN] = useState("");
  const [adcsBindDN, setADCSBindDN] = useState("");
  const [adcsPasswordRef, setADCSPasswordRef] = useState("");
  const [adcsTLSCARef, setADCSTLSCARef] = useState("");
  const [adcsTLSServerName, setADCSTLSServerName] = useState("");
  const [adcsEnrollmentEndpoints, setADCSEnrollmentEndpoints] = useState("");
  const [adcsAllowPrivateEndpoint, setADCSAllowPrivateEndpoint] = useState(false);
  const [adcsPrivateEgressCIDRs, setADCSPrivateEgressCIDRs] = useState("");
  const [kubernetesDelivery, setKubernetesDelivery] = useState<KubernetesDelivery>(emptyKubernetesDelivery);
  const [structuredRows, setStructuredRows] = useState<Record<StructuredSourceKind, StructuredRow[]>>(() => initialStructuredRows());
  const [structuredTemplates, setStructuredTemplates] = useState<Record<StructuredSourceKind, string>>(() => initialStructuredTemplates());
  const [structuredJSONImports, setStructuredJSONImports] = useState<Record<StructuredSourceKind, string>>(() => initialStructuredJSONImports());
  const [openJSONImportKind, setOpenJSONImportKind] = useState<StructuredSourceKind | null>(null);
  const [apiKeyPlan, setAPIKeyPlan] = useState<{ requestKey: string; preview: DiscoveryPlanPreview } | null>(null);
  const [scheduleName, setScheduleName] = useState("");
  const [scheduleSourceID, setScheduleSourceID] = useState("");
  const [scheduleInterval, setScheduleInterval] = useState(3600);
  const sourceNameRef = useRef<HTMLInputElement>(null);
  const scheduleNameRef = useRef<HTMLInputElement>(null);
  const firstRunButtonRef = useRef<HTMLButtonElement>(null);

  const apiKeyDraft = useMemo(() => {
    if (sourceKind !== "api_key") return null;
    try {
      const request: DiscoverySourceRequest = {
        name: sourceName.trim(),
        kind: sourceKind,
        config: buildStructuredSourceConfig(sourceKind, structuredRows[sourceKind], structuredJSONImports[sourceKind]),
      };
      return { request, requestKey: JSON.stringify(request) };
    } catch {
      return null;
    }
  }, [sourceKind, sourceName, structuredRows, structuredJSONImports]);
  const apiKeyPlanIsCurrent = apiKeyDraft !== null && apiKeyPlan?.requestKey === apiKeyDraft.requestKey;
  const apiKeyPlanAllowsSave =
    apiKeyDraft !== null &&
    apiKeyPlan !== null &&
    apiKeyPlan.requestKey === apiKeyDraft.requestKey &&
    apiKeyPlan.preview.ready !== false &&
    apiKeyPlan.preview.side_effects === false &&
    apiKeyPlan.preview.blocked_reasons.length === 0;

  const loadWorkspace = useCallback(async () => {
    setLoading(true);
    setNotice(null);
    const [sourceResult, scheduleResult, runResult, monitoringResult, shadowPostureResult, coverageResult] = await Promise.allSettled([
      api.discoverySources({ limit: 50 }),
      api.discoverySchedules({ limit: 50 }),
      api.discoveryRuns({ limit: 50, order: "recent" }),
      api.discoveryMonitoring({ limit: 100 }),
      api.nhiShadowPosture(),
      api.discoveryCoverage(),
    ]);
    if (sourceResult.status === "fulfilled") setSources(sourceResult.value.items ?? []);
    else setSources([]);
    if (scheduleResult.status === "fulfilled") setSchedules(scheduleResult.value.items ?? []);
    else setSchedules([]);
    if (runResult.status === "fulfilled") {
      setRuns(runResult.value.items ?? []);
      setRunCursor(runResult.value.next_cursor ?? "");
    } else {
      setRuns([]);
      setRunCursor("");
    }
    if (monitoringResult.status === "fulfilled") setMonitoring(monitoringResult.value);
    else setMonitoring(null);
    if (shadowPostureResult.status === "fulfilled") setShadowPosture(shadowPostureResult.value);
    else setShadowPosture(null);
    if (coverageResult.status === "fulfilled") setCoverageReport(coverageResult.value);
    else setCoverageReport(null);
    const rejected = [sourceResult, scheduleResult, runResult, monitoringResult, shadowPostureResult].find((result) => result.status === "rejected");
    if (rejected?.status === "rejected") setNotice(noticeForError(rejected.reason, "Could not load discovery records"));
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  const load = useCallback(async () => {
    await Promise.all([loadWorkspace(), refreshFindings()]);
  }, [loadWorkspace, refreshFindings]);

  const refreshAll = useCallback(async () => {
    await Promise.all([load(), directory.refresh()]);
    setCTRefreshToken((current) => current + 1);
  }, [load, directory]);

  const loadOlderRuns = useCallback(async () => {
    if (!runCursor || runsLoadingMore) return;
    setRunsLoadingMore(true);
    try {
      const page = await api.discoveryRuns({ limit: 50, order: "recent", cursor: runCursor });
      setRuns((current) => {
        const seen = new Set(current.map((run) => run.id));
        return [...current, ...(page.items ?? []).filter((run) => !seen.has(run.id))];
      });
      setRunCursor(page.next_cursor ?? "");
    } catch (err) {
      setNotice(noticeForError(err, "Could not load older discovery runs"));
    } finally {
      setRunsLoadingMore(false);
    }
  }, [runCursor, runsLoadingMore]);

  const loadMoreMonitoring = useCallback(async () => {
    if (!monitoring?.next_cursor || monitoringLoadingMore) return;
    setMonitoringLoadingMore(true);
    try {
      const page = await api.discoveryMonitoring({ limit: 100, cursor: monitoring.next_cursor });
      setMonitoring((current) => {
        if (!current) return page;
        const seen = new Set(current.sources.map((source) => source.source_id));
        const fresh = page.sources.filter((source) => !seen.has(source.source_id));
        const summary = { ...current.summary };
        for (const source of fresh) {
          summary.source_count++;
          if (source.scheduled) summary.scheduled_source_count++;
          if (source.scheduled && source.execution_ready && ["", "queued", "running", "succeeded", "partial"].includes(source.last_run_status))
            summary.active_monitoring_count++;
          summary.run_count += source.run_count;
          summary.completed_run_count += source.completed_run_count;
          summary.failed_run_count += source.failed_run_count;
          summary.finding_count += source.finding_count;
          summary.open_finding_count += source.open_finding_count;
          summary.certificate_inventory_count += source.certificate_inventory_count;
        }
        return { ...current, sources: [...current.sources, ...fresh], summary, next_cursor: page.next_cursor };
      });
    } catch (err) {
      setNotice(noticeForError(err, "Could not load more monitoring sources"));
    } finally {
      setMonitoringLoadingMore(false);
    }
  }, [monitoring, monitoringLoadingMore]);

  useEffect(() => {
    if (!scheduleSourceID && sources[0]) setScheduleSourceID(sources[0].id);
  }, [scheduleSourceID, sources]);

  const sourceByID = useMemo(() => new Map(sources.map((source) => [source.id, source])), [sources]);
  // S-C15: join each source to its served monitoring row (last run,
  // findings, drift) so the table answers "did this actually run".
  const sourceActivity = useMemo(() => sourceActivityByID(monitoring?.sources ?? []), [monitoring]);
  const findingFilters = useMemo<FindingFilters>(
    () => ({
      triage: triageFilterFromSearchParam(searchParams.get("triage")),
      owner: searchParams.get("owner") || "all",
      team: searchParams.get("team") || "all",
      tag: searchParams.get("tag") || "all",
    }),
    [searchParams],
  );
  const findingFacetOptions = useMemo(() => findingFacets(findings, directory.linkedOwner), [findings, directory.linkedOwner]);
  const filteredFindings = useMemo(
    () => applyFindingFilters(findings, findingFilters, directory.linkedOwner),
    [findings, findingFilters, directory.linkedOwner],
  );

  function setFindingFilter(key: keyof FindingFilters, value: string) {
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current);
        if (value === "all" || value === "") {
          next.delete(key);
        } else {
          next.set(key, value);
        }
        return next;
      },
      { replace: true },
    );
  }

  function restoreFindingFilters(filters: FindingFilters) {
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current);
        for (const key of ["triage", "owner", "team", "tag"] as const) {
          const value = filters[key];
          if (value === "all" || value === "") {
            next.delete(key);
          } else {
            next.set(key, value);
          }
        }
        return next;
      },
      { replace: true },
    );
  }

  async function replaceFinding(updated: DiscoveryFinding) {
    await inventory.update(updated);
    // Claim/dismiss changes the cross-domain posture that Home, Risk, NHI, and
    // Ownership cache independently. Refresh them immediately so navigating
    // away cannot show the pre-triage count for another 30 seconds.
    invalidateAppQueryKeys([["nhi-shadow-posture"], ["nhi-inventory"], ["risk"], ["contextual-priorities"], ["ownership-attribution"]]);
    // This page owns its shadow-posture state outside React Query. Re-read the
    // projection after triage so the open evidence panel cannot retain the old
    // unmanaged count. If that read fails, remove the stale number instead of
    // presenting it as current; the successful claim/dismiss remains intact.
    try {
      setShadowPosture(await api.nhiShadowPosture());
    } catch {
      setShadowPosture(null);
    }
  }

  async function createSource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy("source");
    setNotice(null);
    try {
      if (sourceKind === "adcs" && Boolean(adcsTLSCARef.trim()) !== Boolean(adcsTLSServerName.trim())) {
        throw new Error(t("discovery.setup.adcsTLSBoth"));
      }
      const config =
        sourceKind === "adcs"
          ? {
              url: adcsURL.trim(),
              configuration_dn: adcsConfigurationDN.trim(),
              bind_dn: adcsBindDN.trim(),
              password_ref: adcsPasswordRef.trim(),
              ...(adcsTLSCARef.trim() ? { tls_ca_ref: adcsTLSCARef.trim(), tls_server_name: adcsTLSServerName.trim() } : {}),
              ...(adcsEnrollmentEndpoints.trim() ? { enrollment_endpoints: parseADCSEnrollmentEndpoints(adcsEnrollmentEndpoints) } : {}),
              ...(adcsAllowPrivateEndpoint ? { allow_private_endpoint: true, private_egress_cidrs: parseADCSPrivateEgressCIDRs(adcsPrivateEgressCIDRs) } : {}),
              ...(relayAgentID.trim() ? { relay_agent_id: relayAgentID.trim() } : {}),
            }
          : sourceKind === "network" || sourceKind === "ssh"
            ? {
                targets: parseTargets(targets),
                segment: segment.trim(),
                ...(relayAgentID.trim() ? { relay_agent_id: relayAgentID.trim() } : {}),
              }
            : sourceKind === "pam_signin"
              ? { provider_id: pamSignInProvider, ...(pamSignInLookback.trim() ? { lookback_seconds: Number(pamSignInLookback) } : {}) }
              : isStructuredSourceKind(sourceKind)
                ? {
                    ...buildStructuredSourceConfig(sourceKind, structuredRows[sourceKind], structuredJSONImports[sourceKind]),
                    ...(sourceKind === "k8s_ingress_gateway" ? kubernetesDeliveryConfig(kubernetesDelivery) : {}),
                  }
                : {};
      const request: DiscoverySourceRequest = { name: sourceName.trim(), kind: sourceKind, config };
      if (sourceKind === "api_key") {
        const requestKey = JSON.stringify(request);
        if (
          apiKeyPlan?.requestKey !== requestKey ||
          apiKeyPlan.preview.ready === false ||
          apiKeyPlan.preview.side_effects ||
          apiKeyPlan.preview.blocked_reasons.length > 0
        ) {
          // A failed or blocked re-preview must not leave an older approval
          // visible, even though the request-key check already keeps save
          // fail-closed.
          setAPIKeyPlan(null);
          const preview = await api.previewDiscoveryPlan(request);
          setAPIKeyPlan({ requestKey, preview });
          const blocked = preview.ready === false || preview.side_effects || preview.blocked_reasons.length > 0;
          setNotice({
            kind: blocked ? "error" : "success",
            message: blocked ? t("discovery.importPreview.blocked") : t("discovery.importPreview.reviewed"),
          });
          return;
        }
      }
      const created = await api.createDiscoverySource(request);
      setSourceName("");
      setTargets("");
      setSegment("");
      setRelayAgentID("");
      setKubernetesDelivery(emptyKubernetesDelivery);
      setADCSURL("ldaps://");
      setADCSConfigurationDN("");
      setADCSBindDN("");
      setADCSPasswordRef("");
      setADCSEnrollmentEndpoints("");
      setADCSAllowPrivateEndpoint(false);
      setADCSPrivateEgressCIDRs("");
      setStructuredRows(initialStructuredRows());
      setStructuredTemplates(initialStructuredTemplates());
      setStructuredJSONImports(initialStructuredJSONImports());
      setOpenJSONImportKind(null);
      setAPIKeyPlan(null);
      setScheduleSourceID(created.id);
      await load();
    } catch (err) {
      setNotice(noticeForError(err, "Could not create discovery source"));
    } finally {
      setBusy(null);
    }
  }

  async function createSchedule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy("schedule");
    setNotice(null);
    try {
      await api.createDiscoverySchedule({
        source_id: scheduleSourceID,
        name: scheduleName.trim(),
        interval_seconds: scheduleInterval,
        enabled: true,
      });
      setScheduleName("");
      await load();
    } catch (err) {
      setNotice(noticeForError(err, "Could not create discovery schedule"));
    } finally {
      setBusy(null);
    }
  }

  async function startRun(sourceID: string, dryRun = false) {
    setBusy(`run:${sourceID}:${dryRun}`);
    setNotice(null);
    try {
      const preflight = await api.preflightDiscoverySource(sourceID);
      if (preflight.ready === false || preflight.blocked_reasons.length > 0) {
        const reason = preflight.blocked_reasons.join(" ") || t("discovery.run.blockedFallback");
        setNotice({ kind: "error", message: t("discovery.run.blocked", { reason }) });
        return;
      }
      await api.startDiscoveryRun({ source_id: sourceID, dry_run: dryRun });
      await load();
    } catch (err) {
      setNotice(noticeForError(err, "Could not start discovery run"));
    } finally {
      setBusy(null);
    }
  }

  // AUD-O1: run the weak-key audit now instead of waiting for its six-hourly sweep.
  async function runWeakKeyAudit() {
    setBusy("weak-key-audit");
    setNotice(null);
    try {
      const run = await api.runWeakKeyAudit();
      await load();
      setNotice({
        kind: "success",
        message: t(run.status === "running" ? "discovery.weakKeyAudit.running" : "discovery.weakKeyAudit.queued", { run: shortID(run.id) }),
      });
    } catch (err) {
      setNotice(noticeForError(err, t("discovery.weakKeyAudit.failed")));
    } finally {
      setBusy(null);
    }
  }

  async function retryRun(run: DiscoveryRun) {
    setBusy(`retry:${run.id}`);
    setNotice(null);
    try {
      const preflight = await api.preflightDiscoverySource(run.source_id);
      if (preflight.ready === false || preflight.blocked_reasons.length > 0) {
        const reason = preflight.blocked_reasons.join(" ") || t("discovery.run.blockedFallback");
        setNotice({ kind: "error", message: t("discovery.run.recoveryBlocked", { reason }) });
        return;
      }
      const replacement = await api.retryDiscoveryRun(run.id);
      await load();
      setNotice({
        kind: "success",
        message: t("discovery.run.recoveryQueued", { replacement: shortID(replacement.id), original: shortID(run.id) }),
      });
    } catch (err) {
      setNotice(noticeForError(err, t("discovery.run.retryFailed")));
    } finally {
      setBusy(null);
    }
  }

  function selectTab(next: string) {
    const value = discoveryTabFromSearchParam(next);
    setTab(value);
    setSearchParams(
      (current) => {
        const nextParams = new URLSearchParams(current);
        if (value === "findings") {
          nextParams.delete("tab");
        } else {
          nextParams.set("tab", value);
        }
        return nextParams;
      },
      { replace: true },
    );
  }

  // The create forms live behind their workspace tabs, so "create source" CTAs
  // first switch tabs and then focus once the form has mounted.
  useEffect(() => {
    if (!pendingFocus) return;
    const ref = pendingFocus === "source" ? sourceNameRef : pendingFocus === "schedule" ? scheduleNameRef : firstRunButtonRef;
    ref.current?.scrollIntoView?.({ block: "center" });
    ref.current?.focus();
    setPendingFocus(null);
  }, [pendingFocus, tab]);

  function focusSourceForm() {
    selectTab("sources");
    setPendingFocus("source");
  }

  function focusScheduleForm() {
    selectTab("schedules");
    setPendingFocus("schedule");
  }

  function focusRunAction() {
    selectTab("sources");
    setPendingFocus(sources.length === 0 ? "source" : "run");
  }

  return (
    <section aria-labelledby="discovery-heading" className="grid gap-6">
      <PageHeader
        titleId="discovery-heading"
        title={t("discovery.page.title")}
        description={t("discovery.page.answer")}
        technicalDetails={t("discovery.page.details")}
        actions={
          <>
            <Button type="button" onClick={focusRunAction}>
              <Play className="h-4 w-4" aria-hidden="true" />
              {t("discovery.action.runScan")}
            </Button>
            <Button type="button" variant="outline" onClick={() => void refreshAll()} disabled={loading}>
              <RefreshCw className={loading ? "h-4 w-4 animate-spin" : "h-4 w-4"} aria-hidden="true" />
              {translateNow("source.refresh.0e91610117")}
            </Button>
          </>
        }
      />

      {requestedFindingID === null && !inventory.loading && (!inventory.error || findings.length > 0) && findingView === "open" && (
        <DiscoveryHero findings={findings} totals={inventory.totals} />
      )}
      {inventory.error && renderNotice(noticeForError(inventory.error, t("discovery.findings.loadError")))}
      {inventory.more && (
        <p role="status" className="text-sm text-muted-foreground">
          {t(inventory.totals ? "discovery.findings.partialFilters" : "discovery.findings.partial", { count: findings.length })}
        </p>
      )}

      {notice && renderNotice(notice)}
      {(loading || inventory.loading) && <LoadingState>{translateNow("source.loading.discovery.records.da1c8fab87")}</LoadingState>}

      <PageTabs
        idPrefix="discovery"
        ariaLabel="Discovery workspaces"
        active={tab}
        onChange={selectTab}
        className="mb-0"
        tabs={[
          { id: "findings", label: t("discovery.tabs.findings") },
          { id: "sources", label: t("discovery.tabs.sources") },
          { id: "schedules", label: t("discovery.tabs.schedules") },
          { id: "runs", label: t("discovery.tabs.runs") },
        ]}
      />

      {tab === "findings" && (
        <>
          <section {...tabPanelProps("discovery", "findings")} aria-labelledby="findings-heading" className="grid gap-3 border-y border-border py-4">
            <h2 id="findings-heading" className="text-title font-semibold">
              {t("discovery.findings.heading")}
            </h2>
            {requestedFindingID !== null ? (
              <div className="flex flex-wrap items-center gap-2 rounded-control border border-border bg-muted/40 px-3 py-2 text-sm">
                {requestedFindingID === "" && <span>{t("discovery.findings.alertInvalid")}</span>}
                {filteredFindings.length > 0 && <span>{t("discovery.findings.alertScope")}</span>}
                <span className="wrap-anywhere">{requestedFindingID}</span>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() =>
                    setSearchParams(
                      (current) => {
                        const next = new URLSearchParams(current);
                        next.delete("finding_id");
                        return next;
                      },
                      { replace: true },
                    )
                  }
                >
                  {t("discovery.findings.clearRunScope")}
                </Button>
              </div>
            ) : null}
            {requestedRunID === "" && requestedFingerprint === "" && requestedFindingID === null && (
              <FindingViewSwitch view={findingView} onChange={setFindingView} roots={inventory.trustStoreRoots} />
            )}
            {requestedRunID ? (
              <DiscoveryRunScopeNotice
                runId={requestedRunID}
                onClear={() => {
                  setSearchParams(
                    (current) => {
                      const next = new URLSearchParams(current);
                      next.delete("run_id");
                      return next;
                    },
                    { replace: true },
                  );
                }}
              />
            ) : null}
            {requestedFingerprint ? (
              <DiscoveryFingerprintScopeNotice
                fingerprint={requestedFingerprint}
                onClear={() => {
                  setSearchParams(
                    (current) => {
                      const next = new URLSearchParams(current);
                      next.delete("fingerprint");
                      return next;
                    },
                    { replace: true },
                  );
                }}
              />
            ) : null}
            {requestedFindingID === "" || (inventory.error && findings.length === 0) ? null : requestedFindingID &&
              !inventory.loading &&
              findings.length === 0 ? (
              <ErrorState title={t("discovery.findings.alertMissing")}>{t("discovery.findings.alertMissingHelp")}</ErrorState>
            ) : !loading && !inventory.loading && findings.length === 0 ? (
              <EmptyState
                icon={<Search className="h-5 w-5" aria-hidden="true" />}
                title={translateNow("source.no.discovery.findings.7c8b4f0e23")}
                primaryAction={{ label: t("discovery.action.runScan"), onClick: focusRunAction, icon: <Play className="h-4 w-4" /> }}
                secondaryAction={{ label: translateNow("source.open.posture.71199986c4"), to: "/posture", icon: <Search className="h-4 w-4" /> }}
              >
                {translateNow("source.findings.populate.after.discovery.observes.9d8596dcef")}
              </EmptyState>
            ) : (
              <FindingTable
                directory={directory}
                sort={inventory.sort}
                onSort={inventory.setSort}
                pending={inventory.loading}
                findings={filteredFindings}
                allFindings={findings}
                sourceByID={sourceByID}
                filters={findingFilters}
                facetOptions={findingFacetOptions}
                onFilterChange={setFindingFilter}
                onFiltersRestore={restoreFindingFilters}
                onFindingUpdated={replaceFinding}
                onNotice={setNotice}
              />
            )}
            {inventory.more && (
              <Button type="button" variant="outline" disabled={inventory.busy} onClick={inventory.loadMore}>
                {t("discovery.findings.more")}
              </Button>
            )}
          </section>

          {requestedFindingID === null && (
            <details className="group overflow-hidden rounded-panel border border-border bg-card">
              <summary className="cursor-pointer list-none px-4 py-3 marker:hidden hover:bg-muted/40">
                <span className="block text-sm font-semibold">{t("discovery.evidence.title")}</span>
                <span className="mt-0.5 block text-caption text-muted-foreground">{t("discovery.evidence.description")}</span>
                <span className="mt-2 block text-xs text-muted-foreground group-open:hidden">{t("discovery.evidence.open")}</span>
                <span className="mt-2 hidden text-xs text-muted-foreground group-open:block">{t("discovery.evidence.close")}</span>
              </summary>
              <div className="grid gap-6 border-t border-border p-4">
                <CTMonitoringPanel refreshToken={ctRefreshToken} onRunTerminal={load} />
                <DriftPanel findings={findings} sources={sources} totals={inventory.totals} />
                <MonitoringPanel monitoring={monitoring} onCreateSource={focusSourceForm} onLoadMore={loadMoreMonitoring} loadingMore={monitoringLoadingMore} />
                <ShadowPosturePanel posture={shadowPosture} />
              </div>
            </details>
          )}
        </>
      )}

      {tab === "sources" && (
        <div {...tabPanelProps("discovery", "sources")} className="grid gap-6">
          <Suspense fallback={<LoadingState>{translateNow("source.loading.discovery.records.da1c8fab87")}</LoadingState>}>
            <SourceSetup
              onCreated={async (created) => {
                setScheduleSourceID(created.id);
                setNotice({ kind: "success", message: `Source ${created.name} was saved. No scan has run yet.` });
                await load();
              }}
            />
          </Suspense>
          <form aria-labelledby="source-form-heading" className="ui-panel grid gap-4 p-comfortable" onSubmit={createSource}>
            <div className="flex items-center gap-2">
              <Search className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
              <h2 id="source-form-heading" className="text-title font-semibold">
                {t("discovery.sourceForm.importTitle")}
              </h2>
            </div>
            <div className="grid gap-3 md:grid-cols-[1fr_14rem]">
              <Field label={translateNow("source.name.dcd1d5223f")} required>
                {(control) => <Input {...control} ref={sourceNameRef} value={sourceName} onChange={(event) => setSourceName(event.target.value)} required />}
              </Field>
              <label className="grid gap-1 text-sm font-medium">
                {translateNow("source.kind.f5387f9bb6")}
                <select className="ui-input" value={sourceKind} onChange={(event) => setSourceKind(event.target.value as SourceKind)}>
                  {sourceKinds.map((kind) => (
                    <option key={kind} value={kind}>
                      {sourceKindLabels[kind]}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            {(sourceKind === "network" || sourceKind === "ssh") && (
              <div className="grid gap-3">
                <label className="grid gap-1 text-sm font-medium">
                  {t("discovery.source.segment")}
                  <input
                    className="ui-input"
                    value={segment}
                    onChange={(event) => setSegment(event.target.value)}
                    placeholder={t("discovery.source.segmentPlaceholder")}
                    required
                  />
                </label>
                <label className="grid gap-1 text-sm font-medium">
                  {t("discovery.source.relayAgent")}
                  <input
                    className="ui-input font-mono text-xs"
                    value={relayAgentID}
                    onChange={(event) => setRelayAgentID(event.target.value)}
                    placeholder={t("discovery.source.relayAgentPlaceholder")}
                  />
                  <span className="text-xs font-normal text-muted-foreground">{t("discovery.source.relayHint")}</span>
                </label>
                <label className="grid gap-1 text-sm font-medium">
                  {translateNow("source.targets.27445f6ab6")}
                  <textarea
                    className="ui-input min-h-24 font-mono text-xs"
                    value={targets}
                    onChange={(event) => setTargets(event.target.value)}
                    placeholder={sourceKind === "ssh" ? "10.0.0.10:22" : "10.0.0.10:443"}
                    required
                  />
                </label>
              </div>
            )}
            {sourceKind === "adcs" && (
              <ADCSSourceFields
                url={adcsURL}
                configurationDN={adcsConfigurationDN}
                bindDN={adcsBindDN}
                passwordRef={adcsPasswordRef}
                tlsCARef={adcsTLSCARef}
                tlsServerName={adcsTLSServerName}
                relayAgentID={relayAgentID}
                enrollmentEndpoints={adcsEnrollmentEndpoints}
                allowPrivateEndpoint={adcsAllowPrivateEndpoint}
                privateEgressCIDRs={adcsPrivateEgressCIDRs}
                onURL={setADCSURL}
                onConfigurationDN={setADCSConfigurationDN}
                onBindDN={setADCSBindDN}
                onPasswordRef={setADCSPasswordRef}
                onTLSCARef={setADCSTLSCARef}
                onTLSServerName={setADCSTLSServerName}
                onRelayAgentID={setRelayAgentID}
                onEnrollmentEndpoints={setADCSEnrollmentEndpoints}
                onAllowPrivateEndpoint={setADCSAllowPrivateEndpoint}
                onPrivateEgressCIDRs={setADCSPrivateEgressCIDRs}
              />
            )}
            {isStructuredSourceKind(sourceKind) && (
              <StructuredSourceForm
                key={sourceKind}
                kind={sourceKind}
                rows={structuredRows[sourceKind]}
                selectedTemplate={structuredTemplates[sourceKind]}
                jsonImport={structuredJSONImports[sourceKind]}
                jsonImportOpen={openJSONImportKind === sourceKind}
                onRowsChange={(rows) => setStructuredRows((current) => ({ ...current, [sourceKind]: rows }))}
                onTemplateChange={(template) => setStructuredTemplates((current) => ({ ...current, [sourceKind]: template }))}
                onSampleLoaded={() => {
                  if (!sourceName.trim()) setSourceName(`${sourceKindLabels[sourceKind]} sample`);
                }}
                onJSONImportChange={(value) => setStructuredJSONImports((current) => ({ ...current, [sourceKind]: value }))}
                onToggleJSONImport={() => setOpenJSONImportKind((current) => (current === sourceKind ? null : sourceKind))}
              />
            )}
            {sourceKind === "k8s_ingress_gateway" && <KubernetesDeliveryFields value={kubernetesDelivery} onChange={setKubernetesDelivery} />}
            {sourceKind === "pam_signin" && (
              <PAMSignInSourceFields
                providerID={pamSignInProvider}
                lookback={pamSignInLookback}
                onProvider={setPAMSignInProvider}
                onLookback={setPAMSignInLookback}
              />
            )}
            {sourceKind === "api_key" && apiKeyPlanIsCurrent && apiKeyDraft && apiKeyPlan ? (
              <section aria-label={t("discovery.importPreview.label")} className="grid gap-4 rounded-panel border border-brand-accent/25 bg-brand-accent/5 p-4">
                <div className="flex items-start gap-3">
                  <ShieldCheck className="mt-0.5 h-5 w-5 text-brand-accent" aria-hidden="true" />
                  <div>
                    <h3 className="font-semibold">{t("discovery.importPreview.title")}</h3>
                    <p className="mt-1 text-sm text-muted-foreground">{t("discovery.importPreview.body")}</p>
                  </div>
                </div>
                <dl className="grid gap-3 text-sm sm:grid-cols-3">
                  <div className="border-s-2 border-border ps-3">
                    <dt className="text-caption text-muted-foreground">{t("discovery.importPreview.permission")}</dt>
                    <dd className="mt-0.5 font-medium">{apiKeyPlan.preview.permission}</dd>
                  </div>
                  <div className="border-s-2 border-border ps-3">
                    <dt className="text-caption text-muted-foreground">{t("discovery.importPreview.effect")}</dt>
                    <dd className="mt-0.5 font-medium">
                      {apiKeyPlan.preview.side_effects ? t("discovery.importPreview.effectBlocked") : t("discovery.importPreview.effectNone")}
                    </dd>
                  </div>
                  <div className="border-s-2 border-border ps-3">
                    <dt className="text-caption text-muted-foreground">{t("discovery.importPreview.dataHandling")}</dt>
                    <dd className="mt-0.5 font-medium">{apiKeyPlan.preview.data_handling}</dd>
                  </div>
                </dl>
                {!apiKeyPlanAllowsSave ? (
                  <div role="alert" className="rounded-control border border-risk-warning/40 bg-risk-warning/10 p-3 text-sm">
                    <p className="font-semibold">{t("discovery.importPreview.blocked")}</p>
                    {apiKeyPlan.preview.blocked_reasons.length > 0 ? (
                      <ul className="mt-1 list-disc space-y-1 ps-5 text-muted-foreground">
                        {apiKeyPlan.preview.blocked_reasons.map((reason) => (
                          <li key={reason}>{reason}</li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                ) : null}
                <details className="text-sm text-muted-foreground">
                  <summary className="cursor-pointer font-medium text-foreground">{t("discovery.importPreview.exactConfig")}</summary>
                  <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap rounded-control bg-background p-3 font-mono text-xs">
                    {JSON.stringify(apiKeyDraft.request.config, null, 2)}
                  </pre>
                </details>
              </section>
            ) : null}
            <Button type="submit" className="justify-self-start" disabled={busy === "source"}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              {sourceKind === "api_key" && !apiKeyPlanAllowsSave ? t("discovery.importPreview.review") : translateNow("source.create.source.020457fb23")}
            </Button>
          </form>
        </div>
      )}

      {tab === "schedules" && (
        <div {...tabPanelProps("discovery", "schedules")} className="grid gap-6">
          <form aria-labelledby="schedule-form-heading" className="ui-panel grid gap-4 p-comfortable" onSubmit={createSchedule}>
            <div className="flex items-center gap-2">
              <ClipboardList className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
              <h2 id="schedule-form-heading" className="text-title font-semibold">
                {translateNow("source.schedule.f4830a1dae")}
              </h2>
            </div>
            <label className="grid gap-1 text-sm font-medium">
              {translateNow("source.source.0e570ca6fa")}
              <select className="ui-input" value={scheduleSourceID} onChange={(event) => setScheduleSourceID(event.target.value)} required>
                {sources.length === 0 && <option value="">{translateNow("source.no.source.2eca7a588d")}</option>}
                {sources.map((source) => (
                  <option key={source.id} value={source.id}>
                    {source.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="grid gap-1 text-sm font-medium">
              {translateNow("source.name.dcd1d5223f")}
              <input
                id="discovery-schedule-name"
                ref={scheduleNameRef}
                className="ui-input"
                value={scheduleName}
                onChange={(event) => setScheduleName(event.target.value)}
                required
              />
            </label>
            <label className="grid gap-1 text-sm font-medium">
              {translateNow("source.interval.seconds.5f0f5b832a")}
              <input
                className="ui-input"
                type="number"
                min={60}
                step={60}
                value={scheduleInterval}
                onChange={(event) => setScheduleInterval(Number(event.target.value))}
                required
              />
            </label>
            <Button type="submit" className="justify-self-start" disabled={busy === "schedule" || sources.length === 0}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              {translateNow("source.create.schedule.5b08f3c719")}
            </Button>
          </form>
        </div>
      )}

      {tab === "sources" && (
        <section aria-labelledby="sources-heading" className="grid gap-3 border-y border-border py-4">
          <h2 id="sources-heading" className="text-title font-semibold">
            {translateNow("source.sources.caf85b0888")}
          </h2>
          {!loading && sources.length === 0 ? (
            <EmptyState
              icon={<Search className="h-5 w-5" aria-hidden="true" />}
              title={translateNow("source.no.discovery.sources.b70fd7af27")}
              primaryAction={{ label: translateNow("source.create.first.source.4d63a7434c"), onClick: focusSourceForm, icon: <Plus className="h-4 w-4" /> }}
              secondaryAction={{ label: translateNow("source.enroll.an.agent.43dbb20757"), to: "/agents", icon: <Search className="h-4 w-4" /> }}
            >
              {translateNow("source.add.a.network.cloud.ct.log.nhi.oauth.servi.1798feb274")}
            </EmptyState>
          ) : (
            <SourceTable
              sources={sources}
              busy={busy}
              onStart={startRun}
              activity={sourceActivity}
              firstRunButtonRef={firstRunButtonRef}
              onEdit={hasPermission(user, "discovery:write") ? setEditingSource : undefined}
              onDelete={hasPermission(user, "discovery:write") ? setDeletingSource : undefined}
            />
          )}
          {deletingSource ? (
            <SourceDelete
              key={deletingSource.id}
              source={deletingSource}
              onCancel={() => setDeletingSource(null)}
              onDeleted={async () => {
                setDeletingSource(null);
                await load();
              }}
            />
          ) : null}
          {editingSource ? (
            <SourceEdit
              key={editingSource.id}
              source={editingSource}
              onCancel={() => setEditingSource(null)}
              onSaved={async () => {
                setEditingSource(null);
                await load();
              }}
            />
          ) : null}
          <section aria-labelledby="coverage-heading" className="grid gap-3">
            <h3 id="coverage-heading" className="text-title font-semibold">
              {t("discovery.coverage.heading")}
            </h3>
            {coverageReport ? (
              <>
                <p className="text-sm text-muted-foreground">
                  {t("discovery.coverage.summary", {
                    observed: coverageReport.observed,
                    unobserved: coverageReport.unobserved,
                    structural: coverageReport.structurally_unobservable,
                  })}
                </p>

                {/* C3: the headline is the honest number, not a total count.
                    A certificate count answers "how many did we find"; an
                    operator being audited is asked "how much did you look at",
                    and those are different questions with different answers. */}
                <dl className="grid gap-2 rounded-md border border-border p-3 text-sm sm:grid-cols-3">
                  <div>
                    <dt className="text-caption text-muted-foreground">{t("discovery.coverage.segmentPercent")}</dt>
                    <dd className={coverageReport.segment_coverage_percent >= 100 ? "font-medium" : "font-medium text-status-warning"}>
                      {(coverageReport.segments ?? []).length === 0
                        ? t("discovery.coverage.noSegments")
                        : t("discovery.coverage.percentValue", { percent: coverageReport.segment_coverage_percent })}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-caption text-muted-foreground">{t("discovery.coverage.provenance")}</dt>
                    <dd className={coverageReport.provenance?.never_observed ? "font-medium text-status-warning" : "font-medium"}>
                      {t("discovery.coverage.provenanceValue", {
                        observed: coverageReport.provenance?.observed ?? 0,
                        total: coverageReport.provenance?.total ?? 0,
                      })}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-caption text-muted-foreground">{t("discovery.coverage.unknowns")}</dt>
                    <dd className={(coverageReport.unknowns ?? []).length ? "font-medium text-status-warning" : "font-medium"}>
                      {(coverageReport.unknowns ?? []).length}
                    </dd>
                  </div>
                  <p className="text-caption text-muted-foreground sm:col-span-3">{t("discovery.coverage.help")}</p>
                </dl>

                {(coverageReport.segments ?? []).length > 0 && (
                  <div className="overflow-x-auto">
                    <table className="ui-table min-w-3xl">
                      <caption className="sr-only">{t("discovery.coverage.segmentsCaption")}</caption>
                      <thead>
                        <tr>
                          <th scope="col">{t("discovery.coverage.segment")}</th>
                          <th scope="col">{t("discovery.coverage.status")}</th>
                          <th scope="col">{t("discovery.coverage.lastSwept")}</th>
                          <th scope="col">{t("discovery.coverage.detail")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(coverageReport.segments ?? []).map((seg) => (
                          <tr key={seg.name}>
                            <td className="font-mono text-xs">{seg.name}</td>
                            <td className={seg.status === "swept" ? undefined : "text-status-warning"}>{seg.status}</td>
                            <td className="text-sm">{seg.last_swept_at ? formatDateTime(seg.last_swept_at) : t("discovery.coverage.never")}</td>
                            <td className="max-w-md text-sm text-muted-foreground">
                              {seg.status === "excluded" ? seg.exclusion_reason : (seg.ranges ?? []).join(", ")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {(coverageReport.unknowns ?? []).some((u) => u.kind === "addresses_outside_segments") ? (
                  <CoverageCandidatesPanel onDeclared={() => void load()} />
                ) : null}
                {(coverageReport.unknowns ?? []).length > 0 && (
                  <div className="rounded-md border border-status-warning/40 p-3">
                    <p className="text-sm font-medium">{t("discovery.coverage.unknownsHeading")}</p>
                    <ul className="mt-2 grid gap-1 text-sm text-muted-foreground">
                      {(coverageReport.unknowns ?? []).map((u, i) => (
                        <li key={`${u.kind}-${u.subject}-${i}`}>
                          <span className="font-mono text-xs">{u.subject}</span> — {u.detail}
                          {u.action ? <span className="block text-xs">{u.action}</span> : null}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                <div className="overflow-x-auto">
                  <table className="ui-table min-w-216">
                    <caption className="sr-only">{t("discovery.coverage.caption")}</caption>
                    <thead>
                      <tr>
                        <th scope="col">{t("discovery.coverage.class")}</th>
                        <th scope="col">{t("discovery.coverage.status")}</th>
                        <th scope="col">{t("discovery.coverage.detail")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(coverageReport.classes ?? []).map((row) => (
                        <tr key={row.class}>
                          <td className="font-mono text-xs">{row.class}</td>
                          <td>{row.status}</td>
                          <td className="max-w-xl text-sm">
                            {row.status === "OBSERVED"
                              ? t("discovery.coverage.observedBy", { sources: (row.observed_by ?? []).join(", ") })
                              : [row.reason, row.action].filter(Boolean).join(" — ")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            ) : (
              !loading && <p className="text-sm text-muted-foreground">{t("discovery.coverage.unavailable")}</p>
            )}
          </section>
        </section>
      )}

      {tab === "schedules" && (
        <section aria-labelledby="schedules-heading" className="grid gap-3 border-y border-border py-4">
          <h2 id="schedules-heading" className="text-title font-semibold">
            {translateNow("source.schedules.221ff19c90")}
          </h2>
          {!loading && schedules.length === 0 ? (
            <EmptyState
              icon={<ClipboardList className="h-5 w-5" aria-hidden="true" />}
              title={translateNow("source.no.discovery.schedules.17183fb10e")}
              primaryAction={{
                label: sources.length > 0 ? "Create schedule" : "Create source first",
                onClick: sources.length > 0 ? focusScheduleForm : focusSourceForm,
                icon: <Plus className="h-4 w-4" />,
              }}
              secondaryAction={{
                label: translateNow("source.refresh.records.60bf2f8d78"),
                onClick: () => void load(),
                icon: <RefreshCw className="h-4 w-4" />,
              }}
            >
              {translateNow("source.schedule.a.recurring.scan.once.a.source.ex.e7c14af000")}
            </EmptyState>
          ) : (
            <DiscoveryScheduleTable
              schedules={schedules}
              sourceByID={sourceByID}
              onUpdated={(updated) => setSchedules((current) => current.map((schedule) => (schedule.id === updated.id ? updated : schedule)))}
              onRefresh={load}
              onNotice={(message) => setNotice({ kind: "success", message })}
            />
          )}
        </section>
      )}

      {tab === "runs" && (
        <section {...tabPanelProps("discovery", "runs")} aria-labelledby="runs-heading" className="grid gap-3 border-y border-border py-4">
          <h2 id="runs-heading" className="text-title font-semibold">
            {translateNow("source.runs.848f54e896")}
          </h2>
          <div className="flex flex-wrap items-center gap-3">
            <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => void runWeakKeyAudit()}>
              {t("discovery.weakKeyAudit.run")}
            </Button>
            <p className="text-caption text-muted-foreground">{t("discovery.weakKeyAudit.help")}</p>
          </div>
          {!loading && runs.length === 0 ? (
            <EmptyState
              icon={<Play className="h-5 w-5" aria-hidden="true" />}
              title={translateNow("source.no.discovery.runs.e3ba4972a6")}
              primaryAction={{ label: translateNow("source.create.source.to.run.8ef21d8f2a"), onClick: focusSourceForm, icon: <Plus className="h-4 w-4" /> }}
              secondaryAction={{ label: translateNow("source.view.certificates.dcc999606f"), to: "/certificates", icon: <Search className="h-4 w-4" /> }}
            >
              {translateNow("source.runs.appear.here.after.a.source.is.created.da81c4a3c9")}
            </EmptyState>
          ) : (
            <RunTable
              runs={runs}
              sourceByID={sourceByID}
              busy={busy}
              onRetry={retryRun}
              hasOlder={Boolean(runCursor)}
              loadingOlder={runsLoadingMore}
              onLoadOlder={loadOlderRuns}
            />
          )}
        </section>
      )}
    </section>
  );
}

function StructuredSourceForm({
  kind,
  rows,
  selectedTemplate,
  jsonImport,
  jsonImportOpen,
  onRowsChange,
  onTemplateChange,
  onSampleLoaded,
  onJSONImportChange,
  onToggleJSONImport,
}: {
  kind: StructuredSourceKind;
  rows: StructuredRow[];
  selectedTemplate: string;
  jsonImport: string;
  jsonImportOpen: boolean;
  onRowsChange: (rows: StructuredRow[]) => void;
  onTemplateChange: (template: string) => void;
  onSampleLoaded: () => void;
  onJSONImportChange: (value: string) => void;
  onToggleJSONImport: () => void;
}) {
  const config = structuredSourceConfigs[kind];
  const { t } = useTranslation();
  const [csvError, setCSVError] = useState<string | null>(null);
  const activeTemplate = config.templates.find((template) => template.id === selectedTemplate) ?? config.templates[0];
  const includedNHISurfaces = useMemo(() => {
    if (kind !== "nhi_cross_surface") return new Set<string>();
    try {
      const records = jsonImport.trim() ? parseStructuredJSONImport(kind, jsonImport) : structuredRowsToRecords(config, rows);
      return observedNHISurfaces(records);
    } catch {
      return new Set<string>();
    }
  }, [config, jsonImport, kind, rows]);

  function updateRow(index: number, key: string, value: string | boolean) {
    onRowsChange(rows.map((row, rowIndex) => (rowIndex === index ? { ...row, [key]: value } : row)));
  }

  function loadSampleRows() {
    if (!activeTemplate) return;
    setCSVError(null);
    onRowsChange(activeTemplate.rows.map((row) => rowFromTemplate(config, row)));
    onSampleLoaded();
  }

  async function handleCSVUpload(event: ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    if (!file) return;
    try {
      const text = await readFileText(file);
      onRowsChange(parseStructuredCSVRows(config, text));
      setCSVError(null);
    } catch (err) {
      setCSVError(err instanceof Error && err.message !== "csv-read-failed" ? err.message : t("discovery.sourceForm.csvReadFailed"));
    } finally {
      input.value = "";
    }
  }

  return (
    <div className="grid gap-3">
      {kind === "nhi_cross_surface" ? (
        <section aria-label={t("discovery.sourceForm.nhiRequirementLabel")} className="rounded-control border border-border bg-muted/30 p-3">
          <p className="text-sm font-medium text-foreground">{t("discovery.sourceForm.nhiRequirement")}</p>
          <div
            className="mt-2 flex flex-wrap gap-2"
            aria-label={t("discovery.sourceForm.nhiSurfaceProgress", { included: includedNHISurfaces.size, total: 6 })}
          >
            {surfaceChoices.map((surface) => {
              const included = includedNHISurfaces.has(surface.value);
              return (
                <span
                  key={surface.value}
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-1 text-xs ${
                    included ? "border-status-success/30 text-status-success" : "border-border text-muted-foreground"
                  }`}
                >
                  {included ? <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> : <span aria-hidden="true">○</span>}
                  {surface.displayName}
                </span>
              );
            })}
          </div>
          <p className="mt-2 text-xs text-muted-foreground">{t("discovery.sourceForm.nhiSurfaceProgress", { included: includedNHISurfaces.size, total: 6 })}</p>
        </section>
      ) : null}
      <div className="grid gap-3 md:grid-cols-[1fr_auto] xl:grid-cols-[1fr_auto_12rem]">
        <label className="grid gap-1 text-sm font-medium">
          {translateNow("source.source.template.f2c4cfbcec")}
          <select className="ui-input" value={selectedTemplate} onChange={(event) => onTemplateChange(event.target.value)}>
            {config.templates.map((template) => (
              <option key={template.id} value={template.id}>
                {template.templateName}
              </option>
            ))}
          </select>
        </label>
        <Button type="button" variant="outline" className="self-end" onClick={loadSampleRows}>
          <Sparkles className="h-4 w-4" aria-hidden="true" />
          {kind === "nhi_cross_surface" ? t("discovery.sourceForm.loadCompleteSample") : translateNow("source.load.sample.ac404ab475")}
        </Button>
        <label className="grid gap-1 text-sm font-medium">
          {translateNow("source.csv.upload.1a9c1686fd")}
          <span className="relative">
            <Upload className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <input
              type="file"
              accept=".csv,text/csv"
              className="ui-input file:mr-3 file:rounded-control file:border-0 file:bg-muted file:px-2 file:py-1 file:text-xs file:font-medium ps-9"
              onChange={handleCSVUpload}
            />
          </span>
        </label>
      </div>

      {csvError && (
        <p role="alert" className="text-sm text-destructive">
          {csvError}
        </p>
      )}

      <div className="grid gap-3">
        {rows.map((row, rowIndex) => (
          <fieldset key={rowIndex} className="grid gap-3 rounded-control border border-border p-3">
            <legend className="px-1 text-xs font-semibold text-muted-foreground">
              {config.rowName} {rowIndex + 1}
            </legend>
            <div className="grid gap-3 md:grid-cols-2">
              {config.fields.map((field) => (
                <StructuredSourceField
                  key={field.key}
                  kind={kind}
                  field={field}
                  rowIndex={rowIndex}
                  value={row[field.key]}
                  onChange={(value) => updateRow(rowIndex, field.key, value)}
                />
              ))}
            </div>
            {rows.length > 1 && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="justify-self-start"
                onClick={() => onRowsChange(rows.filter((_, index) => index !== rowIndex))}
              >
                <Trash2 className="h-4 w-4" aria-hidden="true" />
                {translateNow("source.remove.row.1810fddd9e")}
              </Button>
            )}
          </fieldset>
        ))}
      </div>

      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" onClick={() => onRowsChange([...rows, emptyStructuredRow(config)])}>
          <Plus className="h-4 w-4" aria-hidden="true" />
          {translateNow("source.add.row.1868a8dd78")}
        </Button>
        <Button type="button" variant="ghost" onClick={onToggleJSONImport}>
          <Code2 className="h-4 w-4" aria-hidden="true" />
          {translateNow("source.advanced.json.import.c72cfacdf6")}
        </Button>
      </div>

      {jsonImportOpen && (
        <label className="grid gap-1 text-sm font-medium">
          {sourceKindLabels[kind]} {translateNow("source.json.import.bc2fd1db82")}
          <textarea className="ui-input min-h-32 font-mono text-xs" value={jsonImport} onChange={(event) => onJSONImportChange(event.target.value)} />
        </label>
      )}
    </div>
  );
}

function StructuredSourceField({
  kind,
  field,
  rowIndex,
  value,
  onChange,
}: {
  kind: StructuredSourceKind;
  field: StructuredField;
  rowIndex: number;
  value: string | boolean | undefined;
  onChange: (value: string | boolean) => void;
}) {
  const id = `discovery-${kind}-${rowIndex}-${field.key}`;
  if (field.inputKind === "checkbox") {
    return (
      <label className="flex items-center gap-2 self-end text-sm font-medium" htmlFor={id}>
        <input
          id={id}
          type="checkbox"
          className="h-4 w-4 rounded-sm border-border"
          checked={value === true}
          onChange={(event) => onChange(event.target.checked)}
        />
        {field.fieldName}
      </label>
    );
  }
  if (field.inputKind === "select") {
    return (
      <label className="grid gap-1 text-sm font-medium" htmlFor={id}>
        {field.fieldName}
        <select id={id} className="ui-input" value={typeof value === "string" ? value : ""} onChange={(event) => onChange(event.target.value)}>
          {(field.choices ?? []).map((choice) => (
            <option key={choice.value} value={choice.value}>
              {choice.displayName}
            </option>
          ))}
        </select>
      </label>
    );
  }
  return (
    <label className="grid gap-1 text-sm font-medium" htmlFor={id}>
      {field.fieldName}
      <input
        id={id}
        type={field.inputKind === "number" ? "number" : "text"}
        className="ui-input"
        value={typeof value === "string" ? value : ""}
        placeholder={field.placeholder}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

function ShadowPosturePanel({ posture }: { posture: NHIShadowPosture | null }) {
  const { t } = useTranslation();
  const findingsMore = useShowMore(posture?.findings ?? [], 4);
  if (!posture) return null;
  const kindCounts = topRecordEntries(posture.summary.kind_counts, 4);
  const surfaceCounts = topRecordEntries(posture.summary.surface_counts, 4);
  const findings = findingsMore.visible;
  return (
    <section aria-labelledby="shadow-posture-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Search className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
          <h2 id="shadow-posture-heading" className="text-title font-semibold">
            {t("discovery.shadow.heading")}
          </h2>
        </div>
        <CapabilityTag value={posture.capability} className="text-xs text-muted-foreground" />
      </div>
      <div className="grid gap-3 md:grid-cols-3 xl:grid-cols-6">
        <ShadowMetric label={t("discovery.shadow.metricFindings")} value={posture.summary.findings} />
        <ShadowMetric label={t("discovery.shadow.metricUnmanaged")} value={posture.summary.unmanaged} />
        <ShadowMetric label={t("discovery.shadow.metricUnregistered")} value={posture.summary.unregistered} />
        <ShadowMetric label={t("discovery.shadow.metricOwnerless")} value={posture.summary.ownerless} />
        <ShadowMetric label={t("discovery.shadow.metricHigh")} value={posture.summary.high + posture.summary.critical} />
        <ShadowMetric label={t("discovery.shadow.metricAnalyzed")} value={posture.summary.total_analyzed} />
      </div>
      <div className="grid gap-4 xl:grid-cols-[0.7fr_1.3fr]">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-1">
          <ShadowBreakdown title={t("discovery.shadow.kindBreakdown")} entries={kindCounts} />
          <ShadowBreakdown title={t("discovery.shadow.surfaceBreakdown")} entries={surfaceCounts} />
        </div>
        <div className="ui-panel overflow-x-auto">
          <table className="ui-table min-w-216">
            <caption className="sr-only">{t("discovery.shadow.caption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("discovery.findings.columnReference")}</th>
                <th scope="col">{t("discovery.findings.columnKind")}</th>
                <th scope="col">{t("discovery.shadow.columnSurface")}</th>
                <th scope="col">{t("discovery.shadow.columnSeverity")}</th>
                <th scope="col">{t("discovery.shadow.columnRecommendation")}</th>
              </tr>
            </thead>
            <tbody>
              {findings.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-sm text-muted-foreground">
                    {t("discovery.shadow.empty")}
                  </td>
                </tr>
              ) : (
                findings.map((finding, index) => (
                  <tr key={finding.finding_id} {...findingsMore.itemProps(index)} className="align-top">
                    <td className="font-medium wrap-anywhere" title={finding.ref}>
                      {shortPath(finding.ref)}
                    </td>
                    <td>{plainValue("identityKind", finding.kind)}</td>
                    <td>{finding.surface || "-"}</td>
                    <td>
                      <StatusBadge vocabulary="risk" value={finding.severity} />
                    </td>
                    <td className="max-w-104 text-sm">{finding.recommendation}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          <ShowMore state={findingsMore} className="p-3" />
        </div>
      </div>
    </section>
  );
}

function ShadowMetric({ label, value }: { label: string; value: number }) {
  return (
    <div className="ui-panel p-3">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-title font-semibold">{value}</div>
    </div>
  );
}

function ShadowBreakdown({ title, entries }: { title: string; entries: { key: string; value: number }[] }) {
  return (
    <div className="ui-panel grid gap-2 p-3">
      <h3 className="text-sm font-semibold">{title}</h3>
      {entries.length === 0 ? (
        <div className="text-sm text-muted-foreground">-</div>
      ) : (
        <dl className="grid gap-2">
          {entries.map((entry) => (
            <div key={entry.key} className="flex items-center justify-between gap-3 text-sm">
              <dt className="wrap-break-word text-muted-foreground">{entry.key}</dt>
              <dd className="font-semibold">{entry.value}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

function topRecordEntries(value: unknown, limit: number): { key: string; value: number }[] {
  if (!value || typeof value !== "object" || Array.isArray(value)) return [];
  return Object.entries(value as Record<string, unknown>)
    .map(([key, raw]) => ({ key, value: typeof raw === "number" ? raw : Number(raw) }))
    .filter((entry) => entry.key && Number.isFinite(entry.value) && entry.value > 0)
    .sort((a, b) => b.value - a.value || a.key.localeCompare(b.key))
    .slice(0, limit);
}

function MonitoringPanel({
  monitoring,
  onCreateSource,
  onLoadMore,
  loadingMore,
}: {
  monitoring: DiscoveryMonitoring | null;
  onCreateSource: () => void;
  onLoadMore: () => void;
  loadingMore: boolean;
}) {
  const { t } = useTranslation();
  if (!monitoring) return null;
  const columns: Array<DataGridColumn<DiscoveryMonitoring["sources"][number]>> = [
    {
      id: "source",
      header: t("discovery.monitoring.columnSource"),
      cell: (source) => (
        <div>
          <div className="font-medium">{source.name}</div>
          <div className="font-mono text-xs text-muted-foreground">{source.source_id}</div>
          <div className="text-xs text-muted-foreground">{sourceKindLabel(source.kind)}</div>
        </div>
      ),
    },
    {
      id: "schedule",
      header: t("discovery.monitoring.columnSchedule"),
      cell: (source) => (
        <div>
          <StatusBadge vocabulary="lifecycle" value={source.scheduled ? "active" : "queued"} />
          <div className="mt-1 text-xs text-muted-foreground">
            {source.scheduled
              ? formatInterval(source.monitoring_interval_seconds, t("discovery.monitoring.unscheduled"))
              : t("discovery.monitoring.unscheduled")}
          </div>
        </div>
      ),
    },
    {
      id: "last-run",
      header: t("discovery.monitoring.columnLastRun"),
      cell: (source) => (
        <div>
          <StatusBadge vocabulary="lifecycle" value={source.last_run_status || "queued"} />
          <div className="mt-1 text-xs text-muted-foreground">{formatDateTime(source.last_run_completed_at)}</div>
          {source.last_run_waiting_for && <div className="mt-1 max-w-xs text-xs text-muted-foreground">{source.last_run_waiting_for}</div>}
        </div>
      ),
    },
    {
      id: "findings",
      header: t("discovery.monitoring.columnFindings"),
      cell: (source) => source.finding_count,
    },
    {
      id: "inventory",
      header: t("discovery.monitoring.columnInventory"),
      cell: (source) => source.certificate_inventory_count,
    },
    {
      id: "repository",
      header: t("discovery.monitoring.columnRepository"),
      className: "font-mono text-xs",
      cell: (source) => (
        <div>
          <div>{source.repository_path}</div>
          <div>{source.findings_path}</div>
        </div>
      ),
    },
  ];
  return (
    <section aria-labelledby="monitoring-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex items-center gap-2">
        <Activity className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
        <h2 id="monitoring-heading" className="text-title font-semibold">
          {t("discovery.monitoring.heading")}
        </h2>
      </div>
      <div className="grid gap-3 md:grid-cols-3 xl:grid-cols-6">
        <MonitoringMetric label={t("discovery.monitoring.metricSources")} value={monitoring.summary.source_count} />
        <MonitoringMetric label={t("discovery.monitoring.metricScheduled")} value={monitoring.summary.scheduled_source_count} />
        <MonitoringMetric label={t("discovery.monitoring.metricActive")} value={monitoring.summary.active_monitoring_count} />
        <MonitoringMetric label={t("discovery.monitoring.metricRuns")} value={monitoring.summary.completed_run_count} />
        <MonitoringMetric label={t("discovery.monitoring.metricFindings")} value={monitoring.summary.finding_count} />
        <MonitoringMetric label={t("discovery.monitoring.metricInventory")} value={monitoring.summary.certificate_inventory_count} />
      </div>
      <p className="text-xs text-muted-foreground">{t("discovery.monitoring.pageScope")}</p>
      {monitoring.sources.length === 0 ? (
        <EmptyState
          icon={<Activity className="h-5 w-5" aria-hidden="true" />}
          title={t("discovery.monitoring.emptyTitle")}
          primaryAction={{ label: t("discovery.monitoring.createSource"), onClick: onCreateSource, icon: <Plus className="h-4 w-4" /> }}
        >
          {t("discovery.monitoring.emptyBody")}
        </EmptyState>
      ) : (
        <DataGrid
          ariaLabel={t("discovery.monitoring.caption")}
          rows={monitoring.sources}
          columns={columns}
          getRowId={(source) => source.source_id}
          showColumnChooser
          viewStorageKey="discovery-monitoring"
          toolbar={gridControlsToolbar}
        />
      )}
      {monitoring.next_cursor && (
        <Button type="button" variant="secondary" onClick={onLoadMore} disabled={loadingMore}>
          {t("discovery.monitoring.loadMore")}
        </Button>
      )}
    </section>
  );
}

function MonitoringMetric({ label, value }: { label: string; value: number }) {
  return (
    <div className="ui-panel p-3">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-title font-semibold">{value}</div>
    </div>
  );
}

function SourceDelete({ source, onCancel, onDeleted }: { source: DiscoverySource; onCancel: () => void; onDeleted: () => unknown }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function remove(findings: "keep" | "delete") {
    setBusy(true);
    setError(null);
    try {
      await api.deleteDiscoverySource(source.id, findings);
      await onDeleted();
    } catch (cause) {
      setError(apiProblemMessage(cause, t("discovery.sources.deleteFailed")));
      setBusy(false);
    }
  }
  return (
    <section className="ui-panel grid gap-2 p-comfortable text-sm" aria-label={source.name}>
      <p className="font-medium">{source.name}</p>
      <p>{t("discovery.sources.deleteHelp")}</p>
      {error ? <p role="alert">{error}</p> : null}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={() => void remove("keep")}>
          {t("discovery.sources.deleteKeep")}
        </Button>
        <Button type="button" variant="outline" disabled={busy} onClick={() => void remove("delete")}>
          {t("discovery.sources.deleteAll")}
        </Button>
        <Button type="button" variant="outline" disabled={busy} onClick={onCancel}>
          {t("discovery.sources.cancel")}
        </Button>
      </div>
    </section>
  );
}

function SourceTable({
  sources,
  busy,
  onStart,
  activity,
  firstRunButtonRef,
  onEdit,
  onDelete,
}: {
  onEdit?: (source: DiscoverySource) => void;
  onDelete?: (source: DiscoverySource) => void;
  sources: DiscoverySource[];
  busy: string | null;
  onStart: (sourceID: string, dryRun?: boolean) => void;
  activity: Map<string, SourceActivity>;
  firstRunButtonRef?: RefObject<HTMLButtonElement | null>;
}) {
  const columns: Array<DataGridColumn<DiscoverySource>> = [
    {
      id: "name",
      header: "Name",
      cell: (source) => (
        <div>
          <div className="font-medium">{source.name}</div>
          <div className="font-mono text-xs text-muted-foreground">{source.id}</div>
        </div>
      ),
    },
    {
      id: "kind",
      header: "Kind",
      cell: (source) => sourceKindLabel(source.kind),
    },
    {
      id: "targets",
      header: "Targets",
      className: "font-mono text-xs",
      cell: (source) => targetCount(source),
    },
    {
      id: "relay-binding",
      header: translateNow("discovery.source.executionBinding"),
      cell: (source) => {
        const sourceReadiness = activity.get(source.id);
        return (
          <div className="grid gap-1">
            <span>{relayBinding(source)}</span>
            {sourceReadiness?.executionReady === false ? (
              <span className="text-caption text-status-critical">
                {translateNow("discovery.source.readinessBlocked")}: {sourceReadiness.blockedReasons.join(" ")}
              </span>
            ) : sourceReadiness?.executionReady === true ? (
              <span className="text-caption text-status-success">{translateNow("discovery.source.readinessReady")}</span>
            ) : null}
          </div>
        );
      },
    },
    {
      id: "last-run",
      header: "Last run",
      cell: (source) => <SourceActivityCell activity={activity.get(source.id)} formatDateTime={formatDateTime} />,
    },
    {
      id: "findings",
      header: "Findings",
      cell: (source) => <SourceFindingsCell activity={activity.get(source.id)} />,
    },
    {
      id: "updated",
      header: "Updated",
      cell: (source) => formatDateTime(source.updated_at),
    },
    {
      id: "actions",
      header: "Actions",
      cell: (source) => (
        <div className="flex flex-wrap gap-2">
          <Button
            ref={source.id === sources[0]?.id ? firstRunButtonRef : undefined}
            type="button"
            size="sm"
            onClick={() => onStart(source.id, false)}
            disabled={busy?.startsWith(`run:${source.id}`) || activity.get(source.id)?.executionReady === false}
            title={activity.get(source.id)?.executionReady === false ? activity.get(source.id)?.blockedReasons.join(" ") : undefined}
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            {translateNow("source.run.00d60e31a4")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => onStart(source.id, true)}
            disabled={busy?.startsWith(`run:${source.id}`) || activity.get(source.id)?.executionReady === false}
            title={activity.get(source.id)?.executionReady === false ? activity.get(source.id)?.blockedReasons.join(" ") : undefined}
          >
            {translateNow("source.dry.run.d5da154d9f")}
          </Button>
          {onEdit && editableSource(source) ? (
            <Button type="button" size="sm" variant="outline" onClick={() => onEdit(source)}>
              {translateNow("discovery.sourceEdit.open")}
            </Button>
          ) : null}
          {onDelete ? (
            <Button type="button" size="sm" variant="outline" onClick={() => onDelete(source)}>
              {translateNow("discovery.sources.delete")}
            </Button>
          ) : null}
        </div>
      ),
    },
  ];
  return (
    <DataGrid
      ariaLabel="Discovery sources"
      rows={sources}
      columns={columns}
      getRowId={(source) => source.id}
      showColumnChooser
      viewStorageKey="discovery-sources"
      toolbar={gridControlsToolbar}
    />
  );
}

function FindingTable({
  directory,
  sort,
  onSort,
  pending,
  findings,
  allFindings,
  sourceByID,
  filters,
  facetOptions,
  onFilterChange,
  onFiltersRestore,
  onFindingUpdated,
  onNotice,
}: {
  sort?: DataGridSort;
  onSort: (sort: DataGridSort) => void;
  pending: boolean;
  findings: DiscoveryFinding[];
  directory: ReturnType<typeof useFindingDirectory>;
  allFindings: DiscoveryFinding[];
  sourceByID: Map<string, DiscoverySource>;
  filters: FindingFilters;
  facetOptions: { owners: string[]; teams: string[]; tags: string[] };
  onFilterChange: (key: keyof FindingFilters, value: string) => void;
  onFiltersRestore: (filters: FindingFilters) => void;
  onFindingUpdated: (finding: DiscoveryFinding) => Promise<void>;
  onNotice: (notice: Notice | null) => void;
}) {
  const { t, formatDateTime } = useTranslation();
  const [, setFindingSearchParams] = useSearchParams();
  const { user } = useAuth();
  const [checked, setChecked] = useState(new Set<string>());
  const [selecting, setSelecting] = useState(false);
  const [review, setReview] = useState<DiscoveryFinding[] | null>(null);
  const canClaim = hasPermission(user, "discovery:write") && hasPermission(user, "identities:read");
  const checkedFindings = findings.filter((row) => checked.has(row.id) && canReviewClaim(row));
  useEffect(() => {
    setChecked(new Set());
    setReview(null);
  }, [filters.triage, filters.owner, filters.team, filters.tag]);

  const [selectedID, setSelectedID] = useState<string | null>(null);
  const [action, setAction] = useState<"claim" | "dismiss" | null>(null);
  const [reason, setReason] = useState("");
  const [managedIdentityID, setManagedIdentityID] = useState("");
  const [identitySearch, setIdentitySearch] = useState("");
  const { identities: identityRoster, owners: ownerRoster, byOwner: ownerByID, error: identityRosterError } = directory;
  const [showIdentityCreate, setShowIdentityCreate] = useState(false);
  const [createIdentityName, setCreateIdentityName] = useState("");
  const [createIdentityKind, setCreateIdentityKind] = useState<Identity["kind"]>("x509_certificate");
  const [createIdentityOwnerID, setCreateIdentityOwnerID] = useState("");
  const [createIdentityBusy, setCreateIdentityBusy] = useState(false);
  const [owner, setOwner] = useState("");
  const [team, setTeam] = useState("");
  const [tagText, setTagText] = useState("");
  const [actionBusy, setActionBusy] = useState(false);
  const [confirmRootRemovalID, setConfirmRootRemovalID] = useState<string | null>(null);
  const [pendingLifecycle, setPendingLifecycle] = useState<{ findingID: string; action: FindingLifecycleAction } | null>(null);
  const selected = selectedID ? (allFindings.find((finding) => finding.id === selectedID) ?? null) : null;
  // M3-L4: an AWS IAM user key's replacement picks from the tenant's AWS
  // dynamic-secret providers, read when such a finding is open.
  const [leaseProviders, setLeaseProviders] = useState<DynamicSecretConfiguredProvider[] | null>(null);
  const awsKeySelected = isAWSKeyFinding(selected);
  useEffect(() => {
    if (!awsKeySelected) return;
    let live = true;
    api
      .dynamicSecretProviders()
      .then((catalog) => {
        if (live) setLeaseProviders(catalog.configured_providers);
      })
      .catch(() => {
        if (live) setLeaseProviders([]);
      });
    return () => {
      live = false;
    };
  }, [awsKeySelected]);
  const linkedIdentity = selected?.managed_identity_id ? directory.byIdentity.get(selected.managed_identity_id) : undefined;
  const displayOwner = (item: DiscoveryFinding) =>
    resolvedFindingOwner(item, directory.linkedOwner) || (item.managed_identity_id ? t("discovery.findings.ownerUnavailable") : "-");
  const nameOf = useIdentityNames(identityRoster);
  const selectedIdentity = identityRoster.find((identity) => identity.id === managedIdentityID) ?? null;
  const normalizedIdentitySearch = identitySearch.trim().toLowerCase();
  const filteredIdentities = identityRoster.filter((identity) => {
    if (identity.id === managedIdentityID || !normalizedIdentitySearch) return true;
    const identityOwner = ownerByID.get(identity.owner_id)?.name ?? "";
    return [identity.name, identity.kind, identity.status, identityOwner].some((value) => value.toLowerCase().includes(normalizedIdentitySearch));
  });

  useEffect(() => {
    if (action !== "claim" || !selected || createIdentityOwnerID || ownerRoster.length === 0) return;
    const findingOwnerName = findingOwner(selected).trim().toLowerCase();
    const matchedOwner = ownerRoster.find((item) => item.name.trim().toLowerCase() === findingOwnerName);
    setCreateIdentityOwnerID(matchedOwner?.id ?? ownerRoster[0]?.id ?? "");
  }, [action, createIdentityOwnerID, ownerRoster, selected]);

  function populateFacetInputs(finding: DiscoveryFinding) {
    setOwner(findingOwner(finding));
    setTeam(findingTeam(finding));
    setTagText(findingTags(finding).join(", "));
  }

  function openDetail(finding: DiscoveryFinding) {
    setSelectedID(finding.id);
    setAction(null);
    setReason("");
    setManagedIdentityID(finding.managed_identity_id ?? "");
    setIdentitySearch("");
    setShowIdentityCreate(false);
    populateFacetInputs(finding);
  }

  function openAction(finding: DiscoveryFinding, nextAction: "claim" | "dismiss") {
    setSelectedID(finding.id);
    setAction(nextAction);
    setReason(finding.triage_reason ?? "");
    setManagedIdentityID(finding.managed_identity_id ?? "");
    setIdentitySearch("");
    setShowIdentityCreate(false);
    // An owner created while this page was open is offered in the dialog.
    void directory.refresh();
    setCreateIdentityName(suggestedIdentityName(finding));
    setCreateIdentityKind(identityKindForFinding(finding.kind));
    const findingOwnerName = findingOwner(finding).trim().toLowerCase();
    setCreateIdentityOwnerID(ownerRoster.find((item) => item.name.trim().toLowerCase() === findingOwnerName)?.id ?? ownerRoster[0]?.id ?? "");
    populateFacetInputs(finding);
  }

  async function createIdentityFromFinding() {
    if (!selected || !createIdentityName.trim() || !createIdentityOwnerID) return;
    setCreateIdentityBusy(true);
    onNotice(null);
    try {
      const created = await api.createIdentity({
        name: createIdentityName.trim(),
        kind: createIdentityKind,
        owner_id: createIdentityOwnerID,
        attributes: {
          discovery_finding_id: selected.id,
          discovery_ref: selected.ref,
          discovery_source_id: selected.source_id,
        },
      });
      directory.remember(created);
      setManagedIdentityID(created.id);
      setIdentitySearch("");
      setShowIdentityCreate(false);
      onNotice({ kind: "success", message: t("discovery.findings.identityCreated", { name: created.name }) });
    } catch (err) {
      onNotice(noticeForError(err, t("discovery.findings.identityCreateError")));
    } finally {
      setCreateIdentityBusy(false);
    }
  }

  async function submitAction(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected || !action) return;
    setActionBusy(true);
    onNotice(null);
    try {
      const input = {
        managed_identity_id: action === "claim" ? managedIdentityID.trim() || undefined : undefined,
        reason: reason.trim() || undefined,
        owner: owner.trim(),
        team: team.trim(),
        tags: parseFindingTagInput(tagText),
      };
      const updated =
        action === "claim"
          ? await api.claimDiscoveryFinding(selected.id, input)
          : await api.dismissDiscoveryFinding(selected.id, { reason: input.reason, owner: input.owner, team: input.team, tags: input.tags });
      await onFindingUpdated(updated);
      setSelectedID(updated.id);
      setAction(null);
      setReason("");
      setManagedIdentityID(updated.managed_identity_id ?? "");
      populateFacetInputs(updated);
    } catch (err) {
      onNotice(noticeForError(err, action === "claim" ? t("discovery.findings.claimError") : t("discovery.findings.dismissError")));
    } finally {
      setActionBusy(false);
    }
  }

  async function annotateAtProvider(finding: DiscoveryFinding) {
    setActionBusy(true);
    onNotice(null);
    try {
      const queued = await api.annotateFindingAtProvider(finding.id, {});
      onNotice({ kind: "success", message: t("discovery.findings.annotation.queued", { provider: queued.provider, request: queued.request_id }) });
    } catch (err) {
      onNotice(noticeForError(err, t("discovery.findings.annotation.error")));
    } finally {
      setActionBusy(false);
    }
  }

  async function actAtOAuthProvider(finding: DiscoveryFinding, action: OAuthProviderAction) {
    setActionBusy(true);
    onNotice(null);
    try {
      const queued =
        action === "revoke"
          ? await api.revokeOAuthGrantAtProvider(finding.id, {})
          : action === "unblock"
            ? await api.unblockOAuthAppAtProvider(finding.id, {})
            : await api.blockOAuthAppAtProvider(finding.id, {});
      onNotice({ kind: "success", message: t("discovery.findings.oauthProvider.queued", { provider: queued.provider, request: queued.request_id }) });
    } catch (err) {
      onNotice(noticeForError(err, t("discovery.findings.oauthProvider.error")));
    } finally {
      setActionBusy(false);
    }
  }

  async function replaceCloudKey(finding: DiscoveryFinding, provider: string, role: string) {
    setActionBusy(true);
    onNotice(null);
    try {
      const queued = await api.replaceCloudAccessKey(finding.id, { provider, role });
      onNotice({ kind: "success", message: t("discovery.findings.cloudKey.queued", { key: queued.access_key_id, request: queued.request_id }) });
    } catch (err) {
      onNotice(noticeForError(err, t("discovery.findings.cloudKey.error")));
    } finally {
      setActionBusy(false);
    }
  }

  async function removeDistrustedRootFromHost(finding: DiscoveryFinding, removal: DistrustedRootRemoval) {
    setActionBusy(true);
    onNotice(null);
    try {
      const receipt = await api.removeDistrustedRoot(finding.id, {
        fingerprint: removal.fingerprint,
        anchor_path: removal.anchorPath,
        reason: t("discovery.findings.removeDistrustedRootReason", { entry: removal.entry }),
      });
      setConfirmRootRemovalID(null);
      onNotice({ kind: "success", message: t("discovery.findings.removeDistrustedRootQueued", { host: removal.host || finding.ref, receipt: receipt.id }) });
    } catch (err) {
      onNotice(noticeForError(err, t("discovery.findings.removeDistrustedRootError")));
    } finally {
      setActionBusy(false);
    }
  }

  async function runFindingLifecycleAction(finding: DiscoveryFinding, nextAction: FindingLifecycleAction) {
    const identityID = findingActionIdentityID(finding);
    if (!identityID) {
      openAction(finding, "claim");
      onNotice({ kind: "error", message: t("discovery.findings.identityRequired") });
      return;
    }

    const reason = findingActionReason(finding);
    setPendingLifecycle(null);
    setActionBusy(true);
    onNotice(null);
    try {
      if (nextAction === "revoke") {
        await api.transitionIdentity(identityID, "revoked", reason);
        onNotice({ kind: "success", message: t("discovery.findings.revokeQueued", { ref: finding.ref }) });
        return;
      }

      if (nextAction === "decommission") {
        const request: NHIDecommissionRequest = {
          reason,
          revocation_reason: "keyCompromise",
          signals: [
            {
              type: "inactivity",
              identity_id: identityID,
              subject: finding.ref,
              evidence_refs: findingEvidenceRefs(finding),
            },
          ],
        };
        await api.decommissionNHI(request);
        onNotice({ kind: "success", message: t("discovery.findings.decommissionQueued", { ref: finding.ref }) });
        return;
      }

      const playbookInput: RemediationPlaybookRunRequest = {
        inventory_id: findingInventoryID(identityID),
        reason,
        target: finding.ref,
        target_identity_id: identityID,
      };
      if (nextAction === "rotate") {
        await api.runRemediationPlaybook(remediationPlaybookRotateIdentity, playbookInput);
        onNotice({ kind: "success", message: t("discovery.findings.rotateQueued", { ref: finding.ref }) });
        return;
      }

      await api.runRemediationPlaybook(remediationPlaybookRevokeIdentity, playbookInput);
      onNotice({ kind: "success", message: t("discovery.findings.remediationQueued", { ref: finding.ref }) });
    } catch (err) {
      onNotice(noticeForError(err, t("discovery.findings.actionError")));
    } finally {
      setActionBusy(false);
    }
  }

  function restoreGridView(metadata: Record<string, GridViewPrimitive>) {
    onFiltersRestore({
      triage: triageFilterFromSearchParam(gridMetadataString(metadata, "triage")),
      owner: gridMetadataString(metadata, "owner"),
      team: gridMetadataString(metadata, "team"),
      tag: gridMetadataString(metadata, "tag"),
    });
  }

  const filterControls = (
    <>
      <label className="grid gap-1 text-sm font-medium">
        {t("discovery.findings.filterStatus")}
        <select className="ui-input" value={filters.triage} onChange={(event) => onFilterChange("triage", event.target.value)}>
          {triageFilterOptions.map((option) => (
            <option key={option.value} value={option.value}>
              {t(option.labelKey)}
            </option>
          ))}
        </select>
      </label>
      <label className="grid gap-1 text-sm font-medium">
        {t("discovery.findings.filterOwner")}
        <select className="ui-input" value={filters.owner} onChange={(event) => onFilterChange("owner", event.target.value)}>
          <option value="all">{t("discovery.findings.filterOwnerAll")}</option>
          {facetOptions.owners.map((owner) => (
            <option key={owner} value={owner}>
              {owner}
            </option>
          ))}
        </select>
      </label>
      <label className="grid gap-1 text-sm font-medium">
        {t("discovery.findings.filterTeam")}
        <select className="ui-input" value={filters.team} onChange={(event) => onFilterChange("team", event.target.value)}>
          <option value="all">{t("discovery.findings.filterTeamAll")}</option>
          {facetOptions.teams.map((team) => (
            <option key={team} value={team}>
              {team}
            </option>
          ))}
        </select>
      </label>
      <label className="grid gap-1 text-sm font-medium">
        {t("discovery.findings.filterTag")}
        <select className="ui-input" value={filters.tag} onChange={(event) => onFilterChange("tag", event.target.value)}>
          <option value="all">{t("discovery.findings.filterTagAll")}</option>
          {facetOptions.tags.map((tag) => (
            <option key={tag} value={tag}>
              {tag}
            </option>
          ))}
        </select>
      </label>
    </>
  );

  const columns: Array<DataGridColumn<DiscoveryFinding>> = [
    {
      id: "reference",
      sortable: true,
      header: translateNow("source.credential.b1c42b3ce1"),
      cell: (finding) => (
        <span className="grid gap-1">
          <span className="font-medium">{finding.ref}</span>
          <span className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            {!finding.removed_at && <TriagePill status={findingTriageStatus(finding)} />}
            <span>{discoveryFindingKindLabel(t, finding.kind)}</span>
            {finding.kind === "ssh_key" && metadataString(finding.metadata, ["comment"]) ? (
              <span>{t("discovery.findings.keyCommentInList", { comment: metadataString(finding.metadata, ["comment"]) })}</span>
            ) : null}
            {certificateIdentity(finding).ca ? <span className="font-medium">{t("discovery.findings.certificateAuthority")}</span> : null}
            {certificateIdentity(finding).subject ? (
              <span>{t("discovery.findings.certificateSubject", { subject: certificateIdentity(finding).subject })}</span>
            ) : null}
            {knownDecoyName(finding) ? (
              <span className="font-medium text-muted-foreground">{t("discovery.findings.knownDecoy", { name: knownDecoyName(finding) })}</span>
            ) : null}
            {finding.removed_at ? (
              <span className="font-medium text-status-warning">
                {t(finding.kind === "x509_certificate" ? "discovery.findings.missingCertificate" : "discovery.findings.removedFromSource", {
                  date: formatDateTime(finding.removed_at),
                })}
              </span>
            ) : null}
          </span>
        </span>
      ),
    },
    {
      id: "fingerprint",
      header: t("discovery.findings.columnFingerprint"),
      className: "font-mono text-xs",
      cell: (finding) => maskFingerprint(finding.fingerprint),
      hiddenByDefault: true,
    },
    {
      id: "owner",
      header: t("discovery.findings.columnOwner"),
      cell: displayOwner,
    },
    {
      id: "team",
      header: t("discovery.findings.columnTeam"),
      cell: (finding) => findingTeam(finding) || "-",
      hiddenByDefault: true,
    },
    {
      id: "tags",
      header: t("discovery.findings.columnTags"),
      cell: (finding) => <TagList tags={findingTags(finding)} />,
      hiddenByDefault: true,
    },
    {
      id: "source",
      header: t("discovery.findings.columnSource"),
      cell: (finding) => (
        <span className="grid gap-0.5">
          <span>{sourceByID.get(finding.source_id)?.name ?? t("discovery.findings.unknownSource")}</span>
          <time className="text-xs text-muted-foreground" dateTime={finding.last_seen_at || finding.discovered_at}>
            {t("discovery.findings.lastSeenAt", { at: formatDateTime(finding.last_seen_at || finding.discovered_at) })}
          </time>
        </span>
      ),
    },
    {
      id: "risk",
      sortable: true,
      header: t("discovery.findings.columnRisk"),
      cell: (finding) => riskLabel(t, finding),
    },
  ];

  return (
    <div className="grid gap-4">
      <DataGrid
        ariaLabel={t("discovery.findings.caption")}
        selection={
          canClaim && selecting
            ? {
                selectedIds: new Set(checkedFindings.map((row) => row.id)),
                onSelectedIdsChange: setChecked,
                getRowLabel: (row) => row.ref,
                isSelectable: canReviewClaim,
              }
            : undefined
        }
        bulkSlot={
          canClaim &&
          (selecting || findings.some(canReviewClaim)) && (
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                aria-pressed={selecting}
                onClick={() => {
                  setChecked(new Set());
                  setSelecting(!selecting);
                }}
              >
                {t(selecting ? "discovery.claims.cancelSelection" : "discovery.claims.select")}
              </Button>
              {selecting && checkedFindings.length > 0 && (
                <Button type="button" variant="outline" size="sm" disabled={checkedFindings.length > 100} onClick={() => setReview(checkedFindings)}>
                  {t("discovery.claims.review")}
                </Button>
              )}
              {checkedFindings.length > 100 && <span>{t("discovery.claims.limit")}</span>}
            </div>
          )
        }
        rows={findings}
        sort={sort}
        onSort={onSort}
        columns={columns}
        getRowId={(finding) => finding.id}
        state={pending ? "loading" : findings.length === 0 ? "empty" : "ready"}
        stateTitle={pending ? t("source.loading.discovery.records.da1c8fab87") : t("discovery.findings.noMatches")}
        showColumnChooser
        viewStorageKey="discovery-findings"
        viewMetadata={{ triage: filters.triage, owner: filters.owner, team: filters.team, tag: filters.tag }}
        onViewRestore={restoreGridView}
        onRowOpen={openDetail}
        rowActionLabel={() => t("discovery.findings.review")}
        toolbar={({ columnChooser, savedViews }) => <DataGridToolbar filters={filterControls} columnChooser={columnChooser} savedViews={savedViews} />}
      />
      {canClaim && user && review && (
        <ReviewedFindingClaims
          findings={review}
          identities={identityRoster}
          principal={{ tenant_id: user.tenant_id, subject: user.subject }}
          onUpdated={onFindingUpdated}
          onClose={() => {
            setReview(null);
            setChecked(new Set());
          }}
        />
      )}

      {selected && (
        <aside className="ui-panel grid gap-4 p-comfortable" aria-labelledby="finding-detail-heading">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 id="finding-detail-heading" className="text-title font-semibold">
                {t("discovery.findings.detailHeading")}
              </h3>
              <p className="text-sm text-muted-foreground">{discoveryFindingKindLabel(t, selected.kind)}</p>
            </div>
            <Button type="button" variant="ghost" onClick={() => setSelectedID(null)}>
              {t("discovery.findings.close")}
            </Button>
          </div>

          <dl className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            <FindingDetail label={t("discovery.findings.columnReference")} value={selected.ref} />
            {selected.removed_at && (
              <FindingDetail
                label={t("discovery.findings.historical")}
                value={t(selected.kind === "x509_certificate" ? "discovery.findings.missingCertificate" : "discovery.findings.removedFromSource", {
                  date: formatDateTime(selected.removed_at),
                })}
              />
            )}
            <FindingDetail
              label={t(selected.removed_at ? "discovery.findings.previousTriage" : "discovery.findings.columnStatus")}
              value={triageStatusLabel(t, findingTriageStatus(selected))}
            />
            {linkedIdentity && <FindingDetail label={t("discovery.findings.managedIdentity")} value={linkedIdentity.name} />}
            <FindingDetail label={t("discovery.findings.columnOwner")} value={displayOwner(selected)} />
            <FindingDetail label={t("discovery.findings.columnTeam")} value={findingTeam(selected) || "-"} />
            <FindingDetail
              label={t("discovery.findings.columnSource")}
              value={sourceByID.get(selected.source_id)?.name ?? t("discovery.findings.unknownSource")}
            />
            <FindingDetail label={t("discovery.findings.triageReason")} value={selected.triage_reason || "-"} />
            <FindingDetail label={t("discovery.findings.columnRisk")} value={riskLabel(t, selected)} />
            <FindingDetail label={t("discovery.findings.firstSeen")} value={formatDateTime(selected.first_seen_at || selected.discovered_at)} />
            <FindingDetail label={t("discovery.findings.lastSeen")} value={formatDateTime(selected.last_seen_at || selected.discovered_at)} />
            {selected.seen_count != null && <FindingDetail label={t("discovery.findings.sightings")} value={String(selected.seen_count)} />}
          </dl>

          <div className="flex flex-wrap items-center gap-2">
            <Tag className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
            <TagList tags={findingTags(selected)} />
          </div>

          <OAuthGrantProviderActions finding={selected} busy={actionBusy} onAction={(action) => actAtOAuthProvider(selected, action)} />
          <CloudKeyReplacement
            finding={selected}
            providers={leaseProviders}
            busy={actionBusy}
            onReplace={(provider, role) => replaceCloudKey(selected, provider, role)}
          />
          <CloudMachineFindingParts finding={selected} />
          <GCPMachineFindingParts finding={selected} />
          <AzureMachineFindingParts finding={selected} />
          <FindingAnnotation finding={selected} busy={actionBusy} onAnnotate={() => annotateAtProvider(selected)} />
          <FindingSecretMove finding={selected} />
          <FindingHistoryResidue finding={selected} />

          {selected.kind !== "trust-store" && typeof selected.metadata?.distrust_entry === "string" && selected.metadata.distrust_entry ? (
            <Link className="text-sm text-link underline" to={moveCertificatesPath({ distrust_entry: selected.metadata.distrust_entry })}>
              {t("move.fromDistrust")}
            </Link>
          ) : null}

          {(() => {
            const removal = distrustedRootRemoval(selected);
            if (!removal) return null;
            return (
              <section aria-labelledby="distrusted-root-heading" className="rounded-control border border-destructive/40 bg-destructive/5 p-3 text-sm">
                <h3 id="distrusted-root-heading" className="font-medium">
                  {t("discovery.findings.distrustedRootHeading", { entry: removal.entry })}
                </h3>
                <p className="mt-1 text-muted-foreground">{t("discovery.findings.distrustedRootHelp")}</p>
                {confirmRootRemovalID === selected.id ? (
                  <div className="mt-3 grid gap-2">
                    <p>{t("discovery.findings.removeDistrustedRootConfirm", { path: removal.anchorPath, host: removal.host || "-" })}</p>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        size="sm"
                        variant="destructive"
                        onClick={() => void removeDistrustedRootFromHost(selected, removal)}
                        disabled={actionBusy}
                      >
                        {t("discovery.findings.removeDistrustedRootConfirmButton")}
                      </Button>
                      <Button type="button" size="sm" variant="ghost" onClick={() => setConfirmRootRemovalID(null)} disabled={actionBusy}>
                        {t("discovery.findings.removeDistrustedRootCancel")}
                      </Button>
                    </div>
                  </div>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant="destructive-outline"
                    className="mt-3"
                    onClick={() => setConfirmRootRemovalID(selected.id)}
                    disabled={actionBusy}
                  >
                    {t("discovery.findings.removeDistrustedRoot")}
                  </Button>
                )}
              </section>
            );
          })()}

          {!action && (
            <div className="flex flex-wrap items-start gap-2 border-t border-border pt-4">
              <Button type="button" size="sm" onClick={() => openAction(selected, "claim")} disabled={actionBusy || !canClaim || !canReviewClaim(selected)}>
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                {t("discovery.findings.claim")}
              </Button>
              {!selected.removed_at && (!canClaim || !canReviewClaim(selected)) && (
                <p className="text-sm text-muted-foreground">
                  {selected.triage_status === "managed"
                    ? t("discovery.findings.alreadyManaged")
                    : !canClaim
                      ? t("discovery.findings.claimPermission")
                      : t("discovery.findings.claimState")}
                </p>
              )}
              <details className="group min-w-52">
                <summary className="inline-flex min-h-9 cursor-pointer list-none items-center rounded-control border border-border bg-background px-3 text-sm font-medium marker:hidden hover:bg-muted/60">
                  {t("discovery.findings.moreActions")}
                </summary>
                {pendingLifecycle?.findingID === selected.id && findingActionIdentityID(selected) ? (
                  <div
                    role="alertdialog"
                    aria-label={t("discovery.findings.lifecycleConfirmTitle")}
                    className="mb-2 grid gap-2 rounded-control border border-destructive/40 bg-destructive/5 p-3 text-sm"
                  >
                    <p>
                      {t("discovery.findings.lifecycleConfirm", {
                        action: pendingLifecycle.action,
                        identity: findingActionIdentityID(selected),
                        ref: selected.ref,
                      })}
                    </p>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        size="sm"
                        variant="destructive"
                        onClick={() => void runFindingLifecycleAction(selected, pendingLifecycle.action)}
                        disabled={actionBusy}
                      >
                        {t("discovery.findings.lifecycleConfirmButton")}
                      </Button>
                      <Button type="button" size="sm" variant="ghost" onClick={() => setPendingLifecycle(null)} disabled={actionBusy}>
                        {t("discovery.findings.lifecycleConfirmCancel")}
                      </Button>
                    </div>
                  </div>
                ) : null}
                <div className="mt-2 flex flex-wrap gap-2 rounded-control border border-border bg-muted/20 p-3">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => setPendingLifecycle({ findingID: selected.id, action: "rotate" })}
                    disabled={actionBusy || !findingActionIdentityID(selected)}
                  >
                    <RefreshCw className="h-4 w-4" aria-hidden="true" />
                    {t("discovery.findings.rotate")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => setPendingLifecycle({ findingID: selected.id, action: "revoke" })}
                    disabled={actionBusy || !findingActionIdentityID(selected)}
                  >
                    <XCircle className="h-4 w-4" aria-hidden="true" />
                    {t("discovery.findings.revoke")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => setPendingLifecycle({ findingID: selected.id, action: "decommission" })}
                    disabled={actionBusy || !findingActionIdentityID(selected)}
                  >
                    <Activity className="h-4 w-4" aria-hidden="true" />
                    {t("discovery.findings.decommission")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => setPendingLifecycle({ findingID: selected.id, action: "remediate" })}
                    disabled={actionBusy || !findingActionIdentityID(selected)}
                  >
                    <ClipboardList className="h-4 w-4" aria-hidden="true" />
                    {t("discovery.findings.remediate")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => openAction(selected, "dismiss")}
                    disabled={actionBusy || !hasPermission(user, "discovery:write") || !canReviewClaim(selected)}
                  >
                    <XCircle className="h-4 w-4" aria-hidden="true" />
                    {t("discovery.findings.dismiss")}
                  </Button>
                </div>
              </details>
            </div>
          )}

          {observedCertificateDetails(selected).length > 0 && (
            <div className="border-t border-border pt-4">
              <h3 className="text-sm font-medium">{t("discovery.findings.observedHeading")}</h3>
              <dl className="mt-3 grid gap-3 rounded-control bg-muted/30 p-3 md:grid-cols-2 xl:grid-cols-4">
                {observedCertificateDetails(selected).map((detail) => (
                  <FindingDetail key={detail.label} label={detail.label} value={detail.value} />
                ))}
              </dl>
            </div>
          )}

          <details className="group border-t border-border pt-4">
            <summary className="cursor-pointer text-sm font-medium">{t("discovery.findings.exactEvidence")}</summary>
            <dl className="mt-3 grid gap-3 rounded-control bg-muted/30 p-3 md:grid-cols-2 xl:grid-cols-4">
              <FindingDetail label={t("discovery.findings.exactId")} value={selected.id} />
              <FindingDetail label={t("discovery.findings.exactKind")} value={selected.kind} />
              <FindingDetail label={t("discovery.findings.columnFingerprint")} value={selected.fingerprint} />
              <FindingDetail label={t("discovery.findings.managedIdentity")} value={selected.managed_identity_id || "-"} />
              <FindingDetail label={t("discovery.findings.exactSourceId")} value={selected.source_id} />
              <FindingDetail label={t("discovery.findings.exactRunId")} value={selected.run_id} />
              <FindingDetail label={t("discovery.findings.exactProvenance")} value={selected.provenance} />
              <FindingDetail label={t("discovery.findings.exactEvidenceRefs")} value={findingEvidenceRefs(selected).join(", ") || "-"} />
            </dl>
          </details>
          {selected.fingerprint ? (
            <div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() =>
                  setFindingSearchParams((current) => {
                    const next = new URLSearchParams(current);
                    next.set("tab", "findings");
                    next.delete("finding_id");
                    next.set("fingerprint", selected.fingerprint);
                    return next;
                  })
                }
              >
                {t("discovery.findings.showFingerprintFindings")}
              </Button>
            </div>
          ) : null}
          {leakedCredentialFingerprint(selected) ? (
            <div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() =>
                  setFindingSearchParams((current) => {
                    const next = new URLSearchParams(current);
                    next.set("tab", "findings");
                    next.delete("finding_id");
                    next.set("fingerprint", leakedCredentialFingerprint(selected));
                    return next;
                  })
                }
              >
                {t("discovery.findings.showStoredCredential")}
              </Button>
            </div>
          ) : null}

          {action && (
            <form className="grid gap-3 border-t border-border pt-4 md:grid-cols-2" onSubmit={submitAction}>
              {action === "claim" ? (
                <section className="grid gap-3 rounded-control border border-border bg-muted/20 p-3 md:col-span-2" aria-labelledby="finding-identity-heading">
                  <div>
                    <h3 id="finding-identity-heading" className="text-sm font-semibold">
                      {t("discovery.findings.identityStepHeading")}
                    </h3>
                    <p className="mt-1 text-xs text-muted-foreground">{t("discovery.findings.identityStepDescription")}</p>
                  </div>
                  <div className="grid gap-3 md:grid-cols-2">
                    <label className="grid gap-1 text-sm font-medium">
                      {t("discovery.findings.identitySearch")}
                      <input
                        type="search"
                        className="ui-input"
                        value={identitySearch}
                        onChange={(event) => setIdentitySearch(event.target.value)}
                        placeholder={t("discovery.findings.identitySearchPlaceholder")}
                      />
                    </label>
                    <label className="grid gap-1 text-sm font-medium">
                      {t("discovery.findings.managedIdentity")}
                      <select className="ui-input" value={managedIdentityID} onChange={(event) => setManagedIdentityID(event.target.value)} required>
                        <option value="">{t("discovery.findings.identityChoose")}</option>
                        {managedIdentityID && !selectedIdentity && <option value={managedIdentityID}>{t("discovery.findings.identityUnavailable")}</option>}
                        {filteredIdentities.map((identity) => (
                          <option key={identity.id} value={identity.id}>
                            {identityOptionLabel(t, identity, nameOf(identity.id, identity.name), ownerByID.get(identity.owner_id))}
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                  {selectedIdentity && (
                    <p className="text-sm text-muted-foreground" aria-live="polite">
                      {identitySelectionSummary(t, selectedIdentity, ownerByID.get(selectedIdentity.owner_id))}
                    </p>
                  )}
                  {identityRosterError && <p className="text-sm text-risk-critical">{t("discovery.findings.identityRosterError")}</p>}
                  <div>
                    <Button type="button" variant="outline" size="sm" onClick={() => setShowIdentityCreate((current) => !current)}>
                      <Plus className="h-4 w-4" aria-hidden="true" />
                      {t("discovery.findings.identityCreateAction")}
                    </Button>
                  </div>
                  {showIdentityCreate && (
                    <section className="grid gap-3 border-s-2 border-brand-accent/40 ps-3" aria-labelledby="finding-create-identity-heading">
                      <div>
                        <h3 id="finding-create-identity-heading" className="text-sm font-semibold">
                          {t("discovery.findings.identityCreateHeading")}
                        </h3>
                        <p className="mt-1 text-xs text-muted-foreground">{t("discovery.findings.identityCreateDescription")}</p>
                      </div>
                      <div className="grid gap-3 md:grid-cols-3">
                        <label className="grid gap-1 text-sm font-medium">
                          {t("discovery.findings.identityName")}
                          <input className="ui-input" value={createIdentityName} onChange={(event) => setCreateIdentityName(event.target.value)} required />
                        </label>
                        <label className="grid gap-1 text-sm font-medium">
                          {t("discovery.findings.identityKind")}
                          <select
                            className="ui-input"
                            value={createIdentityKind}
                            onChange={(event) => setCreateIdentityKind(event.target.value as Identity["kind"])}
                          >
                            {identityKinds.map((kind) => (
                              <option key={kind} value={kind}>
                                {identityKindLabel(t, kind)}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label className="grid gap-1 text-sm font-medium">
                          {t("discovery.findings.identityOwner")}
                          <select
                            className="ui-input"
                            value={createIdentityOwnerID}
                            onChange={(event) => setCreateIdentityOwnerID(event.target.value)}
                            required
                          >
                            <option value="">{t("discovery.findings.identityOwnerChoose")}</option>
                            {ownerRoster.map((item) => (
                              <option key={item.id} value={item.id}>
                                {item.name} — {item.kind}
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>
                      <div>
                        <Button
                          type="button"
                          size="sm"
                          onClick={() => void createIdentityFromFinding()}
                          disabled={createIdentityBusy || !createIdentityName.trim() || !createIdentityOwnerID}
                        >
                          {createIdentityBusy ? t("discovery.findings.identityCreating") : t("discovery.findings.identityCreateSubmit")}
                        </Button>
                      </div>
                    </section>
                  )}
                </section>
              ) : (
                <div className="hidden md:block" aria-hidden="true" />
              )}
              <label className="grid gap-1 text-sm font-medium">
                {t("discovery.findings.triageReason")}
                <textarea className="ui-input min-h-20" value={reason} onChange={(event) => setReason(event.target.value)} required={action === "dismiss"} />
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {t("discovery.findings.columnOwner")}
                <input className="ui-input" value={owner} onChange={(event) => setOwner(event.target.value)} />
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {t("discovery.findings.columnTeam")}
                <input className="ui-input" value={team} onChange={(event) => setTeam(event.target.value)} />
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {t("discovery.findings.columnTags")}
                <input
                  className="ui-input"
                  value={tagText}
                  onChange={(event) => setTagText(event.target.value)}
                  placeholder={translateNow("source.internet.tls.f6752ebc7d")}
                />
              </label>
              <Button type="submit" className="self-end md:justify-self-start" disabled={actionBusy || (action === "claim" && !managedIdentityID)}>
                {action === "claim" ? <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> : <XCircle className="h-4 w-4" aria-hidden="true" />}
                {action === "claim" ? t("discovery.findings.claimSubmit") : t("discovery.findings.dismissSubmit")}
              </Button>
            </form>
          )}
        </aside>
      )}
    </div>
  );
}

// inspectionFacts is what was read in a firewall's decryption rule: where, whose
// server it is and what does not fit.
function inspectionFacts(finding: DiscoveryFinding): Array<{ label: string; value: string }> {
  const [row] = inspectionFindings([{ ...finding, removed_at: undefined }]);
  return [
    {
      label: translateNow("discovery.inspection.place"),
      value: translateNow("discovery.inspection.placeValue", { firewall: row.firewall, rule: row.rule, vsys: row.vsys }),
    },
    { label: translateNow("rollout.rule.names"), value: row.names.join(", ") },
    { label: translateNow("rollout.rule.server"), value: row.servers.join(", ") || translateNow("rollout.rule.noServer") },
    { label: translateNow("rollout.rule.notes"), value: row.findings.map((f) => (f in findingWords ? translateNow(findingWords[f]) : f)).join(" ") },
  ].filter((fact) => fact.value);
}

// observedCertificateDetails surfaces what a discovery finding actually observed
// — the certificate's subject, issuer, validity window, SANs and key — from the
// finding metadata, so the evidence panel answers "what is this?" and not only
// "which fingerprint/ids". Empty for findings that carry none.
function observedCertificateDetails(finding: DiscoveryFinding): Array<{ label: string; value: string }> {
  const metadata = (finding.metadata ?? {}) as Record<string, unknown>;
  const out: Array<{ label: string; value: string }> = [];
  const push = (label: string, keys: string[]) => {
    const value = metadataString(metadata, keys);
    if (value) out.push({ label, value });
  };
  if (finding.kind.startsWith("tls_inspection_certificate")) return inspectionFacts(finding);
  push(translateNow("discovery.findings.observedSubject"), ["subject", "common_name", "cn"]);
  push(translateNow("discovery.findings.observedIssuer"), ["issuer", "issuer_cn"]);
  const notBefore = metadataString(metadata, ["not_before", "valid_from"]);
  const notAfter = metadataString(metadata, ["not_after", "valid_to", "expires_at"]);
  if (notBefore || notAfter) {
    out.push({ label: translateNow("discovery.findings.observedValidity"), value: `${notBefore || "?"} → ${notAfter || "?"}` });
  }
  // DNS and IP address names together (a CT finding keeps its IP address
  // names apart, N10-L2), each once.
  const names = [metadata["sans"], metadata["ip_addresses"]].flatMap((list) => (Array.isArray(list) ? list.map((name) => String(name)) : []));
  if (names.length > 0) {
    out.push({ label: translateNow("discovery.findings.observedSans"), value: [...new Set(names)].join(", ") });
  }
  push(translateNow("discovery.findings.observedMatched"), ["matched_domain"]);
  push(translateNow("discovery.findings.observedSerial"), ["serial", "serial_number"]);
  const keyAlg = metadataString(metadata, ["key_algorithm", "key_type"]);
  const keyBits = metadata["public_key_bits"];
  if (keyAlg || typeof keyBits === "number") {
    out.push({
      label: translateNow("discovery.findings.observedKey"),
      value: [keyAlg, typeof keyBits === "number" ? `${keyBits}-bit` : ""].filter(Boolean).join(" "),
    });
  }
  push(translateNow("discovery.findings.observedLocation"), ["location", "address", "endpoint"]);
  if (finding.kind === "ssh_key") push(translateNow("discovery.findings.keyComment"), ["comment"]);
  return out;
}

function FindingDetail({ label, value }: { label: string; value: string }) {
  return (
    <div className="grid min-w-0 gap-1">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="wrap-anywhere text-sm font-medium">{value}</dd>
    </div>
  );
}

function TriagePill({ status }: { status: FindingTriageStatus }) {
  return <StatusBadge vocabulary="discovery" value={status} />;
}

function TagList({ tags }: { tags: string[] }) {
  if (tags.length === 0) return <span className="text-muted-foreground">-</span>;
  return (
    <span className="text-xs">
      {tags.map((tag, index) => (
        <span key={tag}>
          {index > 0 && <span aria-hidden="true"> · </span>}
          {tag}
        </span>
      ))}
    </span>
  );
}

function findingTriageStatus(finding: DiscoveryFinding): FindingTriageStatus {
  return finding.triage_status ?? "unmanaged";
}

function discoveryFindingKindLabel(t: (key: MessageKey) => string, kind: string): string {
  switch (kind.toLowerCase().replaceAll("-", "_")) {
    case "certificate":
    case "tls_certificate":
    case "x509_certificate":
      return t("discovery.kind.tlsCertificate");
    case "api_key":
    case "api_token":
    case "personal_access_token":
      return t("discovery.kind.apiKey");
    case "secret":
      return t("discovery.kind.secret");
    case "ssh_certificate":
      return t("discovery.kind.sshCertificate");
    case "ssh_key":
      return t("discovery.kind.sshKey");
    case "oauth_grant":
      return t("discovery.kind.oauthGrant");
    case "service_account":
      return t("discovery.kind.serviceAccount");
    case "spiffe":
    case "spiffe_svid":
    case "workload_identity":
      return t("discovery.kind.workloadIdentity");
    case "trust_store":
      return t("discovery.kind.trustStoreRoot");
    case "tls_inspection_certificate":
      return t("discovery.kind.inspectionCertificate");
    case "tls_inspection_certificate_missing":
      return t("discovery.kind.inspectionMissing");
    case "private_key":
      return t("discovery.kind.privateKey");
    case "weak_key":
      return t("discovery.kind.weakKey");
    default:
      return t("discovery.kind.unknown");
  }
}

function identityKindForFinding(kind: string): Identity["kind"] {
  switch (kind.toLowerCase().replaceAll("-", "_")) {
    case "certificate":
    case "tls_certificate":
    case "x509_certificate":
      return "x509_certificate";
    case "ssh_certificate":
      return "ssh_certificate";
    case "ssh_key":
      return "ssh_key";
    case "secret":
      return "secret";
    case "api_key":
    case "api_token":
    case "personal_access_token":
      return "api_key";
    default:
      return "workload_identity";
  }
}

function identityKindLabel(t: (key: MessageKey) => string, kind: Identity["kind"]): string {
  switch (kind) {
    case "x509_certificate":
      return t("discovery.findings.identityKindX509");
    case "ssh_certificate":
      return t("discovery.findings.identityKindSSHCertificate");
    case "ssh_key":
      return t("discovery.findings.identityKindSSHKey");
    case "secret":
      return t("discovery.findings.identityKindSecret");
    case "api_key":
      return t("discovery.findings.identityKindAPIKey");
    case "workload_identity":
      return t("discovery.findings.identityKindWorkload");
  }
}

function identityOptionLabel(t: (key: MessageKey) => string, identity: Identity, name: string, owner?: Owner): string {
  return `${name} — ${identityKindLabel(t, identity.kind)} — ${identity.status} — ${owner?.name ?? t("discovery.findings.identityOwnerUnknown")}`;
}

function identitySelectionSummary(t: (key: MessageKey, values?: Record<string, string>) => string, identity: Identity, owner?: Owner): string {
  return t("discovery.findings.identitySelectionSummary", {
    name: identity.name,
    status: identity.status,
    kind: identityKindLabel(t, identity.kind),
    owner: owner?.name ?? t("discovery.findings.identityOwnerUnknown"),
  });
}

function triageFilterFromSearchParam(value: string | null): FindingTriageFilter {
  switch (value) {
    case "removed":
    case "unmanaged":
    case "investigating":
    case "managed":
    case "dismissed":
      return value;
    default:
      return "all";
  }
}

function triageStatusLabel(t: (key: MessageKey) => string, status: FindingTriageStatus): string {
  return t(triageStatusLabelKeys[status]);
}

// A linked finding belongs to the identity's owner. The scanner's optional
// owner tag is only a hint for unlinked findings. Keep that tag separate in edits.
function resolvedFindingOwner(finding: DiscoveryFinding, linked: ReadonlyMap<string, string>): string {
  return finding.managed_identity_id ? (linked.get(finding.managed_identity_id) ?? "") : findingOwner(finding);
}

function applyFindingFilters(findings: DiscoveryFinding[], filters: FindingFilters, linked: ReadonlyMap<string, string>): DiscoveryFinding[] {
  return findings.filter((finding) => {
    const current = finding.removed_at ? "removed" : findingTriageStatus(finding);
    if (filters.triage !== "all" && current !== filters.triage) return false;
    if (filters.owner !== "all" && resolvedFindingOwner(finding, linked) !== filters.owner) return false;
    if (filters.team !== "all" && findingTeam(finding) !== filters.team) return false;
    if (filters.tag !== "all" && !findingTags(finding).includes(filters.tag)) return false;
    return true;
  });
}

function findingFacets(findings: DiscoveryFinding[], linked: ReadonlyMap<string, string>): { owners: string[]; teams: string[]; tags: string[] } {
  const owners = new Set<string>();
  const teams = new Set<string>();
  const tags = new Set<string>();
  for (const finding of findings) {
    const owner = resolvedFindingOwner(finding, linked);
    const team = findingTeam(finding);
    if (owner) owners.add(owner);
    if (team) teams.add(team);
    for (const tag of findingTags(finding)) tags.add(tag);
  }
  return { owners: [...owners].sort(), teams: [...teams].sort(), tags: [...tags].sort() };
}

function findingOwner(finding: DiscoveryFinding): string {
  return metadataString(finding.metadata, ["owner", "owner_ref", "owner_id", "owner_email"]);
}

function findingTeam(finding: DiscoveryFinding): string {
  return metadataString(finding.metadata, ["team", "team_ref", "owner_team", "owner_group"]);
}

function findingTags(finding: DiscoveryFinding): string[] {
  const raw = finding.metadata.tags ?? finding.metadata.labels;
  if (Array.isArray(raw)) {
    return raw.map((value) => (typeof value === "string" ? value.trim() : "")).filter(Boolean);
  }
  if (raw && typeof raw === "object") {
    return Object.entries(raw).flatMap(([key, value]) => (value === true ? [key] : typeof value === "string" ? [`${key}:${value}`] : []));
  }
  return [];
}

function parseFindingTagInput(value: string): string[] {
  const tags: string[] = [];
  const seen = new Set<string>();
  for (const tag of value.split(",")) {
    const trimmed = tag.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    tags.push(trimmed);
    if (tags.length === 16) break;
  }
  return tags;
}

function metadataString(metadata: Record<string, unknown>, keys: string[]): string {
  for (const key of keys) {
    const value = metadata[key];
    if (typeof value === "string" && value.trim() !== "") return value.trim();
  }
  return "";
}

function findingActionIdentityID(finding: DiscoveryFinding): string {
  // N0297: only the server-set managed_identity_id (set by the claim route) names
  // the target. Agent- or import-supplied metadata is untrusted and never selects it.
  return finding.managed_identity_id?.trim() ?? "";
}

function findingActionReason(finding: DiscoveryFinding): string {
  return `Discovery finding ${finding.id}: ${finding.ref}`;
}

function findingEvidenceRefs(finding: DiscoveryFinding): string[] {
  return [`discovery.finding:${finding.id}`, `discovery.run:${finding.run_id}`];
}

function findingInventoryID(identityID: string): string {
  return `identity/${identityID}`;
}

// A listed source can be a built-in kind an operator cannot register, such as
// the weak key audit, so the lookup takes the served kind, not only SourceKind.
function sourceKindLabel(kind: string): string {
  if (kind === "weak_key_audit") {
    return translateNow("discovery.sourceKind.weakKeyAudit");
  }
  return sourceKindLabels[kind as SourceKind] ?? kind;
}

function formatInterval(seconds: number, unscheduled: string): string {
  if (seconds <= 0) return unscheduled;
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

function parseTargets(value: string): string[] {
  return value
    .split(/[\n,]/)
    .map((target) => target.trim())
    .filter(Boolean);
}

function buildStructuredSourceConfig(kind: StructuredSourceKind, rows: StructuredRow[], jsonImport: string): Record<string, unknown> {
  const config = structuredSourceConfigs[kind];
  const records = jsonImport.trim() ? parseStructuredJSONImport(kind, jsonImport) : structuredRowsToRecords(config, rows);
  if (kind === "nhi_cross_surface") {
    const observed = observedNHISurfaces(records);
    const missing = requiredNHISurfaces.filter((surface) => !observed.has(surface));
    if (missing.length > 0) {
      throw new Error(
        translateNow("discovery.sourceForm.nhiMissingSurfaces", {
          surfaces: missing.map((surface) => nhiSurfaceDisplayNames[surface] ?? surface).join(", "),
        }),
      );
    }
  }
  return { ...(config.fixedConfig ?? {}), [config.payloadKey]: records };
}

function observedNHISurfaces(records: unknown[]): Set<string> {
  const observed = new Set<string>();
  for (const record of records) {
    if (!record || typeof record !== "object" || Array.isArray(record)) continue;
    const raw = (record as Record<string, unknown>).surface;
    if (typeof raw !== "string") continue;
    const normalized = raw.trim().toLowerCase().replaceAll("-", "_");
    if (requiredNHISurfaces.includes(normalized)) observed.add(normalized);
  }
  return observed;
}

function parseStructuredJSONImport(kind: StructuredSourceKind, value: string): unknown[] {
  const parsed = JSON.parse(value);
  if (!Array.isArray(parsed)) throw new Error(`${sourceKindLabels[kind]} JSON import must be an array.`);
  return parsed;
}

function structuredRowsToRecords(config: StructuredSourceConfig, rows: StructuredRow[]): Array<Record<string, unknown>> {
  const records = rows.map((row) => structuredRowToRecord(config, row));
  if (records.length === 0) throw new Error(`Add at least one ${config.rowName.toLowerCase()}.`);
  return records;
}

function structuredRowToRecord(config: StructuredSourceConfig, row: StructuredRow): Record<string, unknown> {
  const record: Record<string, unknown> = {};
  for (const field of config.fields) {
    const value = row[field.key];
    if (field.inputKind === "checkbox") {
      record[field.key] = value === true;
      continue;
    }
    const text = typeof value === "string" ? value.trim() : "";
    if (!text) {
      if (field.required) throw new Error(`${field.fieldName} is required.`);
      continue;
    }
    if (field.inputKind === "list") {
      const items = splitDelimitedList(text);
      if (items.length > 0) record[field.key] = items;
      continue;
    }
    if (field.inputKind === "number") {
      const parsed = Number(text);
      if (!Number.isFinite(parsed)) throw new Error(`${field.fieldName} must be a number.`);
      record[field.key] = parsed;
      continue;
    }
    record[field.key] = text;
  }
  return record;
}

function emptyStructuredRow(config: StructuredSourceConfig): StructuredRow {
  const row: StructuredRow = {};
  for (const field of config.fields) {
    if (field.inputKind === "checkbox") {
      row[field.key] = field.defaultValue === true;
    } else if (typeof field.defaultValue === "string") {
      row[field.key] = field.defaultValue;
    } else if (field.inputKind === "select") {
      row[field.key] = field.choices?.[0]?.value ?? "";
    } else {
      row[field.key] = "";
    }
  }
  return row;
}

function rowFromTemplate(config: StructuredSourceConfig, values: Record<string, string | boolean | number | string[]>): StructuredRow {
  const row = emptyStructuredRow(config);
  for (const field of config.fields) {
    if (!Object.prototype.hasOwnProperty.call(values, field.key)) continue;
    const value = values[field.key];
    if (field.inputKind === "checkbox") row[field.key] = value === true || value === "true";
    else if (Array.isArray(value)) row[field.key] = value.join(", ");
    else row[field.key] = String(value);
  }
  return row;
}

function parseStructuredCSVRows(config: StructuredSourceConfig, text: string): StructuredRow[] {
  const rows = parseCSV(text);
  if (rows.length < 2) throw new Error("Uploaded CSV must include a header row and at least one record.");
  const headers = rows[0].map((header) => csvFieldKey(config, header));
  const parsedRows = rows
    .slice(1)
    .filter((row) => row.some((cell) => cell.trim() !== ""))
    .map((row) => {
      const structured = emptyStructuredRow(config);
      row.forEach((cell, index) => {
        const key = headers[index];
        if (!key) return;
        const field = config.fields.find((candidate) => candidate.key === key);
        if (!field) return;
        structured[key] = field.inputKind === "checkbox" ? parseBooleanCell(cell) : cell.trim();
      });
      return structured;
    });
  if (parsedRows.length === 0) throw new Error("Uploaded CSV did not contain source records.");
  return parsedRows;
}

function readFileText(file: File): Promise<string> {
  if (typeof file.text === "function") return file.text();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.addEventListener("load", () => resolve(typeof reader.result === "string" ? reader.result : ""));
    reader.addEventListener("error", () => reject(reader.error ?? new Error("csv-read-failed")));
    reader.readAsText(file);
  });
}

function parseCSV(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    const next = text[index + 1];
    if (char === '"') {
      if (quoted && next === '"') {
        cell += '"';
        index += 1;
      } else {
        quoted = !quoted;
      }
      continue;
    }
    if (char === "," && !quoted) {
      row.push(cell);
      cell = "";
      continue;
    }
    if ((char === "\n" || char === "\r") && !quoted) {
      if (char === "\r" && next === "\n") index += 1;
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
      continue;
    }
    cell += char;
  }
  row.push(cell);
  rows.push(row);
  return rows.filter((candidate) => candidate.some((value) => value.trim() !== ""));
}

function csvFieldKey(config: StructuredSourceConfig, header: string): string | null {
  const normalized = normalizeCSVHeader(header);
  const field = config.fields.find((candidate) => normalizeCSVHeader(candidate.key) === normalized || normalizeCSVHeader(candidate.fieldName) === normalized);
  return field?.key ?? null;
}

function normalizeCSVHeader(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "");
}

function parseBooleanCell(value: string): boolean {
  return /^(1|true|yes|y|on)$/i.test(value.trim());
}

function splitDelimitedList(value: string): string[] {
  return value
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function targetCount(source: DiscoverySource): string {
  const targets = source.config.targets;
  if (Array.isArray(targets)) return String(targets.length);
  const observations = source.config.observations;
  if (Array.isArray(observations)) return source.kind === "api_key" ? `${observations.length} tokens` : `${observations.length} NHI`;
  const grants = source.config.grants;
  if (Array.isArray(grants)) return `${grants.length} grants`;
  const accounts = source.config.accounts;
  if (Array.isArray(accounts)) return `${accounts.length} accounts`;
  const events = source.config.events;
  if (Array.isArray(events)) return `${events.length} events`;
  const signals = source.config.signals;
  if (Array.isArray(signals)) return `${signals.length} signals`;
  const resources = source.config.resources;
  if (Array.isArray(resources)) return `${resources.length} k8s`;
  const cidrs = source.config.cidrs;
  if (Array.isArray(cidrs)) return `${cidrs.length} cidr`;
  return "-";
}

function relayBinding(source: DiscoverySource): string {
  if (source.kind === "k8s_ingress_gateway" && typeof source.config.cluster_agent_id === "string") {
    return `${translateNow("discovery.run.controlPlane")} · ${translateNow("discovery.source.clusterAgentShort", { id: shortID(source.config.cluster_agent_id) })}`;
  }
  if (source.kind === "agent") return translateNow("discovery.run.onHost");
  if (source.kind !== "network" && source.kind !== "ssh") return translateNow("discovery.run.controlPlane");
  const segment = typeof source.config.segment === "string" ? source.config.segment : translateNow("discovery.run.unbound");
  const relay = typeof source.config.relay_agent_id === "string" ? ` · ${shortID(source.config.relay_agent_id)}` : "";
  return `${translateNow("discovery.run.relay")} · ${segment}${relay}`;
}

function renderNotice(notice: Notice) {
  if (notice.kind === "success") {
    return (
      <section role="status" className="rounded-control border border-status-success/40 bg-status-success/10 p-3 text-sm text-status-success">
        {notice.message}
      </section>
    );
  }
  if (notice.kind === "permission") return <PermissionDeniedState>{notice.message}</PermissionDeniedState>;
  return <ErrorState title={translateNow("source.discovery.unavailable.839198b6dc")}>{notice.message}</ErrorState>;
}

function noticeForError(err: unknown, fallback: string): Notice {
  if (err instanceof ApiError) {
    try {
      const problem = JSON.parse(err.body) as { detail?: string; title?: string };
      return {
        kind: err.status === 403 ? "permission" : "error",
        message: problem.detail || problem.title || fallback,
      };
    } catch {
      return { kind: err.status === 403 ? "permission" : "error", message: err.body || fallback };
    }
  }
  return { kind: "error", message: err instanceof Error ? err.message : fallback };
}

function shortID(id: string): string {
  return id.length <= 12 ? id : id.slice(0, 12);
}

function maskFingerprint(value: string): string {
  if (!value) return "-";
  if (value.length <= 16) return value;
  return `${value.slice(0, 10)}...${value.slice(-6)}`;
}

function formatDateTime(value?: string): string {
  return formatDateTimePolicy(value);
}

/** Open findings come first. Closed ones, and the roots that the hosts trust, are a choice away. */
function FindingViewSwitch({ view, onChange, roots }: { view: FindingView; onChange: (view: FindingView) => void; roots?: number }) {
  const { t, formatNumber } = useTranslation();
  const choices: { id: FindingView; label: string }[] = [
    { id: "open", label: t("discovery.view.open") },
    { id: "closed", label: t("discovery.view.closed") },
  ];
  return (
    <div className="mb-3 flex flex-wrap items-center gap-2 text-sm">
      <div role="group" aria-label={t("discovery.view.label")} className="flex gap-2">
        {choices.map((choice) => (
          <Button
            key={choice.id}
            type="button"
            size="sm"
            variant={view === choice.id ? "default" : "outline"}
            aria-pressed={view === choice.id}
            onClick={() => onChange(choice.id)}
          >
            {choice.label}
          </Button>
        ))}
      </div>
      {roots !== undefined && roots > 0 && (
        <Button type="button" size="sm" variant={view === "roots" ? "default" : "ghost"} aria-pressed={view === "roots"} onClick={() => onChange("roots")}>
          {t("discovery.view.roots", { count: formatNumber(roots) })}
        </Button>
      )}
    </div>
  );
}
