import { useIdentityNames } from "@/components/identityNames";
import { RuleChanges } from "@/components/RuleChanges";
import { diffProfileSpecs, isPlainObject } from "@/lib/profileDiff";
import { useAuth } from "@/auth/AuthProvider";
import { Select } from "@/components/ui/select";
import { hasPermission } from "@/lib/access";
import { useApiQuery } from "@/lib/query";
import { singleOperatorQueryKey } from "@/components/SingleOperatorApproval";
import { type FormEvent, type RefObject, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Eye, GitCompare, Plus, RotateCcw, X } from "lucide-react";
import { api, type Profile, type ProfileRestorePreview } from "@/lib/api";
// This page renders errors in the fallback-prefixed shape ("Could not load
// profiles: <detail>").
import { apiProblemContext as apiProblemMessage } from "@/lib/apiProblem";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { CredentialChip } from "@/components/CredentialChip";
import { Dialog } from "@/components/Dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { who } from "@/lib/people";

type ProfileSpec = Record<string, unknown>;
type BuilderMode = "guided" | "json";

interface BuilderFields {
  allowedKeyAlgorithms: string[];
  minRsaBits: number;
  minEcdsaBits: number;
  allowedEkus: string[];
  maxValidity: string;
  defaultValidity: string;
  endsOn: string;
  requiresApproval: boolean;
  publicTLS: boolean;
  upstreamExternalCA: string;
  managedCAID: string;
  defaultOwnerID: string;
  allowedProtocols: string[];
  trustEABAccounts: boolean;
  allowWildcards: boolean;
  allowedDnsSuffixes: string;
  deviceAttestationEnabled: boolean;
  deviceAttestationRootsPEM: string;
  deviceAttestationIdentifiers: string;
  deviceAttestationAlgorithms: string;
  deviceAttestationMaxAge: string;
  hostKeyAttestationRequired: boolean;
  hostKeyAttestationRootsPEM: string;
}

const keyAlgorithms = ["ECDSA", "RSA", "Ed25519", "Hybrid-ML-DSA-44-ECDSA-P256", "ML-DSA-65", "SLH-DSA-SHA2-128s"] as const;
const extendedKeyUsages = ["serverAuth", "clientAuth", "codeSigning"] as const;
const enrollmentProtocols = ["api", "acme", "est", "scep", "cmp"] as const;

const defaultBuilder: BuilderFields = {
  allowedKeyAlgorithms: ["ECDSA"],
  minRsaBits: 3072,
  minEcdsaBits: 256,
  allowedEkus: ["serverAuth"],
  maxValidity: "2160h",
  defaultValidity: "",
  endsOn: "",
  requiresApproval: false,
  publicTLS: false,
  upstreamExternalCA: "",
  managedCAID: "",
  defaultOwnerID: "",
  allowedProtocols: ["api", "acme"],
  trustEABAccounts: false,
  allowWildcards: false,
  allowedDnsSuffixes: "",
  deviceAttestationEnabled: false,
  deviceAttestationRootsPEM: "",
  deviceAttestationIdentifiers: "",
  deviceAttestationAlgorithms: "-7",
  deviceAttestationMaxAge: "5m",
  hostKeyAttestationRequired: false,
  hostKeyAttestationRootsPEM: "",
};

function textList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string" && v !== "") : [];
}

function lifetimeText(value: unknown, none: string): string {
  return typeof value === "string" && value && value !== "0s" ? value : none;
}

const platformDefaultLifetimeSeconds = 30 * 24 * 3600;

// The lifetime a request without one gets under a rule: its default, else its maximum when that
// is shorter than the installation's 30 days, else the 30 days.
function defaultLifetimeText(spec: { default_validity?: unknown; max_validity?: unknown } | undefined): string {
  const named = lifetimeText(spec?.default_validity, "");
  if (named) return named;
  const maximum = lifetimeText(spec?.max_validity, "");
  const seconds = maximum ? durationSeconds(maximum) : null;
  if (maximum && seconds !== null && seconds > 0 && seconds < platformDefaultLifetimeSeconds) {
    return translateNow("profiles.defaultLifetime.maximum", { value: maximum });
  }
  return translateNow("profiles.defaultLifetime.platform");
}

function UsedByCell({ profile }: { profile: Profile }) {
  const uses = profile.used_by ?? [];
  const identities = uses.filter((use) => use.kind === "identity").map((use) => ({ id: use.id ?? "", name: use.name ?? "" }));
  const nameOf = useIdentityNames(identities);
  if (uses.length === 0) return <>{translateNow("profiles.usedBy.none")}</>;
  const places = uses
    .filter((use) => use.kind !== "identity")
    .map((use) => {
      if (use.kind === "deployment_default") return translateNow("profiles.usedBy.deploymentDefault");
      if (use.kind === "scep_challenge_policy") return translateNow("profiles.usedBy.scepPolicy", { name: use.name ?? "" });
      return translateNow("profiles.usedBy.acmeKey", { name: use.name ?? "" });
    })
    .join("; ");
  const count = profile.identity_count ?? identities.length;
  return (
    <div className="space-y-1">
      {places && <p>{places}</p>}
      {identities.length > 0 && (
        <>
          <p>{translateNow("profiles.usedBy.identities", { count })}</p>
          <ul>
            {identities.map((identity) => (
              <li key={identity.id}>
                <Link className="text-brand-accent underline" to={`/identities?identity=${encodeURIComponent(identity.id)}`}>
                  {nameOf(identity.id, identity.name)}
                </Link>
              </li>
            ))}
          </ul>
          {count > identities.length && <p>{translateNow("profiles.usedBy.more", { count: count - identities.length })}</p>}
        </>
      )}
    </div>
  );
}

function approvalSetting(profile: Profile) {
  if (!profile.spec) return translateNow("profiles.approval.unavailable");
  return translateNow(profile.spec.requires_approval ? "profiles.approval.required" : "profiles.approval.standard");
}

export function Profiles() {
  const { t, formatDate } = useTranslation();
  const [items, setItems] = useState<Profile[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<{ name: string; id: string } | null>(null);
  const { user } = useAuth();
  const canWrite = hasPermission(user, "profiles:write");
  const [draft, setDraft] = useState<Profile | "new" | null>(null);
  const showForm = canWrite && draft !== null;
  const { teams, allowed: canReadOwners } = useOwnerTeams();
  const singleOperator = useApiQuery(singleOperatorQueryKey, () => api.singleOperator(), { retry: false });
  const reviewKey = !singleOperator.data
    ? "profiles.description.review"
    : singleOperator.data.enabled
      ? "profiles.description.singleOperator"
      : "profiles.description.secondOperator";
  const [selected, setSelected] = useState<Profile | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setItems(await api.profiles());
      setError(null);
    } catch (err) {
      setError(apiProblemMessage(err, "Could not load profiles"));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const profileGroups = useMemo(() => {
    const groups = new Map<string, Profile[]>();
    for (const item of items ?? []) {
      const versions = groups.get(item.name) ?? [];
      versions.push(item);
      groups.set(item.name, versions);
    }
    return Array.from(groups.entries())
      .map(([name, versions]) => ({
        name,
        versions: versions.slice().sort((a, b) => a.version - b.version),
        active: versions.find((p) => p.active) ?? versions.slice().sort((a, b) => b.version - a.version)[0],
      }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [items]);

  async function loadVersion(profile: Profile) {
    setDetailLoading(true);
    setDetailError(null);
    try {
      setSelected(await api.getProfileVersion(profile.name, profile.version));
    } catch (err) {
      setDetailError(apiProblemMessage(err, "Could not load profile version"));
    } finally {
      setDetailLoading(false);
    }
  }

  const profileColumns: DataGridColumn<(typeof profileGroups)[number]>[] = [
    { id: "name", header: "Rule", className: "font-medium", cell: (group) => group.name },
    {
      id: "versions",
      header: "Versions",
      cell: (group) => (
        <div className="flex flex-wrap gap-2">
          {group.versions.map((p) => (
            <Button
              key={`${p.name}:${p.version}`}
              type="button"
              variant={p.active ? "default" : "outline"}
              size="sm"
              aria-label={translateNow("source.view.value1.version.value2.bcb23df652", { value1: p.name, value2: p.version })}
              onClick={() => void loadVersion(p)}
            >
              <Eye className="h-3.5 w-3.5" aria-hidden="true" />v{p.version}
              {p.active ? " " + translateNow("source.active.9687961165") : ""}
            </Button>
          ))}
        </div>
      ),
    },
    { id: "active", header: "Active version", cell: (group) => `v${group.active.version}` },
    {
      id: "default-lifetime",
      header: t("profiles.defaultLifetime.label"),
      cell: (group) => defaultLifetimeText(group.active.spec),
    },
    {
      id: "max-lifetime",
      header: t("profiles.edit.lifetime"),
      cell: (group) => lifetimeText(group.active.spec?.max_validity, translateNow("profiles.maxLifetime.none")),
    },
    {
      id: "protocols",
      header: t("profiles.protocols.column"),
      cell: (group) => {
        const protocols = textList(group.active.spec?.allowed_protocols);
        return protocols.length ? protocols.join(", ") : t("profiles.protocols.any");
      },
    },
    {
      id: "issuing-ca",
      header: t("profiles.issuingCA.column"),
      cell: (group) => group.active.issuing_ca || t("profiles.issuingCA.default"),
    },
    {
      id: "names",
      header: t("profiles.names.column"),
      cell: (group) => {
        const suffixes = textList(group.active.spec?.allowed_dns_suffixes);
        return suffixes.length ? suffixes.join(", ") : t("profiles.names.any");
      },
    },
    {
      id: "ends",
      header: t("profiles.ends.column"),
      cell: (group) => {
        const end = group.active.ends_at;
        if (!end) return t("profiles.ends.none");
        return t(group.active.ended ? "profiles.ends.ended" : "profiles.ends.on", { date: formatDate(end) });
      },
    },
    { id: "used-by", header: t("profiles.usedBy.column"), cell: (group) => <UsedByCell profile={group.active} /> },
    { id: "approval", header: t("profiles.approval.column"), cell: (group) => approvalSetting(group.active) },
    {
      id: "device-attestation",
      header: translateNow("profiles.deviceAttestation.column"),
      cell: (group) =>
        deviceAttestationEnabled(group.active.spec)
          ? translateNow("profiles.deviceAttestation.status.enabled")
          : translateNow("profiles.deviceAttestation.status.disabled"),
    },
    {
      id: "host-key-attestation",
      header: translateNow("profiles.hostKeyAttestation.column"),
      cell: (group) =>
        hostKeyAttestationRequired(group.active.spec)
          ? translateNow("profiles.hostKeyAttestation.status.required")
          : translateNow("profiles.hostKeyAttestation.status.none"),
    },
    {
      id: "default-owner",
      header: t("profiles.defaultOwner.column"),
      cell: (group) => {
        const ownerID = group.active.spec?.default_owner_id;
        if (typeof ownerID !== "string" || !ownerID) return "-";
        return teams.find((team) => team.id === ownerID)?.name ?? (canReadOwners ? t("profiles.defaultOwner.unavailable") : ownerID);
      },
    },
    { id: "createdby", header: "Created by", cell: (group) => who(group.active.created_by, group.active.created_by_person) ?? "-" },
  ];

  return (
    <section aria-labelledby="profiles-heading" className="grid min-w-0 grid-cols-1 gap-6">
      <PageHeader
        titleId="profiles-heading"
        title={t("nav.item.profiles")}
        description={t(reviewKey)}
        technicalDetails="Exact evidence includes the versioned JSON spec, allowed algorithms and minimum strengths, extended key usages, maximum validity, enrollment protocols, DNS suffix constraints, device attestation, policy binding, author, and event history."
        actions={
          <div className="grid justify-items-start gap-1">
            <Button
              type="button"
              disabled={!canWrite}
              aria-describedby={!canWrite ? "profile-write-hint" : undefined}
              onClick={() => setDraft(showForm ? null : "new")}
            >
              {showForm ? <X className="h-4 w-4" aria-hidden="true" /> : <Plus className="h-4 w-4" aria-hidden="true" />}
              {showForm ? t("profiles.action.closeForm") : t("profiles.action.createRule")}
            </Button>
            {!canWrite && (
              <span className="max-w-64 text-caption text-muted-foreground" id="profile-write-hint">
                {t("profiles.edit.permission")}
              </span>
            )}
          </div>
        }
      />

      {pending && (
        <div role="status" aria-label={t("profiles.approval.submission")} className="ui-panel grid gap-2 p-comfortable text-sm">
          <p className="wrap-break-word">{t("profiles.approval.receipt", pending)}</p>
          <Link to="/approvals" className="w-fit font-medium text-brand-accent underline">
            {t("nav.item.approvals")}
          </Link>
        </div>
      )}
      {showForm && (
        <ProfileForm
          base={draft === "new" ? null : draft}
          onDone={(name, id) => {
            setPending(id ? { name, id } : null);
            setDraft(null);
            void load();
          }}
        />
      )}

      {error && <ErrorState title={translateNow("source.profile.list.unavailable.3759c2905e")}>{error}</ErrorState>}

      {!items && <LoadingState>{translateNow("source.loading.profiles.12a7541833")}</LoadingState>}

      {items && items.length === 0 && !showForm && (
        <EmptyState title={translateNow("source.no.profiles.yet.bd4729eb8f")}>
          {translateNow("source.create.a.certificate.profile.before.issuin.cdb32f2c2e")}
        </EmptyState>
      )}

      {items && items.length > 0 && (
        <DataGrid ariaLabel="Certificate rule versions" rows={profileGroups} columns={profileColumns} getRowId={(group) => group.name} state="ready" />
      )}

      {detailLoading && <LoadingState>{translateNow("source.loading.profile.version.dc6b63b7c9")}</LoadingState>}
      {detailError && <ErrorState title={translateNow("source.profile.version.unavailable.ec6a0646c4")}>{detailError}</ErrorState>}
      {selected && (
        <ProfileVersionDetail
          profile={selected}
          onEdit={canWrite && !showForm ? setDraft : undefined}
          listedProfiles={items ?? []}
          onRecovered={(restored) => {
            setSelected(restored);
            void load();
          }}
        />
      )}
    </section>
  );
}

function ProfileForm({ base, onDone }: { base: Profile | null; onDone: (name: string, approvalID?: string) => void }) {
  const [name, setName] = useState(base?.name ?? "");
  const [mode, setMode] = useState<BuilderMode>(base ? "json" : "guided");
  const [fields, setFields] = useState<BuilderFields>(defaultBuilder);
  // Start from the full stored rule. Guided defaults could silently replace
  // issuer, attestation or protocol restrictions they cannot represent.
  const [specText, setSpecText] = useState(() => formatSpec(base?.spec ?? buildProfileSpec(defaultBuilder)));
  const lifetimeRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (base) lifetimeRef.current?.focus();
  }, [base]);
  let edited: ProfileSpec | null = null;
  if (base) {
    try {
      edited = parseSpecText(specText);
    } catch {
      /* Keep invalid text visible while the author types. */
    }
  }
  const changes = base && edited ? diffProfileSpecs(base.spec, edited) : [];

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const builderSpec = buildProfileSpec(fields);

  function switchMode(next: BuilderMode) {
    if (next === mode) return;
    if (next === "json") {
      setSpecText(formatSpec(builderSpec));
    } else {
      // Never silently drop a policy field entered in the JSON editor.
      try {
        const { requires_approval: required, allow_wildcards: wildcards, default_owner_id: ownerID, ends_at: endsAt, ...rest } = parseSpecText(specText);
        const previous = buildProfileSpec({ ...fields, requiresApproval: false, allowWildcards: false, defaultOwnerID: "", endsOn: "" });
        const endsOn = typeof endsAt === "string" ? endsAt.slice(0, 10) : "";
        if (
          (endsAt !== undefined && endsAt !== endOfRule(endsOn)) ||
          (required !== undefined && typeof required !== "boolean") ||
          (wildcards !== undefined && typeof wildcards !== "boolean") ||
          (ownerID !== undefined && typeof ownerID !== "string") ||
          (wildcards === true && !fields.allowedProtocols.includes("acme")) ||
          formatSpec(rest) !== formatSpec(previous)
        ) {
          setError(translateNow("profiles.approval.preserve"));
          return;
        }
        setFields({
          ...fields,
          requiresApproval: required === true,
          endsOn,
          allowWildcards: wildcards === true,
          defaultOwnerID: typeof ownerID === "string" ? ownerID : "",
        });
      } catch {
        setError(translateNow("profiles.approval.preserve"));
        return;
      }
    }
    setMode(next);
    setError(null);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const profileName = base?.name ?? name.trim();
    if (!profileName) {
      setError("Rule name is required.");
      return;
    }
    const validation = mode === "guided" ? validateBuilder(fields) : null;
    if (validation) {
      setError(validation);
      return;
    }
    let spec: ProfileSpec;
    try {
      spec = mode === "guided" ? builderSpec : parseSpecText(specText);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      return;
    }

    setBusy(true);
    try {
      const result = await api.createProfile({ name: profileName, spec, ...(base ? { expected_active_version: base.version } : {}) });
      onDone(profileName, "approval_id" in result ? result.approval_id : undefined);
    } catch (err) {
      setError(apiProblemMessage(err, base ? translateNow("profiles.edit.failed") : "Could not create rule"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-4 border-y border-border py-4">
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(18rem,0.7fr)]">
        <div className="space-y-4">
          <div className="space-y-1">
            <label htmlFor="profile-name" className="block text-sm font-medium">
              {translateNow("source.profile.name.d3663280e1")}
            </label>
            <input
              id="profile-name"
              readOnly={Boolean(base)}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
              placeholder={translateNow("source.web.server.e4d165cf07")}
              required
            />
          </div>

          {base ? (
            <div className="space-y-2">
              <p className="text-sm">{translateNow("profiles.edit.basis", { version: base.version })}</p>
              <label className="block text-sm font-medium" htmlFor="edit-rule-lifetime">
                {translateNow("profiles.edit.lifetime")}
              </label>
              <Input
                id="edit-rule-lifetime"
                ref={lifetimeRef}
                aria-describedby="edit-rule-lifetime-hint"
                value={typeof edited?.max_validity === "string" ? edited.max_validity : ""}
                disabled={!edited}
                onChange={(e) => {
                  if (edited) setSpecText(formatSpec({ ...edited, max_validity: e.target.value }));
                }}
              />
              <p id="edit-rule-lifetime-hint" className="text-sm text-muted-foreground">
                {translateNow("profiles.edit.hint")}
              </p>
              <label className="block text-sm font-medium" htmlFor="edit-rule-default-lifetime">
                {translateNow("profiles.edit.defaultLifetime")}
              </label>
              <Input
                id="edit-rule-default-lifetime"
                aria-describedby="edit-rule-default-lifetime-hint"
                value={typeof edited?.default_validity === "string" ? edited.default_validity : ""}
                disabled={!edited}
                onChange={(e) => {
                  if (!edited) return;
                  const next: Record<string, unknown> = { ...edited, default_validity: e.target.value };
                  if (!e.target.value.trim()) delete next.default_validity;
                  setSpecText(formatSpec(next));
                }}
              />
              <p id="edit-rule-default-lifetime-hint" className="text-sm text-muted-foreground">
                {translateNow("profiles.defaultLifetime.hint")}
              </p>
              <RuleEndField
                day={typeof edited?.ends_at === "string" ? edited.ends_at.slice(0, 10) : ""}
                onChange={(day) => {
                  if (!edited) return;
                  const next: Record<string, unknown> = { ...edited, ends_at: endOfRule(day) };
                  if (!day) delete next.ends_at;
                  setSpecText(formatSpec(next));
                }}
              />
            </div>
          ) : (
            <div className="flex flex-wrap gap-2" role="group" aria-label={translateNow("source.profile.authoring.mode.4bba88d160")}>
              <Button type="button" variant={mode === "guided" ? "default" : "outline"} size="sm" onClick={() => switchMode("guided")}>
                {translateNow("source.guided.builder.16111a6ae3")}
              </Button>
              <Button type="button" variant={mode === "json" ? "default" : "outline"} size="sm" onClick={() => switchMode("json")}>
                {translateNow("source.json.editor.b58c887f78")}
              </Button>
            </div>
          )}

          {mode === "guided" ? (
            <GuidedFields fields={fields} onChange={setFields} />
          ) : (
            <div className="space-y-1">
              <label htmlFor="profile-spec" className="block text-sm font-medium">
                {translateNow("source.json.spec.d53195334c")}
              </label>
              <textarea
                id="profile-spec"
                value={specText}
                onChange={(e) => setSpecText(e.target.value)}
                className="min-h-64 w-full rounded-md border border-border bg-background px-3 py-2 font-mono text-sm"
                required
              />
            </div>
          )}
        </div>

        <section aria-labelledby="profile-preview-heading" className="border-y border-border py-3">
          <h2 id="profile-preview-heading" className="text-sm font-semibold">
            {translateNow("source.spec.preview.73cee36c4b")}
          </h2>
          <p className="mt-1 text-xs text-muted-foreground">{translateNow("source.this.json.is.sent.to.the.profile.workflow.37a80f1c5b")}</p>
          {base && (
            <div className="my-3 text-sm">
              {!edited ? (
                <p role="alert">{translateNow("profiles.edit.invalid")}</p>
              ) : changes.length === 0 ? (
                <p>{translateNow("profiles.edit.unchanged")}</p>
              ) : (
                <RuleChanges rows={changes} />
              )}
            </div>
          )}
          <pre data-testid="profile-spec-preview" className="mt-3 max-h-96 overflow-auto rounded-md bg-muted p-3 text-xs">
            {mode === "guided" ? formatSpec(builderSpec) : specText}
          </pre>
        </section>
      </div>

      {error && <ErrorState title={translateNow("source.profile.rejected.e9c8593d8e")}>{error}</ErrorState>}
      <Button type="submit" disabled={busy || Boolean(base && !changes.length)}>
        {base ? translateNow("profiles.edit.submit") : translateNow("source.create.profile.61d30d997d")}
      </Button>
    </form>
  );
}

// The teams of this tenant that a rule may name as owner of what it issues.
function useOwnerTeams() {
  const { user } = useAuth();
  const allowed = hasPermission(user, "owners:read");
  const tenant = user?.tenant_id ?? "";
  const owners = useApiQuery(["profile-owner-teams", tenant, user?.subject], ({ signal }) => api.owners({ signal }), {
    enabled: allowed && Boolean(tenant),
    retry: false,
  });
  return { allowed, loading: owners.loading, failed: Boolean(owners.error), teams: (owners.data ?? []).filter((owner) => owner.kind === "team") };
}

function DefaultOwnerField({ fields, onChange }: { fields: BuilderFields; onChange: (fields: BuilderFields) => void }) {
  const { allowed, loading, failed, teams } = useOwnerTeams();
  let help = translateNow("profiles.defaultOwner.hint");
  if (!allowed) help = translateNow("profiles.defaultOwner.permission");
  else if (failed) help = translateNow("profiles.defaultOwner.error");
  else if (!loading && !teams.length && !fields.defaultOwnerID) help = translateNow("profiles.defaultOwner.empty");
  return (
    <div className="space-y-1 text-sm">
      <label className="space-y-1 font-medium">
        <span>{translateNow("profiles.defaultOwner.label")}</span>
        <Select
          value={fields.defaultOwnerID}
          disabled={!allowed || (!teams.length && !fields.defaultOwnerID)}
          aria-describedby="default-owner-help"
          onChange={(event) => onChange({ ...fields, defaultOwnerID: event.target.value })}
        >
          <option value="">{translateNow("profiles.defaultOwner.none")}</option>
          {fields.defaultOwnerID && !teams.some((team) => team.id === fields.defaultOwnerID) && (
            <option disabled value={fields.defaultOwnerID}>
              {translateNow("profiles.defaultOwner.unavailable")}
            </option>
          )}
          {teams.map((team) => (
            <option value={team.id} key={team.id}>
              {team.name}
            </option>
          ))}
        </Select>
      </label>
      <p id="default-owner-help" className="text-xs text-muted-foreground">
        {help}
      </p>
    </div>
  );
}

// A choice here binds the enrollment method to a particular private CA.
// Only fetch this tenant's authorities when the operator can select one.
function PrivateIssuerField({ fields, onChange }: { fields: BuilderFields; onChange: (fields: BuilderFields) => void }) {
  const { user } = useAuth();
  const allowed = hasPermission(user, "issuers:read") && hasPermission(user, "issuers:write");
  const tenant = user?.tenant_id ?? "";
  const issuers = useApiQuery(
    ["profile-private-cas", tenant, user?.subject],
    async ({ signal }) => {
      const { items } = await api.caAuthorities({ signal, headers: { "X-Tenant-ID": tenant } });
      const now = Date.now();
      return items.filter(
        (item) => item.tenant_id === tenant && item.status === "active" && item.signer_handle && item.not_after && Date.parse(item.not_after) > now,
      );
    },
    { enabled: allowed && Boolean(tenant), retry: false },
  );
  const choices = !allowed || issuers.error ? [] : (issuers.data ?? []);
  const disabled = Boolean(fields.upstreamExternalCA.trim()) || fields.publicTLS;
  let help = translateNow("profiles.privateIssuer.hint");
  if (!allowed) help = translateNow("profiles.privateIssuer.permission");
  else if (disabled) help = translateNow("profiles.privateIssuer.conflict");
  else if (issuers.error) help = translateNow("profiles.privateIssuer.error");
  else if (issuers.loading) help = translateNow("profiles.privateIssuer.loading");
  else if (!choices.length) help = translateNow("profiles.privateIssuer.empty");
  return (
    <div className="space-y-1 text-sm">
      <label className="space-y-1 font-medium">
        <span>{translateNow("profiles.privateIssuer.label")}</span>
        <Select
          value={fields.managedCAID}
          disabled={!allowed || disabled || (!choices.length && !fields.managedCAID)}
          aria-describedby="private-ca-help"
          onChange={(event) => {
            const managedCAID = event.target.value;
            onChange({
              ...fields,
              managedCAID,
              allowedProtocols: managedCAID ? fields.allowedProtocols.filter((value) => value !== "api") : fields.allowedProtocols,
            });
          }}
        >
          <option value="">{translateNow("profiles.privateIssuer.none")}</option>
          {fields.managedCAID && !choices.some((item) => item.id === fields.managedCAID) && (
            <option disabled value={fields.managedCAID}>
              {translateNow("profiles.privateIssuer.unavailable")}
            </option>
          )}
          {choices.map((item) => (
            <option value={item.id} key={item.id}>
              {item.common_name} · {item.id}
            </option>
          ))}
        </Select>
      </label>
      <p id="private-ca-help" className="text-xs text-muted-foreground">
        {help}
      </p>
    </div>
  );
}

function GuidedFields({ fields, onChange }: { fields: BuilderFields; onChange: (fields: BuilderFields) => void }) {
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <CheckboxSet
        legend="Allowed key algorithms"
        values={keyAlgorithms}
        selected={fields.allowedKeyAlgorithms}
        onToggle={(value) => onChange({ ...fields, allowedKeyAlgorithms: toggleValue(fields.allowedKeyAlgorithms, value) })}
      />
      <CheckboxSet
        legend="Allowed EKUs"
        values={extendedKeyUsages}
        selected={fields.allowedEkus}
        onToggle={(value) => onChange({ ...fields, allowedEkus: toggleValue(fields.allowedEkus, value) })}
      />
      <label className="space-y-1 text-sm font-medium">
        <span>{translateNow("source.minimum.rsa.bits.746e102467")}</span>
        <input
          type="number"
          min={0}
          step={256}
          value={fields.minRsaBits}
          onChange={(e) => onChange({ ...fields, minRsaBits: Number(e.target.value || 0) })}
          className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
        />
      </label>
      <label className="space-y-1 text-sm font-medium">
        <span>{translateNow("source.minimum.ecdsa.bits.12eb67ca2f")}</span>
        <input
          type="number"
          min={0}
          step={1}
          value={fields.minEcdsaBits}
          onChange={(e) => onChange({ ...fields, minEcdsaBits: Number(e.target.value || 0) })}
          className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
        />
      </label>
      <label className="space-y-1 text-sm font-medium">
        <span>{translateNow("source.maximum.validity.e745f2ab18")}</span>
        <input
          value={fields.maxValidity}
          onChange={(e) => onChange({ ...fields, maxValidity: e.target.value })}
          placeholder={translateNow("source.2160h.87eea7a9f3")}
          className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
        />
      </label>
      <label className="space-y-1 text-sm font-medium">
        <span>{translateNow("profiles.defaultLifetime.label")}</span>
        <input
          value={fields.defaultValidity}
          aria-describedby="rule-default-lifetime-hint"
          onChange={(e) => onChange({ ...fields, defaultValidity: e.target.value })}
          placeholder={translateNow("profiles.defaultLifetime.example")}
          className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
        />
        <span id="rule-default-lifetime-hint" className="block text-xs font-normal text-muted-foreground">
          {translateNow("profiles.defaultLifetime.hint")}
        </span>
      </label>
      <RuleEndField day={fields.endsOn} onChange={(endsOn) => onChange({ ...fields, endsOn })} />
      <div className="space-y-1 text-sm md:col-span-2">
        <label className="inline-flex items-center gap-2 font-medium">
          <Checkbox
            aria-describedby="rule-approval-hint"
            checked={fields.requiresApproval}
            onChange={(event) => onChange({ ...fields, requiresApproval: event.target.checked })}
          />
          {translateNow("profiles.approval.checkbox")}
        </label>
        <p id="rule-approval-hint" className="text-xs text-muted-foreground">
          {translateNow("profiles.approval.hint")}
        </p>
      </div>
      <div className="space-y-1 text-sm md:col-span-2">
        <label className="inline-flex items-center gap-2 font-medium">
          <Checkbox
            disabled={Boolean(fields.managedCAID)}
            checked={fields.publicTLS}
            onChange={(event) => onChange({ ...fields, publicTLS: event.target.checked })}
          />
          {translateNow("profiles.publicTLS.label")}
        </label>
        <p className="text-xs text-muted-foreground">{translateNow("profiles.publicTLS.hint")}</p>
      </div>
      <PrivateIssuerField fields={fields} onChange={onChange} />
      <DefaultOwnerField fields={fields} onChange={onChange} />
      <div className="space-y-1 text-sm">
        <label className="space-y-1 font-medium">
          <span>{translateNow("profiles.upstreamExternalCA.label")}</span>
          <input
            disabled={Boolean(fields.managedCAID)}
            value={fields.upstreamExternalCA}
            onChange={(e) => onChange({ ...fields, upstreamExternalCA: e.target.value })}
            placeholder={translateNow("profiles.upstreamExternalCA.placeholder")}
            className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
          />
        </label>
        <p className="text-xs text-muted-foreground">{translateNow("profiles.upstreamExternalCA.hint")}</p>
      </div>
      <label className="space-y-1 text-sm font-medium">
        <span>{translateNow("source.allowed.dns.suffixes.c2747c3707")}</span>
        <input
          value={fields.allowedDnsSuffixes}
          onChange={(e) => onChange({ ...fields, allowedDnsSuffixes: e.target.value })}
          placeholder={translateNow("source.example.com.internal.example.501943e23c")}
          className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
        />
      </label>
      <div className="md:col-span-2">
        <CheckboxSet
          legend="Allowed enrollment protocols"
          values={fields.managedCAID ? enrollmentProtocols.filter((value) => value !== "api") : enrollmentProtocols}
          selected={fields.allowedProtocols}
          onToggle={(value) => {
            const allowedProtocols = toggleValue(fields.allowedProtocols, value);
            onChange({ ...fields, allowedProtocols, allowWildcards: allowedProtocols.includes("acme") && fields.allowWildcards });
          }}
        />
      </div>
      {fields.allowedProtocols.includes("acme") && (
        <div className="grid gap-2 md:col-span-2">
          <label className="inline-flex items-center gap-2 text-sm">
            <Checkbox
              checked={fields.trustEABAccounts}
              aria-describedby="profile-wildcards-help"
              onChange={(event) => onChange({ ...fields, trustEABAccounts: event.target.checked })}
            />
            {translateNow("profiles.acmeAuthMode.internal")}
          </label>
          <label className="inline-flex items-center gap-2 text-sm">
            <Checkbox
              checked={fields.allowWildcards}
              aria-describedby="profile-wildcards-help"
              onChange={(event) => onChange({ ...fields, allowWildcards: event.target.checked })}
            />
            {translateNow("profiles.wildcards.enable")}
          </label>
          <p id="profile-wildcards-help" className="text-xs text-muted-foreground">
            {translateNow("profiles.wildcards.help")}
          </p>
        </div>
      )}
      <fieldset className="space-y-3 border-y border-border py-3 md:col-span-2">
        <legend className="text-sm font-medium">{translateNow("profiles.deviceAttestation.legend")}</legend>
        <label htmlFor="profile-device-attestation-enabled" className="inline-flex items-center gap-2 text-sm">
          <Checkbox
            id="profile-device-attestation-enabled"
            checked={fields.deviceAttestationEnabled}
            onChange={(e) => onChange({ ...fields, deviceAttestationEnabled: e.target.checked })}
          />
          <span>{translateNow("profiles.deviceAttestation.enable")}</span>
        </label>
        <p className="text-xs text-muted-foreground">{translateNow("profiles.deviceAttestation.help")}</p>
        {fields.deviceAttestationEnabled && (
          <div className="grid gap-3 md:grid-cols-2">
            <Field label={translateNow("profiles.deviceAttestation.roots")} className="md:col-span-2">
              {(control) => (
                <Textarea
                  {...control}
                  value={fields.deviceAttestationRootsPEM}
                  onChange={(e) => onChange({ ...fields, deviceAttestationRootsPEM: e.target.value })}
                  className="min-h-32 font-mono text-xs"
                />
              )}
            </Field>
            <Field label={translateNow("profiles.deviceAttestation.identifiers")}>
              {(control) => (
                <Input
                  {...control}
                  value={fields.deviceAttestationIdentifiers}
                  placeholder={translateNow("profiles.attestation.identifiersPlaceholder")}
                  onChange={(e) => onChange({ ...fields, deviceAttestationIdentifiers: e.target.value })}
                />
              )}
            </Field>
            <Field label={translateNow("profiles.deviceAttestation.algorithms")}>
              {(control) => (
                <Input
                  {...control}
                  value={fields.deviceAttestationAlgorithms}
                  onChange={(e) => onChange({ ...fields, deviceAttestationAlgorithms: e.target.value })}
                />
              )}
            </Field>
            <Field label={translateNow("profiles.deviceAttestation.maxAge")}>
              {(control) => (
                <Input {...control} value={fields.deviceAttestationMaxAge} onChange={(e) => onChange({ ...fields, deviceAttestationMaxAge: e.target.value })} />
              )}
            </Field>
          </div>
        )}
      </fieldset>
      <fieldset className="space-y-3 border-b border-border pb-3 md:col-span-2">
        <legend className="text-sm font-medium">{translateNow("profiles.hostKeyAttestation.legend")}</legend>
        <label htmlFor="profile-host-key-attestation-required" className="inline-flex items-center gap-2 text-sm">
          <Checkbox
            id="profile-host-key-attestation-required"
            checked={fields.hostKeyAttestationRequired}
            onChange={(e) => onChange({ ...fields, hostKeyAttestationRequired: e.target.checked })}
          />
          <span>{translateNow("profiles.hostKeyAttestation.require")}</span>
        </label>
        <p className="text-xs text-muted-foreground">{translateNow("profiles.hostKeyAttestation.help")}</p>
        {fields.hostKeyAttestationRequired && (
          <Field label={translateNow("profiles.hostKeyAttestation.roots")}>
            {(control) => (
              <Textarea
                {...control}
                value={fields.hostKeyAttestationRootsPEM}
                onChange={(e) => onChange({ ...fields, hostKeyAttestationRootsPEM: e.target.value })}
                className="min-h-32 font-mono text-xs"
              />
            )}
          </Field>
        )}
      </fieldset>
    </div>
  );
}

function CheckboxSet({
  legend,
  values,
  selected,
  onToggle,
}: {
  legend: string;
  values: readonly string[];
  selected: string[];
  onToggle: (value: string) => void;
}) {
  return (
    <fieldset className="space-y-2">
      <legend className="text-sm font-medium">{legend}</legend>
      <div className="flex flex-wrap gap-3">
        {values.map((value) => (
          <label key={value} className="inline-flex items-center gap-2 text-sm">
            <input type="checkbox" checked={selected.includes(value)} onChange={() => onToggle(value)} className="h-4 w-4 rounded-sm border-border" />
            <span>{value}</span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function ProfileVersionDetail({
  profile,
  listedProfiles,
  onEdit,
  onRecovered,
}: {
  profile: Profile;
  listedProfiles: Profile[];
  onEdit?: (profile: Profile) => void;
  onRecovered: (profile: Profile) => void;
}) {
  const { user } = useAuth();
  const canRecover = hasPermission(user, "profiles:write");
  const [compareVersion, setCompareVersion] = useState(defaultCompareVersion(profile, listedProfiles));
  const [compare, setCompare] = useState<Profile | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [restoreReason, setRestoreReason] = useState("");
  const [restorePreview, setRestorePreview] = useState<ProfileRestorePreview | null>(null);
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [restoreNotice, setRestoreNotice] = useState<string | null>(null);
  const restoreTriggerRef = useRef<HTMLButtonElement>(null);
  const diffRows = compare ? diffProfileSpecs(profile.spec ?? {}, compare.spec ?? {}) : [];
  const activeProfile = listedProfiles.find((candidate) => candidate.name === profile.name && candidate.active) ?? (profile.active ? profile : null);
  const recoverySource =
    activeProfile && !profile.active && profile.version !== activeProfile.version
      ? profile
      : compare && activeProfile && !compare.active && compare.version !== activeProfile.version
        ? compare
        : null;

  useEffect(() => {
    setCompare(null);
    setError(null);
    setRestoreReason("");
    setRestorePreview(null);
    setRestoreError(null);
    setCompareVersion(defaultCompareVersion(profile, listedProfiles));
  }, [profile, listedProfiles]);

  async function loadComparison(e: FormEvent) {
    e.preventDefault();
    const version = Number(compareVersion);
    if (!Number.isInteger(version) || version <= 0) {
      setError("Compare version must be a positive integer.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setCompare(await api.getProfileVersion(profile.name, version));
    } catch (err) {
      setError(apiProblemMessage(err, "Could not load comparison version"));
    } finally {
      setLoading(false);
    }
  }

  async function reviewRestore() {
    if (!canRecover || !recoverySource || !activeProfile) return;
    const reason = restoreReason.trim();
    if (!reason) {
      setRestoreError(translateNow("profiles.restore.reasonRequired"));
      return;
    }
    setRestoreBusy(true);
    setRestoreError(null);
    setRestoreNotice(null);
    try {
      const preview = await api.previewProfileRestore(recoverySource.name, recoverySource.version, {
        expected_active_version: activeProfile.version,
        reason,
      });
      if (!preview.ready || preview.preview_writes.length > 0 || preview.preview_external_effects.length > 0) {
        throw new Error(translateNow("profiles.restore.previewUnsafe"));
      }
      setRestorePreview(preview);
    } catch (err) {
      setRestoreError(apiProblemMessage(err, translateNow("profiles.restore.previewFailed")));
    } finally {
      setRestoreBusy(false);
    }
  }

  async function confirmRestore() {
    if (!canRecover || !restorePreview) return;
    setRestoreBusy(true);
    setRestoreError(null);
    try {
      const result = await api.restoreProfileVersion(restorePreview.name, restorePreview.source_version, {
        expected_active_version: restorePreview.active_version,
        reason: restorePreview.reason,
      });
      setRestorePreview(null);
      if ("approval_id" in result) {
        setRestoreNotice(translateNow("profiles.restore.awaitingApproval", { value: result.approval_id }));
        return;
      }
      setRestoreNotice(translateNow("profiles.restore.completed", { value: result.version }));
      onRecovered(result);
    } catch (err) {
      setRestoreError(apiProblemMessage(err, translateNow("profiles.restore.failed")));
    } finally {
      setRestoreBusy(false);
    }
  }

  return (
    <section aria-labelledby="profile-detail-heading" className="grid min-w-0 grid-cols-1 gap-4 border-y border-border py-4">
      <div>
        <h2 id="profile-detail-heading" className="text-title font-semibold">
          {profile.name} {translateNow("source.version.5ca4f3850c")} {profile.version}
        </h2>
        {onEdit && profile.active && profile.spec && activeProfile?.version === profile.version && (
          <Button type="button" className="mt-3" onClick={() => onEdit(profile)}>
            {translateNow("profiles.edit.open")}
          </Button>
        )}
        <dl className="mt-2 grid grid-cols-1 gap-x-3 gap-y-1 text-sm sm:grid-cols-[auto_1fr]">
          <dt>{translateNow("profiles.approval.column")}</dt>
          <dd className="font-medium">{approvalSetting(profile)}</dd>
          {profile.spec && (
            <>
              <dt>{translateNow("profiles.defaultLifetime.label")}</dt>
              <dd className="font-medium">{defaultLifetimeText(profile.spec)}</dd>
              <dt>{translateNow("profiles.edit.lifetime")}</dt>
              <dd className="font-medium">
                {typeof profile.spec.max_validity === "string" && profile.spec.max_validity && profile.spec.max_validity !== "0s"
                  ? profile.spec.max_validity
                  : translateNow("profiles.maxLifetime.none")}
              </dd>
              <dt>{translateNow("profiles.wildcards.label")}</dt>
              <dd className="font-medium">{translateNow(profile.spec.allow_wildcards === true ? "profiles.wildcards.allowed" : "profiles.wildcards.off")}</dd>
            </>
          )}
        </dl>
        <p className="mt-1 text-sm text-muted-foreground">
          {profile.active ? translateNow("source.active.version.eee2755122") : translateNow("source.historical.version.5164d291c7")} Certificates already bound
          to a profile keep audit evidence for the version that evaluated issuance; creating a new profile version does not rewrite past decisions.
        </p>
      </div>

      <div className="grid min-w-0 grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="min-w-0" aria-labelledby="selected-profile-spec-heading">
          <h3 id="selected-profile-spec-heading" className="mb-2 text-sm font-semibold">
            {translateNow("source.selected.spec.757c23e3eb")}
          </h3>
          <pre className="max-h-96 overflow-auto rounded-md bg-muted p-3 text-xs">{formatSpec(profile.spec ?? {})}</pre>
        </section>
        <section className="min-w-0" aria-labelledby="profile-diff-heading">
          <h3 id="profile-diff-heading" className="mb-2 text-sm font-semibold">
            {translateNow("source.profile.diff.e8bc2bbc32")}
          </h3>
          <form onSubmit={loadComparison} className="mb-3 flex flex-wrap items-end gap-2">
            <label className="space-y-1 text-sm font-medium">
              <span>{translateNow("source.compare.with.version.96965654cd")}</span>
              <input
                value={compareVersion}
                onChange={(e) => setCompareVersion(e.target.value)}
                inputMode="numeric"
                className="h-9 w-36 rounded-md border border-border bg-background px-3 text-sm"
              />
            </label>
            <Button type="submit" variant="outline" disabled={loading}>
              <GitCompare className="h-4 w-4" aria-hidden="true" />
              {translateNow("source.diff.version.b5aedae8c4")}
            </Button>
          </form>
          {loading && <LoadingState>{translateNow("source.loading.comparison.58742d9f20")}</LoadingState>}
          {error && <ErrorState title={translateNow("source.profile.comparison.unavailable.70eb2b404e")}>{error}</ErrorState>}
          {compare && (
            <div className="space-y-2">
              <p className="text-sm text-muted-foreground">
                {translateNow("source.comparing.selected.v.4b46e29d45")}
                {profile.version} {translateNow("source.to.v.0969544edf")}
                {compare.version}.
              </p>
              {diffRows.length === 0 ? (
                <p className="text-sm text-muted-foreground">{translateNow("source.no.spec.differences.de9813046a")}</p>
              ) : (
                <div className="ui-panel overflow-x-auto">
                  <table className="ui-table min-w-xl">
                    <thead>
                      <tr>
                        <th scope="col">{translateNow("source.change.c0bf75bd78")}</th>
                        <th scope="col">{translateNow("source.path.62fa5a5b0d")}</th>
                        <th scope="col">{translateNow("source.selected.57fd7a0cf3")}</th>
                        <th scope="col">{translateNow("source.compared.17c858fc6d")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {diffRows.map((row) => (
                        <tr key={`${row.kind}:${row.path}`}>
                          <td className="font-medium">{row.kind}</td>
                          <td className="font-mono">{row.path}</td>
                          <td className="font-mono">{row.before}</td>
                          <td className="font-mono">{row.after}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {canRecover && recoverySource && activeProfile ? (
                <section className="mt-4 grid gap-3 border-t border-border pt-4" aria-labelledby="profile-recovery-heading">
                  <div>
                    <h4 id="profile-recovery-heading" className="text-sm font-semibold">
                      {translateNow("profiles.restore.heading")}
                    </h4>
                    <p className="mt-1 text-sm text-muted-foreground">
                      {translateNow("profiles.restore.description", { source: recoverySource.version, active: activeProfile.version })}
                    </p>
                  </div>
                  <label className="space-y-1 text-sm font-medium">
                    <span>{translateNow("profiles.restore.reasonLabel")}</span>
                    <Textarea
                      value={restoreReason}
                      onChange={(event) => setRestoreReason(event.target.value)}
                      placeholder={translateNow("profiles.restore.reasonPlaceholder")}
                      maxLength={1000}
                      rows={3}
                    />
                  </label>
                  <div>
                    <Button
                      ref={restoreTriggerRef}
                      type="button"
                      variant="outline"
                      loading={restoreBusy && !restorePreview}
                      disabled={restoreBusy}
                      onClick={() => void reviewRestore()}
                    >
                      <RotateCcw className="h-4 w-4" aria-hidden="true" />
                      {translateNow("profiles.restore.reviewAction")}
                    </Button>
                  </div>
                </section>
              ) : null}
            </div>
          )}
        </section>
      </div>
      {restoreNotice ? (
        <p className="rounded-control border border-status-success/35 bg-status-success/5 p-3 text-sm" role="status">
          {restoreNotice}
        </p>
      ) : null}
      {restoreError && !restorePreview ? <ErrorState title={translateNow("profiles.restore.unavailable")}>{restoreError}</ErrorState> : null}
      {canRecover && restorePreview ? (
        <ProfileRestoreDialog
          preview={restorePreview}
          busy={restoreBusy}
          error={restoreError}
          returnFocusRef={restoreTriggerRef}
          onClose={() => {
            if (!restoreBusy) {
              setRestorePreview(null);
              setRestoreError(null);
            }
          }}
          onConfirm={() => void confirmRestore()}
        />
      ) : null}
    </section>
  );
}

function ProfileRestoreDialog({
  preview,
  busy,
  error,
  returnFocusRef,
  onClose,
  onConfirm,
}: {
  preview: ProfileRestorePreview;
  busy: boolean;
  error: string | null;
  returnFocusRef: RefObject<HTMLElement | null>;
  onClose: () => void;
  onConfirm: () => void;
}) {
  const titleId = "profile-restore-review-heading";
  const descriptionId = "profile-restore-review-description";
  return (
    <Dialog
      open
      onClose={busy ? () => undefined : onClose}
      returnFocusRef={returnFocusRef}
      titleId={titleId}
      descriptionId={descriptionId}
      closeOnBackdropClick={!busy}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative min-w-0 max-h-[calc(100vh-2rem)] w-full max-w-2xl overflow-x-hidden overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex min-w-0 items-start justify-between gap-3 border-b border-border px-5 py-4">
        <div className="min-w-0">
          <h2 id={titleId} className="text-title font-semibold">
            {translateNow("profiles.restore.reviewTitle")}
          </h2>
          <p id={descriptionId} className="mt-1 text-sm text-muted-foreground">
            {translateNow("profiles.restore.reviewDescription", { source: preview.source_version, next: preview.next_version })}
          </p>
        </div>
        <Button type="button" variant="ghost" size="icon" disabled={busy} onClick={onClose} aria-label={translateNow("profiles.restore.closeReview")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>

      <div className="grid min-w-0 grid-cols-1 gap-5 p-5 text-sm">
        <section
          className="min-w-0 rounded-control border border-status-success/35 bg-status-success/5 p-4"
          aria-label={translateNow("profiles.restore.effectFreeLabel")}
        >
          <p className="font-semibold text-foreground">{translateNow("profiles.restore.effectFree")}</p>
          <p className="mt-1 text-muted-foreground">{translateNow("profiles.restore.effectFreeDetail")}</p>
        </section>

        <dl className="grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2">
          <ProfileRestoreValue label={translateNow("profiles.restore.sourceVersion")} value={`v${preview.source_version}`} />
          <ProfileRestoreValue label={translateNow("profiles.restore.activeVersion")} value={`v${preview.active_version}`} />
          <ProfileRestoreValue label={translateNow("profiles.restore.nextVersion")} value={`v${preview.next_version}`} />
          <ProfileRestoreValue label={translateNow("profiles.restore.permission")} value={preview.required_permission} />
          <ProfileRestoreValue label={translateNow("profiles.restore.reasonLabel")} value={preview.reason} wide />
          <div className="grid min-w-0 gap-1 sm:col-span-2">
            <dt className="text-caption text-muted-foreground">{translateNow("profiles.restore.fingerprint")}</dt>
            <dd className="min-w-0">
              <CredentialChip value={preview.request_fingerprint} label={translateNow("profiles.restore.fingerprint")} head={12} tail={8} />
            </dd>
          </div>
        </dl>

        <ProfileRestoreList title={translateNow("profiles.restore.changes")} items={preview.changes} />
        <ProfileRestoreList title={translateNow("profiles.restore.risks")} items={preview.risks} />
        <ProfileRestoreList title={translateNow("profiles.restore.verify")} items={preview.verification_steps} />

        {error ? (
          <p className="min-w-0 wrap-break-word rounded-control border border-destructive/35 bg-destructive/5 p-3 text-destructive" role="alert">
            {error}
          </p>
        ) : null}
        <footer className="flex min-w-0 flex-wrap justify-end gap-2 border-t border-border pt-4">
          <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
            {translateNow("profiles.restore.cancel")}
          </Button>
          <Button type="button" loading={busy} disabled={!preview.ready || busy} onClick={onConfirm}>
            <RotateCcw className="h-4 w-4" aria-hidden="true" />
            {translateNow("profiles.restore.confirm")}
          </Button>
        </footer>
      </div>
    </Dialog>
  );
}

function ProfileRestoreValue({ label, value, wide = false }: { label: string; value: string; wide?: boolean }) {
  return (
    <div className={`grid min-w-0 gap-1 ${wide ? "sm:col-span-2" : ""}`}>
      <dt className="text-caption text-muted-foreground">{label}</dt>
      <dd className="wrap-break-word font-medium">{value}</dd>
    </div>
  );
}

function ProfileRestoreList({ title, items }: { title: string; items: string[] }) {
  return (
    <section className="grid min-w-0 gap-2">
      <h3 className="text-sm font-semibold">{title}</h3>
      <ul className="grid min-w-0 gap-2 text-muted-foreground">
        {items.map((item) => (
          <li key={item} className="flex min-w-0 gap-2">
            <span aria-hidden="true">•</span>
            <span className="min-w-0 wrap-break-word">{item}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** A rule that ends on a day stops at the start of that day, in UTC. */
function endOfRule(day: string): string {
  return `${day}T00:00:00Z`;
}

function RuleEndField({ day, onChange }: { day: string; onChange: (day: string) => void }) {
  return (
    <Field label={translateNow("profiles.ends.field")} description={translateNow(day ? "profiles.ends.after" : "profiles.ends.never")}>
      {(control) => <Input {...control} type="date" value={day} onChange={(e) => onChange(e.target.value)} />}
    </Field>
  );
}

function buildProfileSpec(fields: BuilderFields): ProfileSpec {
  const spec: ProfileSpec = {};
  if (fields.allowedKeyAlgorithms.length > 0) spec.allowed_key_algorithms = fields.allowedKeyAlgorithms;
  if (fields.allowedKeyAlgorithms.includes("RSA") && fields.minRsaBits > 0) spec.min_rsa_bits = fields.minRsaBits;
  if (fields.allowedKeyAlgorithms.includes("ECDSA") && fields.minEcdsaBits > 0) spec.min_ecdsa_bits = fields.minEcdsaBits;
  if (fields.allowedEkus.length > 0) spec.allowed_ekus = fields.allowedEkus;
  if (fields.maxValidity.trim()) spec.max_validity = inHours(fields.maxValidity);
  if (fields.defaultValidity.trim()) spec.default_validity = inHours(fields.defaultValidity);
  if (fields.endsOn) spec.ends_at = endOfRule(fields.endsOn);
  if (fields.requiresApproval) spec.requires_approval = true;
  if (fields.publicTLS) spec.public_tls = true;
  if (fields.managedCAID) spec.managed_ca_id = fields.managedCAID;
  if (fields.defaultOwnerID) spec.default_owner_id = fields.defaultOwnerID;
  if (fields.upstreamExternalCA.trim()) spec.upstream_external_ca = fields.upstreamExternalCA.trim();
  if (fields.allowedProtocols.length > 0) spec.allowed_protocols = fields.allowedProtocols;
  if (fields.allowedProtocols.includes("acme") && fields.allowWildcards) spec.allow_wildcards = true;
  if (fields.allowedProtocols.includes("acme") && fields.trustEABAccounts) {
    spec.acme_auth_mode = "trust_authenticated";
  }
  const suffixes = splitList(fields.allowedDnsSuffixes);
  if (suffixes.length > 0) spec.allowed_dns_suffixes = suffixes;
  if (fields.deviceAttestationEnabled) {
    spec.acme_device_attestation = {
      enabled: true,
      format: "tpm",
      attestation_roots_pem: splitPEMCertificates(fields.deviceAttestationRootsPEM),
      allowed_identifiers: splitList(fields.deviceAttestationIdentifiers),
      allowed_algorithms: splitList(fields.deviceAttestationAlgorithms).map(Number),
      max_age: fields.deviceAttestationMaxAge.trim(),
    };
  }
  if (fields.hostKeyAttestationRequired) {
    spec.host_key_attestation = {
      required: true,
      format: "tpm",
      attestation_roots_pem: splitPEMCertificates(fields.hostKeyAttestationRootsPEM),
    };
  }
  return spec;
}

/** People write a lifetime in days; the rule keeps it in hours. */
function inHours(value: string): string {
  const days = /^(\d+)d$/.exec(value.trim());
  return days ? `${Number(days[1]) * 24}h` : value.trim();
}

function validateBuilder(fields: BuilderFields): string | null {
  if (fields.managedCAID && !fields.allowedProtocols.length) return translateNow("profiles.privateIssuer.chooseProtocol");
  if (fields.allowedKeyAlgorithms.length === 0) return "Choose at least one allowed key algorithm.";
  if (fields.allowedKeyAlgorithms.includes("RSA") && fields.minRsaBits < 2048) {
    return "RSA profiles should require at least 2048 bits.";
  }
  if (fields.allowedKeyAlgorithms.includes("ECDSA") && fields.minEcdsaBits < 224) {
    return "ECDSA profiles should require at least 224 bits.";
  }
  if (!/^\d+(ns|us|ms|s|m|h)$/.test(inHours(fields.maxValidity))) {
    return translateNow("profiles.maxLifetime.invalid");
  }
  if (fields.defaultValidity.trim() && !validDefaultLifetime(inHours(fields.defaultValidity), inHours(fields.maxValidity))) {
    return translateNow("profiles.defaultLifetime.invalid");
  }
  if (fields.publicTLS && fields.allowedEkus.length > 0 && !fields.allowedEkus.includes("serverAuth")) {
    return "A public TLS profile must allow serverAuth.";
  }
  if (fields.deviceAttestationEnabled) {
    if (splitPEMCertificates(fields.deviceAttestationRootsPEM).length === 0) {
      return "TPM device attestation requires at least one PEM trust root.";
    }
    if (splitList(fields.deviceAttestationIdentifiers).length === 0) {
      return "TPM device attestation requires an explicit identifier allowlist.";
    }
    const algorithms = splitList(fields.deviceAttestationAlgorithms).map(Number);
    if (algorithms.length === 0 || algorithms.some((algorithm) => !Number.isInteger(algorithm))) {
      return "TPM device attestation requires numeric COSE algorithms such as -7.";
    }
    if (!/^\d+(ns|us|ms|s|m|h)$/.test(fields.deviceAttestationMaxAge.trim())) {
      return "TPM device attestation freshness must be a time such as 5m or 24h.";
    }
  }
  if (fields.hostKeyAttestationRequired && splitPEMCertificates(fields.hostKeyAttestationRootsPEM).length === 0) {
    return translateNow("profiles.hostKeyAttestation.rootsRequired");
  }
  return null;
}

function parseSpecText(text: string): ProfileSpec {
  const parsed = JSON.parse(text) as unknown;
  if (!isPlainObject(parsed)) throw new Error("JSON spec must be an object.");
  return parsed;
}

function splitList(value: string): string[] {
  return value
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}

function splitPEMCertificates(value: string): string[] {
  return value
    .split(/(?=-----BEGIN CERTIFICATE-----)/)
    .map((certificate) => certificate.trim())
    .filter((certificate) => certificate.startsWith("-----BEGIN CERTIFICATE-----") && certificate.endsWith("-----END CERTIFICATE-----"));
}

function deviceAttestationEnabled(spec: unknown): boolean {
  if (!isPlainObject(spec)) return false;
  const policy = spec.acme_device_attestation;
  return isPlainObject(policy) && policy.enabled === true && policy.format === "tpm";
}

function hostKeyAttestationRequired(spec: unknown): boolean {
  if (!isPlainObject(spec)) return false;
  const policy = spec.host_key_attestation;
  return isPlainObject(policy) && policy.required === true && policy.format === "tpm";
}

function toggleValue(values: string[], value: string): string[] {
  return values.includes(value) ? values.filter((v) => v !== value) : [...values, value];
}

const durationUnitSeconds: Record<string, number> = { ns: 1e-9, us: 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600 };

function durationSeconds(text: string): number | null {
  const trimmed = text.trim();
  if (!/^(\d+(ns|us|ms|s|m|h))+$/.test(trimmed)) return null;
  let total = 0;
  for (const part of trimmed.matchAll(/(\d+)(ns|us|ms|s|m|h)/g)) total += Number(part[1]) * durationUnitSeconds[part[2]];
  return total;
}

// The default lifetime is a duration, positive, and not longer than the maximum.
function validDefaultLifetime(defaultText: string, maxText: string): boolean {
  const lifetime = durationSeconds(defaultText);
  if (lifetime === null || lifetime <= 0) return false;
  const maximum = durationSeconds(maxText);
  return maximum === null || maximum <= 0 || lifetime <= maximum;
}

function formatSpec(spec: unknown): string {
  return JSON.stringify(spec ?? {}, null, 2);
}

function defaultCompareVersion(profile: Profile, listedProfiles: Profile[]): string {
  const sameName = listedProfiles.filter((p) => p.name === profile.name && p.version !== profile.version);
  const active = sameName.find((p) => p.active);
  if (active) return String(active.version);
  const closest = sameName.slice().sort((a, b) => Math.abs(a.version - profile.version) - Math.abs(b.version - profile.version))[0];
  return closest ? String(closest.version) : String(Math.max(1, profile.version - 1 || profile.version + 1));
}
