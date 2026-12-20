import { useState, type ReactNode } from "react";
import { useIsMutating, useMutation, useQueryClient } from "@tanstack/react-query";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type ProtocolProfileStatus } from "@/lib/api";
import { useCapabilities, useRuntimeOperationExecution } from "@/lib/capabilities";
import { useApiQuery } from "@/lib/query";

const methods = ["acme", "est", "scep", "cmp", "ssh", "tsa", "spiffe"];

// Never offer the group operation for an unknown API contract or an incomplete list.
function verifiedProfile(data: ProtocolProfileStatus | null): data is ProtocolProfileStatus {
  return (
    data?.profile === "eval" &&
    typeof data.active === "boolean" &&
    Array.isArray(data.protocols) &&
    data.protocols.length === methods.length &&
    methods.every((name) => data.protocols.includes(name))
  );
}

type Props = {
  method: "SSH" | "EST" | "CMP" | "workspace";
  onRecheck?: () => void;
  tenant: string;
  subject: string;
  children: ReactNode;
};

// Host-managed settings are available only when the server explicitly reports
// no evaluation profile. A failed lookup must never imply that editing a
// tenant binding or turning on a group of responders is safe.
export function ProtocolProfileSetup({ method, tenant, subject, children, onRecheck }: Props) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const catalog = useCapabilities();
  const profile = useRuntimeOperationExecution("getProtocolProfile");
  const activation = useRuntimeOperationExecution("activateProtocolProfile");
  const canConfigure = useCan("issuers:write");
  const canRead = useCan("issuers:read");
  const known = catalog.enabled && !catalog.error && !catalog.loading;
  const checkProfile = known && canRead && profile.runnable;
  // All methods share a single activation. Invalidate evidence across panels
  // immediately if the server's reply cannot be verified.
  const profileKey = ["protocol-setup", tenant, subject, "profile"] as const;
  const query = useApiQuery(profileKey, api.protocolProfileStatus, { enabled: checkProfile, retry: false, gcTime: 0 });
  // Both open panels share the profile. Bind consent to this exact read,
  // even when a subsequent fetch returns identical settings.
  const revision = client.getQueryState(profileKey)?.dataUpdateCount;
  const [uncertain, setUncertain] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const mutation = useMutation({ mutationKey: profileKey, mutationFn: () => api.activateProtocolProfile(), retry: false, networkMode: "always" });
  const busy = useIsMutating({ mutationKey: profileKey }) > 0;
  const mayActivate =
    revision !== undefined &&
    checkProfile &&
    !query.error &&
    !query.fetching &&
    verifiedProfile(query.data) &&
    !query.data.active &&
    canConfigure &&
    activation.runnable &&
    !busy &&
    !uncertain &&
    !confirmed;
  const isSSH = method === "SSH";
  const workspace = method === "workspace";
  function refresh() {
    setUncertain(false);
    catalog.refetch();
    if (checkProfile) query.refetch();
    onRecheck?.();
  }
  async function activate() {
    if (
      !mayActivate ||
      client.isMutating({ mutationKey: profileKey }) ||
      client.isFetching({ queryKey: profileKey }) ||
      client.getQueryState(profileKey)?.dataUpdateCount !== revision
    )
      return;
    try {
      const result = await mutation.mutateAsync();
      if (!verifiedProfile(result) || !result.active) {
        client.setQueryData(profileKey, null);
        setUncertain(true);
        return;
      }
      setConfirmed(true);
      onRecheck?.();
      client.setQueryData(profileKey, result);
      await client.invalidateQueries({ queryKey: profileKey });
      catalog.refetch();
    } catch {
      client.setQueryData(profileKey, null);
      setUncertain(true);
    }
  }
  function outcome() {
    if (catalog.loading || busy) return <p role="status">{t(busy ? "sshSetup.activating" : "enrollSetup.loading")}</p>;
    if (!known) return <p role="alert">{t("sshSetup.unknown")}</p>;
    if (profile.state === "denied" || !canRead) return <p>{t(isSSH ? "sshSetup.denied" : "enrollSetup.denied")}</p>;
    if (profile.unavailable?.code === "dependency_not_configured") {
      return canConfigure ? children : <p>{t(isSSH ? "sshSetup.admin" : "enrollSetup.admin")}</p>;
    }
    if (!checkProfile) return <p role="alert">{t("sshSetup.noProfile")}</p>;
    if (query.loading || query.fetching) return <p role="status">{t("enrollSetup.loading")}</p>;
    if (uncertain) return <p role="alert">{t(isSSH ? "sshSetup.uncertain" : "enrollSetup.uncertain")}</p>;
    if (query.error || !verifiedProfile(query.data)) return <p role="alert">{t("sshSetup.noProfile")}</p>;
    if (query.data.active && workspace) return <p role="status">{t("enrollmentGroup.active")}</p>;
    if (query.data.active) return <p role="status">{t(isSSH ? (confirmed ? "sshSetup.activated" : "sshSetup.active") : "enrollSetup.active", { method })}</p>;
    if (confirmed) return <p role="alert">{t(isSSH ? "sshSetup.uncertain" : "enrollSetup.uncertain")}</p>;
    return (
      <>
        <h3 className="text-body font-semibold">{t("sshSetup.evalHeading")}</h3>
        <p className="max-w-3xl">{workspace ? t("enrollmentGroup.scope") : t(isSSH ? "sshSetup.evalBody" : "enrollSetup.evalBody", { method })}</p>
        <p className="font-medium">{methods.map((m) => m.toUpperCase()).join(", ")}</p>
        {mayActivate ? <ActivationConsent key={revision} activate={activate} /> : <p>{t("sshSetup.readOnly")}</p>}
      </>
    );
  }

  return (
    <>
      {outcome()}
      <Button type="button" className="justify-self-start" variant="secondary" disabled={busy || query.fetching || catalog.loading} onClick={refresh}>
        {workspace ? t("enrollmentGroup.recheck") : t(isSSH ? "sshSetup.again" : "enrollSetup.again", { method })}
      </Button>
    </>
  );
}

function ActivationConsent({ activate }: { activate: () => Promise<void> }) {
  const { t } = useTranslation();
  const [consent, setConsent] = useState(false);
  return (
    <>
      <label className="flex items-center gap-2">
        <Checkbox checked={consent} onChange={(e) => setConsent(e.target.checked)} />
        {t("sshSetup.consent")}
      </label>
      <Button
        className="justify-self-start"
        type="button"
        disabled={!consent}
        onClick={() => {
          if (consent) {
            setConsent(false);
            void activate();
          }
        }}
      >
        {t("sshSetup.activate")}
      </Button>
    </>
  );
}
