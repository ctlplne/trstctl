import { useEffect, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { ApprovalQueueRow } from "@/lib/approvalQueue";
import { hasPermission } from "@/lib/access";

const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
function exactReference(row: ApprovalQueueRow, prefix: string) {
  const refs = row.evidence_refs.filter((value) => value.startsWith(prefix));
  if (refs.length !== 1) return null;
  const id = refs[0].slice(prefix.length);
  return uuid.test(id) ? id : null;
}

// Only the canonical public single-certificate evidence can supply IDs.
// The display string is an additional consistency check, never a URL or
// an authoritative source of lookup keys.
export function MCPAssignmentLabels({ row }: { row: ApprovalQueueRow }) {
  const { user, loading, preview } = useAuth();
  const ownerAllowed = hasPermission(user, "owners:read");
  const certificateAllowed = hasPermission(user, "certs:read");
  if (!user?.tenant_id || !user.subject || loading || preview || (!ownerAllowed && !certificateAllowed)) return null;
  if (
    row.resource_kind !== "mcp_tool" ||
    row.action !== "execute" ||
    row.status !== "pending" ||
    row.evidence_refs.length !== 5 ||
    !row.evidence_refs.includes("operation:assignOwnership") ||
    !row.to_state ||
    !/^request:[a-f0-9]{64}$/.test(row.to_state) ||
    !row.evidence_refs.includes(row.to_state) ||
    !row.from_state ||
    !/^target:[a-f0-9]{64}$/.test(row.from_state) ||
    !row.evidence_refs.includes(row.from_state) ||
    row.resource_id !== "mcp:" + row.from_state.slice(7)
  )
    return null;
  const owner = exactReference(row, "proposed-owner:"),
    certificate = exactReference(row, "inventory:certificate:");
  if (!owner || !certificate || row.resource_name !== "Assign 1 inventory record · proposed owner " + owner + " · certificate " + certificate) return null;
  const deadline = Date.parse(row.expires_at);
  if (!Number.isFinite(deadline)) return null;
  const scope = JSON.stringify([
    user.tenant_id,
    user.subject,
    user.signed_in_at,
    ownerAllowed,
    certificateAllowed,
    row.id,
    row.intent_digest,
    row.evidence_refs,
    deadline,
  ]);
  return (
    <CurrentLabels
      key={scope}
      tenant={user.tenant_id}
      deadline={deadline}
      owner={ownerAllowed ? owner : null}
      certificate={certificateAllowed ? certificate : null}
      target={row.resource_id}
    />
  );
}

type Details = { owner: string | null; certificate: string | null };
function CurrentLabels({ tenant, owner, certificate, target, deadline }: Details & { tenant: string; target: string; deadline: number }) {
  const { t } = useTranslation();
  const [result, setResult] = useState<Details | null>(null);
  const [unavailable, setUnavailable] = useState(() => deadline <= Date.now());
  useEffect(() => {
    const controller = new AbortController(),
      signal = controller.signal;
    const timer = window.setTimeout(
      () => {
        controller.abort();
        setUnavailable(true);
      },
      Math.min(2147483647, Math.max(0, deadline - Date.now())),
    );
    async function read() {
      const route = new TextEncoder().encode(tenant + "\0assignOwnership\0/api/v1/ownership/assignments");
      const digest = await crypto.subtle.digest("SHA-256", route);
      const expected = "mcp:" + Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
      if (signal.aborted || Date.now() >= deadline || expected !== target) {
        if (!signal.aborted) setUnavailable(true);
        return;
      }
      const [person, leaf] = await Promise.all([
        owner ? api.owner(owner, signal).catch(() => null) : null,
        certificate ? api.getCertificate(certificate, { signal, review: true }).catch(() => null) : null,
      ]);
      if (signal.aborted || Date.now() >= deadline) return;
      setResult({
        owner: person && person.id === owner && person.tenant_id === tenant && typeof person.name === "string" ? person.name.trim() || null : null,
        certificate: leaf && leaf.id === certificate && leaf.tenant_id === tenant && typeof leaf.subject === "string" ? leaf.subject.trim() || null : null,
      });
    }
    void read().catch(() => {
      if (!signal.aborted) setUnavailable(true);
    });
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [tenant, owner, certificate, target, deadline]);
  if (unavailable) return null;
  if (!result) return <p role="status">{t("approvals.assignment.loading")}</p>;
  return (
    <section aria-label={t("approvals.assignment.heading")} className="grid gap-2 rounded-control border border-border p-3 text-sm">
      <p>{t("approvals.assignment.help")}</p>
      {owner &&
        (result.owner ? (
          <div>
            <span className="font-semibold">{t("approvals.assignment.owner")}</span>
            <p>
              <bdi>{result.owner}</bdi>
            </p>
          </div>
        ) : (
          <p>{t("approvals.assignment.noOwner")}</p>
        ))}
      {certificate &&
        (result.certificate ? (
          <div>
            <span className="font-semibold">{t("approvals.assignment.certificate")}</span>
            <p>
              <bdi>{result.certificate}</bdi>
            </p>
          </div>
        ) : (
          <p>{t("approvals.assignment.noCertificate")}</p>
        ))}
    </section>
  );
}
