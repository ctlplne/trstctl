import { receivedText } from "@/lib/receivedText";
import { useState } from "react";
import { CycloneDXVersionField, type CycloneDXVersion } from "@/components/CycloneDXVersionField";
import { matchesCycloneDXVersion } from "@/lib/cyclonedxVersion";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type CBOMCycloneDXExport, type IdentityApplicationView } from "@/lib/api";

type Leaf = {
  fingerprint: string;
  key_id?: string;
  issuer?: string;
  evidence: string;
  algorithm?: string;
  bits?: number;
  assessment?: { quantum_vulnerable: boolean; out_of_policy: boolean; reasons?: string[] };
};

type RecordV1 = {
  version: number;
  identity_id: string;
  tenant_id: string;
  generated_at: string;
  current?: Leaf;
  predecessor?: Leaf;
  unknown: string[];
  backend_verification?: IdentityApplicationView["backend_verification"];
};

const missingLabels = {
  owner_unavailable: "identities.bill.unknown_owner_unavailable",
  profile_unavailable: "identities.bill.unknown_profile_unavailable",
  older_approvals_excluded: "identities.bill.unknown_older_approvals_excluded",
  approvals_unavailable: "identities.bill.unknown_approvals_unavailable",
  delivery_unconfirmed: "identities.bill.unknown_delivery_unconfirmed",
  backend_membership_unreviewed: "identities.bill.unknown_backend_membership_unreviewed",
  backend_verification_incomplete: "identities.bill.unknown_backend_verification_incomplete",
  no_active_certificate: "identities.bill.unknown_no_active_certificate",
  current_key_unconfirmed: "identities.bill.unknown_current_key_unconfirmed",
  predecessor_unavailable: "identities.bill.unknown_predecessor_unavailable",
  previous_key_unconfirmed: "identities.bill.unknown_previous_key_unconfirmed",
} as const;
function readRecord(doc: CBOMCycloneDXExport, view: IdentityApplicationView): RecordV1 {
  const metadata = doc.bom.metadata as { properties?: Array<{ name: string; value: string }> } | undefined;
  const values = metadata?.properties?.filter((p) => p.name === "trstctl:application:evidence:v1");
  if (values?.length !== 1 || !doc.signed_bom) throw new Error();
  const record = JSON.parse(values[0].value) as RecordV1;
  if (
    record.version !== 1 ||
    record.identity_id !== view.identity.id ||
    record.tenant_id !== view.identity.tenant_id ||
    !Array.isArray(record.unknown) ||
    !record.unknown.every((item) => typeof item === "string") ||
    !Number.isFinite(Date.parse(record.generated_at))
  )
    throw new Error();
  return record;
}

function LeafDetail({ leaf, previous }: { leaf?: Leaf; previous?: boolean }) {
  const { t } = useTranslation();
  return (
    <section className="min-w-0 space-y-1 rounded-panel border border-border p-3">
      <h5 className="font-medium">{previous ? t("identities.bill.before") : t("identities.bill.current")}</h5>
      {leaf?.evidence === "verified_leaf" && leaf.assessment ? (
        <>
          <p className="font-semibold">
            {leaf.bits ? t("identities.bill.algorithm", { algorithm: leaf.algorithm ?? "", bits: String(leaf.bits) }) : leaf.algorithm}
          </p>
          <p>{t("identities.bill.issuer", { issuer: leaf.issuer ?? "" })}</p>
          <p>
            {leaf.assessment.out_of_policy
              ? t("identities.bill.policy")
              : leaf.assessment.quantum_vulnerable
                ? t("identities.bill.quantum")
                : t("identities.bill.meets")}
          </p>
          {leaf.assessment.reasons?.map((reason) => (
            <p key={reason}>{reason}</p>
          ))}
        </>
      ) : (
        <p>{t("identities.bill.unknownKey")}</p>
      )}
      {leaf && <p className="break-all font-mono text-xs">{leaf.fingerprint}</p>}
    </section>
  );
}

function downloadRecord(name: string, text: string) {
  const href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  try {
    const a = document.createElement("a");
    a.href = href;
    a.download = name;
    a.click();
  } finally {
    URL.revokeObjectURL(href);
  }
}

export function ApplicationBill({ view }: { view: IdentityApplicationView }) {
  const { t, formatDateTime } = useTranslation();
  const [version, setVersion] = useState<CycloneDXVersion>("1.6");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const [snapshot, setSnapshot] = useState<{ doc: CBOMCycloneDXExport; record: RecordV1 }>();
  const load = async () => {
    setBusy(true);
    setFailed(false);
    setSnapshot(undefined);
    try {
      const doc = version === "1.6" ? await api.exportApplicationCBOM(view.identity.id) : await api.exportApplicationCBOM(view.identity.id, version);
      if (!matchesCycloneDXVersion(doc, version)) {
        setFailed(true);
        return;
      }
      setSnapshot({ doc, record: readRecord(doc, view) });
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  };
  const current = snapshot?.record.current;
  const before = snapshot?.record.predecessor;
  const backend = snapshot?.record.backend_verification;
  const filename = "trstctl-" + view.identity.id;
  return (
    <section aria-labelledby="application-bill-title" className="mt-4 grid gap-3 rounded-panel border border-border p-comfortable text-sm">
      <h4 id="application-bill-title" className="font-semibold">
        {t("identities.bill.title")}
      </h4>
      <p>{t("identities.bill.scope")}</p>
      <CycloneDXVersionField
        value={version}
        disabled={busy}
        onChange={(next) => {
          setVersion(next);
          setFailed(false);
          setSnapshot(undefined);
        }}
      />
      <div>
        <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void load()}>
          {busy ? t("identities.bill.loading") : snapshot ? t("identities.bill.refresh") : t("identities.bill.review")}
        </Button>
      </div>
      {failed && <p role="alert">{t("identities.bill.failed")}</p>}
      {snapshot && (
        <>
          <p>{t("identities.bill.generated", { time: formatDateTime(snapshot.record.generated_at) })}</p>
          <div className="grid gap-2 md:grid-cols-2">
            <LeafDetail previous leaf={before} />
            <LeafDetail leaf={current} />
          </div>
          {before?.key_id && current?.key_id && <p>{before.key_id === current.key_id ? t("identities.bill.sameKey") : t("identities.bill.newKey")}</p>}
          {backend && (
            <p>
              {backend.direction === "rollback"
                ? t("identities.bill.restored", { count: backend.verified, total: backend.expected })
                : t("identities.bill.verified", { count: backend.verified, total: backend.expected })}
            </p>
          )}
          {snapshot.record.unknown.length > 0 && (
            <details>
              <summary>{t("identities.bill.unavailable", { count: snapshot.record.unknown.length })}</summary>
              <ul>
                {snapshot.record.unknown.map((item) => (
                  <li key={item}>
                    {t(
                      Object.prototype.hasOwnProperty.call(missingLabels, item)
                        ? missingLabels[item as keyof typeof missingLabels]
                        : "identities.bill.unknown_generic",
                    )}
                  </li>
                ))}
              </ul>
            </details>
          )}
          <p>{t("identities.bill.offline")}</p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" variant="outline" onClick={() => downloadRecord(filename + ".cdx.json", receivedText(snapshot.doc, "bom"))}>
              {t("posture.cbom.cyclonedx.downloadBom")}
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={() => downloadRecord(filename + ".signed.json", receivedText(snapshot.doc))}>
              {t("posture.cbom.cyclonedx.downloadSigned")}
            </Button>
          </div>
        </>
      )}
    </section>
  );
}
