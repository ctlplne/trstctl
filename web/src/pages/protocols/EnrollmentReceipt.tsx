import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { certificateLifecycleActive } from "@/lib/certificatePresentation";
import { api, ApiError, type Certificate, type Me } from "@/lib/api";

type Method = "EST" | "CMP";
const printFingerprint = "openssl x509 -in device.pem -noout -issuer -serial -dates -fingerprint -sha256";
const recordID = (value: unknown): value is string =>
  typeof value === "string" && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value) && value !== "00000000-0000-0000-0000-000000000000";

// Accept one SHA-256 line from OpenSSL or the digest itself. Never search
// arbitrary client output for a substring or send the surrounding text.
function fingerprint(raw: string) {
  const value = raw.trim().replace(/^sha-?256 fingerprint[ \t]*=[ \t]*/i, "");
  return /^(?:[\da-f]{64}|(?:[\da-f]{2}:){31}[\da-f]{2})$/i.test(value) ? value.replaceAll(":", "").toLowerCase() : "";
}

function match(c: Certificate, tenant: string, digest: string): Certificate | undefined {
  if (
    !c ||
    c.tenant_id !== tenant ||
    c.fingerprint !== digest ||
    !recordID(c.id) ||
    (c.owner_id !== undefined && !recordID(c.owner_id)) ||
    typeof c.subject !== "string" ||
    typeof c.serial !== "string" ||
    !c.serial.trim() ||
    typeof c.issuer !== "string" ||
    !c.issuer.trim() ||
    !["active", "not_yet_valid", "revoked", "superseded", "expired"].includes(c.status)
  )
    return;
  // Do not retain a public chain or unrelated metadata in the form.
  return {
    id: c.id,
    tenant_id: tenant,
    fingerprint: digest,
    subject: c.subject,
    serial: c.serial,
    issuer: c.issuer,
    status: c.status,
    lifecycle_status: c.lifecycle_status,
    revocation_pending: c.revocation_pending,
    expected_ephemeral_expiry: c.expected_ephemeral_expiry,
    owner_id: c.owner_id,
  };
}

export function EnrollmentReceipt({ method }: { method: Method }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const id = method.toLowerCase() + "-receipt";
  return (
    <section id={id} tabIndex={-1} aria-labelledby={id + "-heading"} className="ui-panel grid min-w-0 scroll-mt-24 gap-2 p-3 text-sm">
      <h4 className="font-semibold" id={id + "-heading"}>
        {t("enrollReceipt.heading", { method })}
      </h4>
      <p>{t("enrollReceipt.verify")}</p>
      {method === "CMP" && <code className="break-all text-xs">{printFingerprint}</code>}
      {user?.subject && recordID(user.tenant_id) && hasPermission(user, "certs:read") ? (
        <FindLeaf key={JSON.stringify([method, user.tenant_id, user.subject, user.signed_in_at, user.permissions])} method={method} user={user} />
      ) : (
        <p>{t("enrollReceipt.ask")}</p>
      )}
    </section>
  );
}

function FindLeaf({ method, user }: { method: Method; user: Me }) {
  const { t } = useTranslation();
  const [draft, setDraft] = useState("");
  const [edited, setEdited] = useState(false);
  const [record, setRecord] = useState<Certificate>();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const attempt = useRef(0);
  const digest = fingerprint(draft);
  const review = hasPermission(user, "owners:read") && hasPermission(user, "nhi:read");
  const assign = review && hasPermission(user, "owners:write");

  function change(raw: string, pasted = false) {
    attempt.current++;
    setRecord(undefined);
    setPending(false);
    // Discard an unsupported clipboard value before React can display it.
    const exact = fingerprint(raw);
    const reject = !exact && (pasted || !/^[a-f0-9:]{0,95}$/i.test(raw));
    setDraft(reject ? "" : exact || raw);
    setEdited(false);
    setError(reject ? t("enrollReceipt.invalid") : "");
  }

  async function lookup() {
    if (!digest || pending) return;
    const current = ++attempt.current;
    setPending(true);
    setRecord(undefined);
    setError("");
    try {
      const leaf = await api.getCertificateByFingerprint(digest);
      if (current !== attempt.current) return;
      const receipt = match(leaf, user.tenant_id, digest);
      if (!receipt) setError(t("enrollReceipt.mismatch"));
      else if (leaf.source !== "protocol:" + method.toLowerCase()) setError(t("enrollReceipt.sourceMismatch", { method }));
      else setRecord(receipt);
    } catch (cause) {
      if (current !== attempt.current) return;
      const status = cause instanceof ApiError ? cause.status : 0;
      setError(t(status === 404 ? "enrollReceipt.missing" : status === 403 || status === 401 ? "enrollReceipt.ask" : "enrollReceipt.unavailable"));
    } finally {
      if (current === attempt.current) setPending(false);
    }
  }

  const retired = record && !certificateLifecycleActive(record);
  return (
    <>
      <form
        className="grid min-w-0 gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          void lookup();
        }}
      >
        <Field
          label={t("enrollReceipt.fingerprint", { method })}
          description={t("enrollReceipt.hint")}
          error={edited && draft && !digest ? t("enrollReceipt.invalid") : undefined}
        >
          {(control) => (
            <Input
              {...control}
              required
              autoComplete="off"
              spellCheck={false}
              value={draft}
              onBlur={() => setEdited(true)}
              onChange={(event) => change(event.target.value)}
              onPaste={(event) => {
                event.preventDefault();
                change(event.clipboardData.getData("text/plain"), true);
              }}
            />
          )}
        </Field>
        <Button className="justify-self-start" variant="outline" type="submit" disabled={!digest || pending}>
          {t(pending ? "enrollReceipt.wait" : "enrollReceipt.check")}
        </Button>
      </form>
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      {record && (
        <div className="grid min-w-0 gap-2 break-words" role="status">
          <p className="font-medium">{t("enrollReceipt.matched", { method })}</p>
          <dl className="grid min-w-0 gap-1">
            <div>
              <dt>{t("assistant.records.certificateId")}</dt>
              <dd className="break-all">{record.id}</dd>
            </div>
            <div>
              <dt>{t("enrollReceipt.subject")}</dt>
              <dd className="break-all">{record.subject.trim() || t("enrollReceipt.noSubject")}</dd>
            </div>
            <div>
              <dt>{t("source.issuer.39e02c46a0")}</dt>
              <dd className="break-all">{record.issuer}</dd>
            </div>
            <div>
              <dt>{t("enrollReceipt.serial")}</dt>
              <dd className="break-all">{record.serial}</dd>
            </div>
            <div>
              <dt>{t("source.fingerprint.ba7af0b704")}</dt>
              <dd className="break-all">{record.fingerprint}</dd>
            </div>
          </dl>
          <p>{t("enrollReceipt.limit")}</p>
          {!retired && record.status !== "active" && <p className="text-status-warning">{t("enrollReceipt.inactive")}</p>}
          <Link className="w-fit text-primary underline" to={"/certificates?fingerprint=" + record.fingerprint}>
            {t("enrollReceipt.open")}
          </Link>
          {record.revocation_pending ? (
            <p className="text-status-warning">{t("certificates.revocation.authorityPendingLabel")}</p>
          ) : retired ? (
            <p>{t("enrollReceipt.retired")}</p>
          ) : record.expected_ephemeral_expiry ? (
            <p>{t("enrollReceipt.ephemeral")}</p>
          ) : (
            <>
              <p>{t(record.owner_id ? "enrollReceipt.recorded" : "enrollReceipt.unassigned")}</p>
              {review && record.owner_id && (
                <p>
                  {t("assistant.records.owner")} <code className="break-all">{record.owner_id}</code>
                </p>
              )}
              {!assign && <p>{t("enrollReceipt.handoff")}</p>}
              {review && (
                <Link className="w-fit text-primary underline" to={"/owners?certificate=" + record.id}>
                  {t(assign ? "secrets.pki.assignOwner" : "secrets.pki.reviewOwner")}
                </Link>
              )}
            </>
          )}
        </div>
      )}
    </>
  );
}
