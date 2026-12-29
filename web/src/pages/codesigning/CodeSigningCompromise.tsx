import { Link } from "react-router-dom";
import { useCan } from "@/components/rbac";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CodeSigningKeyStatus } from "@/lib/api-types.gen";
import { listCodeSigningKeys, listSigningsByKey } from "@/lib/heldActionsApi";
import { useApiQuery } from "@/lib/query";

export const signingKeysQuery = ["code-signing", "keys"] as const;

/** The list of one key's signatures, on the Software Trust page. */
export const signedByHref = (keyID: string) => `/codesign?signed_by=${encodeURIComponent(keyID)}`;

/** How many signatures a key made, as a link to them. */
export function SignatureLink({ keyID }: { keyID: string }) {
  const { t } = useTranslation();
  const signed = useApiQuery(["code-signing", "identities", keyID], ({ signal }) => listSigningsByKey(keyID, signal));
  const total = signed.data?.total;
  return (
    <Link className="text-link underline" to={signedByHref(keyID)}>
      {total === undefined
        ? t("codesign.compromise.signatureLink.unknown")
        : total === 1
          ? t("codesign.compromise.signatureLink.one")
          : t("codesign.compromise.signatureLink.many", { count: String(total) })}
    </Link>
  );
}

/** What a person still has to do for each key that is recorded as stolen or exposed. */
export function CompromisedKeys({ keys }: { keys: CodeSigningKeyStatus[] }) {
  const { t } = useTranslation();
  if (keys.length === 0) return null;
  return (
    <section aria-labelledby="codesign-compromise-heading" className="ui-panel space-y-3 p-comfortable">
      <h2 id="codesign-compromise-heading" className="text-title font-semibold">
        {t("codesign.compromise.title")}
      </h2>
      {keys.map((key) => (
        <div key={key.key_id} className="space-y-1 text-sm">
          <p className="font-semibold">{t("codesign.compromise.key", { key: key.key_id })}</p>
          <ol className="list-decimal space-y-1 pl-5">
            <li>{key.replaced_by ? t("codesign.compromise.newKeyDone", { key: key.replaced_by }) : t("codesign.compromise.newKey", { key: key.key_id })}</li>
            <li>
              {t("codesign.compromise.signatures")} <SignatureLink keyID={key.key_id} />
            </li>
            <li>{t("codesign.compromise.tell")}</li>
          </ol>
        </div>
      ))}
    </section>
  );
}

/** Says in the revocation review that the certificate names a signing key, and what it signed. */
export function SigningKeyUse({ fingerprint }: { fingerprint: string }) {
  const { t } = useTranslation();
  const mayRead = useCan("keys:read");
  const keys = useApiQuery(signingKeysQuery, ({ signal }) => listCodeSigningKeys(signal), { enabled: mayRead });
  const key = keys.data?.items.find((item) => item.certificate_fingerprint?.toLowerCase() === fingerprint.toLowerCase());
  if (!key) return null;
  return (
    <p className="rounded-control border border-status-warning/30 bg-status-warning/5 p-3">
      {t("certificates.revocation.signingKey", { key: key.key_id })} <SignatureLink keyID={key.key_id} />
    </p>
  );
}
