// SPDX-License-Identifier: BUSL-1.1

import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import type { Certificate } from "@/lib/api";

/** The certificates that a restore lost and that were taken back without an owner. */
export function CameBackNotice({
  certificates,
  onManage,
  error,
}: {
  certificates: Certificate[];
  onManage?: (inventoryIDs: string[]) => void;
  error: string | null;
}) {
  const { t } = useTranslation();
  const came = certificates.filter((certificate) => certificate.came_back_unowned);
  if (came.length === 0 && !error) return null;
  const heading = t("certificates.cameBack.heading", { count: came.length });
  return (
    <section role="status" aria-label={heading} className="ui-panel grid min-w-0 gap-2 p-comfortable text-sm">
      {came.length > 0 ? (
        <>
          <h2 className="font-semibold">{heading}</h2>
          <p>{t("certificates.cameBack.body")}</p>
          <ul className="list-disc space-y-1 ps-5">
            {came.slice(0, 5).map((certificate) => (
              <li key={certificate.id} className="wrap-anywhere">
                {certificate.sans?.[0] ?? certificate.subject}
              </li>
            ))}
          </ul>
          {onManage ? (
            <Button type="button" size="sm" className="w-fit" onClick={() => onManage(came.map((c) => "certificate/" + c.id))}>
              {t("certificates.cameBack.action")}
            </Button>
          ) : null}
        </>
      ) : null}
      {error ? <p className="text-status-warning">{error}</p> : null}
    </section>
  );
}

/** Creates the identity of each certificate under its new owner and reports how many failed. */
export async function manageCameBack(certificates: Certificate[], ownerID: string): Promise<number> {
  let failed = 0;
  for (const certificate of certificates) {
    const name = certificate.sans?.[0] ?? certificate.subject.replace(/^CN=/, "");
    try {
      await api.createIdentity({ kind: "x509_certificate", name, owner_id: ownerID }, `came-back-${certificate.id}-${ownerID}`);
    } catch {
      failed++;
    }
  }
  return failed;
}
