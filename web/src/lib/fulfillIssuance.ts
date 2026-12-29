import { api, ApiError, type IssuanceRequest } from "@/lib/api";
import { translateNow } from "@/i18n/I18nProvider";

/** Signs the certificate of an approved request and waits until the inventory has it. It is the
 * one way every screen goes from an approved request to a certificate. */
export async function fulfillApprovedRequest(item: IssuanceRequest): Promise<IssuanceRequest> {
  const prepared = await api.prepareIssuanceRequest(item.id);
  if (prepared.identity.status === "issuance_failed" || prepared.identity.status === "issuance_unconfirmed") {
    throw new Error(
      translateNow(prepared.identity.status === "issuance_failed" ? "identities.application.state.failed" : "identities.application.state.unconfirmed"),
    );
  }
  if (prepared.identity.status !== "issued" && prepared.identity.status !== "issuing") {
    await api.transitionIdentity(
      prepared.identity.id,
      "issued",
      `fulfill approved issuance request ${item.id}`,
      prepared.csr_pem,
      prepared.issue_idempotency_key,
    );
  }
  let lastError: unknown = null;
  for (let attempt = 0; attempt < 8; attempt += 1) {
    try {
      return await api.completeIssuanceRequest(item.id);
    } catch (err) {
      lastError = err;
      if (!(err instanceof ApiError) || err.status !== 409 || attempt === 7) throw err;
      await new Promise<void>((resolve) => window.setTimeout(resolve, 350));
    }
  }
  throw lastError ?? new Error("certificate evidence did not arrive");
}
