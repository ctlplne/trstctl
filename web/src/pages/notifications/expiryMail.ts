import type { Notification } from "@/lib/api";

type Reference = { id: string; certificate: string; delivery: string };

export function expiryMailReference(params: URLSearchParams): Reference | null {
  const one = (name: string) => {
    const values = params.getAll(name);
    return values.length === 1 ? values[0] : undefined;
  };
  const id = one("expiry"),
    certificate = one("certificate"),
    delivery = one("delivery");
  if (!id || !/^[1-9][0-9]{0,15}$/.test(id) || Number(id) > 2 ** 52) return null;
  if (!certificate || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(certificate) || certificate === "00000000-0000-0000-0000-000000000000") return null;
  if (!delivery || !/^[0-9a-f]{64}$/.test(delivery)) return null;
  return { id, certificate, delivery: "notification.delivery:" + delivery };
}

// Several warnings may share a subject, serial or even the same leaf. Never
// infer the requested message from the inbox page or from the next reply.
export function confirmedExpiryMail(ref: Reference | null, tenant: string | undefined, row: Notification | null): Notification | null {
  if (!ref || !tenant || !row || row.id !== ref.id || row.tenant_id !== tenant || row.certificate_id !== ref.certificate) return null;
  if (row.kind !== "certificate.expiry" || !["notification.expiry", "notification.expiry_owner"].includes(row.destination)) return null;
  if (
    !Array.isArray(row.deliveries) ||
    !row.deliveries.some((r) => r?.channel === "email" && r.id === ref.delivery && Number.isFinite(Date.parse(r.delivered_at)))
  )
    return null;
  return row;
}
