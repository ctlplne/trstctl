import { ApiError, newIdempotencyKey } from "@/lib/apiTransport";

export type RevocationApproval = { requestId: string; status: string; closed: boolean };

const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const closedStatuses = ["denied", "expired", "superseded", "consumed", "drifted"];

/** The approval request that a refused revocation waits for, or that ended. A
 * revocation of one or more certificates or identities asks one second person to
 * approve exactly the named set. */
export function revocationApproval(error: unknown): RevocationApproval | null {
  if (!(error instanceof ApiError) || error.status !== 403) return null;
  try {
    const body = JSON.parse(error.body) as Record<string, unknown>;
    if (
      (body.code !== "certificate_approval_required" && body.code !== "approval_denied") ||
      typeof body.approval_request_id !== "string" ||
      !uuid.test(body.approval_request_id) ||
      typeof body.approval_status !== "string"
    )
      return null;
    return { requestId: body.approval_request_id, status: body.approval_status, closed: closedStatuses.includes(body.approval_status) };
  } catch {
    return null;
  }
}

/** One Idempotency-Key per revocation command. The same selection and reason keep
 * their key until the command is done or its approval ended, so the repeat after
 * the approval is the same command and runs once. */
export class RevocationCommand {
  private signature = "";
  private key = "";

  keyFor(signature: string): string {
    if (!this.key || this.signature !== signature) {
      this.signature = signature;
      this.key = newIdempotencyKey();
    }
    return this.key;
  }

  renew(): void {
    this.key = "";
  }
}
