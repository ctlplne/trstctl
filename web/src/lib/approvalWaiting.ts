// A step that waits for another person is a state, not a failure. The server's
// refusal names the request; these read it, so that no page shows its raw form.

type WaitingProblem = {
  detail?: unknown;
  server_detail?: unknown;
  approval_request_id?: unknown;
  approval_status?: unknown;
  deciders?: unknown;
};

export type ApprovalWaiting = { requestId: string; deciders: string[] };

const uuid = /[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/i;
const namedInText = /approval_required\S*[^]*?request_id=([0-9a-f-]{36})/i;

/** readWaiting reads a problem body that says a step waits for an approval, or
 * null for every other refusal, one that nobody can approve any more included. */
export function readWaiting(body: string): ApprovalWaiting | null {
  let problem: WaitingProblem;
  try {
    problem = JSON.parse(body) as WaitingProblem;
  } catch {
    return null;
  }
  if (!problem || typeof problem !== "object") return null;
  const status = problem.approval_status;
  if (typeof status === "string" && status !== "pending" && status !== "approved") return null;
  const text = typeof problem.server_detail === "string" ? problem.server_detail : problem.detail;
  const fromText = typeof text === "string" ? namedInText.exec(text)?.[1] : undefined;
  const id = typeof problem.approval_request_id === "string" ? problem.approval_request_id : fromText;
  if (!id || !uuid.test(id)) return null;
  // An approved request that still refuses is a failure with its own words.
  if (status === "approved") return null;
  const deciders = Array.isArray(problem.deciders) ? problem.deciders.filter((name): name is string => typeof name === "string") : [];
  return { requestId: id, deciders };
}

/** waitingRequestID is the request that a thrown refusal waits for, or null. */
export function waitingRequestID(cause: unknown): string | null {
  const body = (cause as { body?: unknown } | null)?.body;
  if (typeof body === "string") return readWaiting(body)?.requestId ?? null;
  return cause instanceof Error ? (namedInText.exec(cause.message)?.[1] ?? null) : null;
}

/** approvalRequestHref opens the request on the Approvals page. */
export function approvalRequestHref(requestId: string): string {
  return `/approvals?request=${encodeURIComponent(requestId)}`;
}

const waitingSentence = /\(request ([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\)/i;

/** waitingRequestInText finds the request in the console's own waiting
 * sentence, which every page shows as the refusal's text. */
export function waitingRequestInText(text: string): string | null {
  return waitingSentence.exec(text)?.[1] ?? null;
}
