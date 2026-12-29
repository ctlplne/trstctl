// Shared HTTP and browser authority state for startup and lazy route clients.
import { readWaiting } from "@/lib/approvalWaiting";
import { translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { editConflictReviewer, readConflict, rememberedRecord, rememberRevisions, type EditRecord } from "@/lib/editConflict";
import { forgetUnsavedInput, savesInput } from "@/lib/leaveGuard";

export class UnauthorizedError extends Error {
  /** why is the server's sentence when the identity provider ended the sign-in. */
  why?: string;
  constructor(why?: string) {
    super(translateNow("session.ended.notSent"));
    this.name = "UnauthorizedError";
    this.why = why;
  }
}

function providerEnded(body: string): string | undefined {
  try {
    const problem = JSON.parse(body) as { error?: string; detail?: string };
    return problem.error === "provider_ended_sign_in" ? problem.detail : undefined;
  } catch {
    return undefined;
  }
}

/** apiErrorMessage turns a failed response into the sentence a page shows. The
 * server answers refusals with RFC 9457 problem+json whose `detail` names the
 * exact prerequisite and remedy (for example which DNS-01 provider config or
 * custody setting an endpoint lifecycle needs). Showing only "request failed
 * (422)" threw that guidance away, so a refused preview looked like an outage.
 * The status stays in the message; a body without a usable detail keeps the
 * generic wording. */
export function apiErrorMessage(status: number, body: string, retryAfterSeconds?: number): string {
  if (status === 429) return `rate limited (429)${retryAfterSeconds != null ? ` — retry in ${retryAfterSeconds}s` : ""}`;
  const generic = `request failed (${status})`;
  const trimmed = (body ?? "").trim();
  if (!trimmed.startsWith("{")) return generic;
  try {
    const parsed = JSON.parse(trimmed) as { detail?: unknown; title?: unknown };
    const detail = typeof parsed.detail === "string" ? parsed.detail.trim() : "";
    const title = typeof parsed.title === "string" ? parsed.title.trim() : "";
    const text = detail || title;
    if (!text) return generic;
    return `${text} (HTTP ${status})`;
  } catch {
    return generic;
  }
}

export class ApiError extends Error {
  status: number;
  body: string;
  /** retryAfterSeconds is set for a 429 when the server sends Retry-After, so the UI
   * can surface a concrete "try again in N seconds" hint instead of a bare failure
   * (SURFACE-007; the server emits Retry-After on rate-limit at api.go). */
  retryAfterSeconds?: number;
  constructor(status: number, body: string, retryAfterSeconds?: number) {
    super(apiErrorMessage(status, body, retryAfterSeconds));
    this.name = "ApiError";
    this.status = status;
    this.body = body;
    this.retryAfterSeconds = retryAfterSeconds;
  }
  /** isRateLimited is a convenience for the UI's special-case path. */
  get isRateLimited(): boolean {
    return this.status === 429;
  }
}

/** A change that the server refused, with the sentence that says why. */
export const changeRefusedEventName = "trstctl:change-refused";

const roleNameKeys: Partial<Record<string, MessageKey>> = {
  viewer: "access.role.viewer",
  "ra-officer": "access.role.raOfficer",
  "secrets-reader": "access.role.secretsReader",
  "secrets-developer": "access.role.secretsDeveloper",
  auditor: "access.role.auditor",
  operator: "access.role.operator",
};

/** The server names the right that a request lacked. A person asks for a role, from an
 * administrator, so the sentence that the console shows says that. */
function inRoleWords(body: string): string {
  try {
    const problem = JSON.parse(body) as { suggested_role?: unknown; permission_summary?: unknown; detail?: string };
    if (typeof problem.suggested_role !== "string" || typeof problem.permission_summary !== "string") return body;
    const role = translateNow(roleNameKeys[problem.suggested_role] ?? "access.role.admin");
    return JSON.stringify({ ...problem, detail: translateNow("access.denied.askForRole", { action: problem.permission_summary, role }) });
  } catch {
    return body;
  }
}

/** A step that waits for an approval says so in words: who can decide it and
 * which request it is. The server's own text stays in the body for code. */
function inApprovalWords(body: string): string {
  const waiting = readWaiting(body);
  if (!waiting) return body;
  const problem = JSON.parse(body) as { detail?: string };
  const detail =
    waiting.deciders.length > 0
      ? translateNow("approval.waiting.named", { who: waiting.deciders.join(", "), id: waiting.requestId })
      : translateNow("approval.waiting.unnamed", { id: waiting.requestId });
  return JSON.stringify({ ...problem, detail, server_detail: problem.detail, approval_request_id: waiting.requestId });
}

/** The event that says the server no longer knows this browser session. The auth layer listens and
 * sends the person to the sign-in page. */
export const sessionEndedEventName = "trstctl:session-ended";
/** The same person signed in again: reads that failed can be asked again. */
export const sessionResumedEventName = "trstctl:session-resumed";

/** RequestTimeoutError is a read that the server did not answer in time. A person can ask again;
 * the query layer does not repeat it on its own, so a page shows the failure after one wait. */
export class RequestTimeoutError extends ApiError {
  constructor() {
    super(0, translateNow("api.requestTimeout"));
    this.name = "RequestTimeoutError";
    this.message = this.body;
  }
}

/** ServerUnreachableError is a request that never got an answer: the server is down, or the network is. The
 * browser's own words for it ("Failed to fetch") say nothing a person can use. It stays a TypeError, as
 * fetch raises it, so that code which treats a lost answer as uncertain keeps doing so. */
export class ServerUnreachableError extends TypeError {
  constructor() {
    super(translateNow("api.unreachable"));
    this.name = "ServerUnreachableError";
  }
}

/** How long a read waits for the server. A change is not bounded here: it may run as long as the work needs. */
export const readTimeoutMs = 30_000;

/** ReauthenticationRequiredError is the server's step-up challenge (A277,
 * RFC 9470): the action needs a sign-in no older than maxAgeSeconds. The
 * page answers it with a fresh sign-in and a retry; it is not a signed-out
 * session, so the auth layer keeps the current one. */
export class ReauthenticationRequiredError extends ApiError {
  maxAgeSeconds: number;
  constructor(body: string, maxAgeSeconds: number) {
    super(401, body);
    this.name = "ReauthenticationRequiredError";
    this.maxAgeSeconds = maxAgeSeconds;
  }
}

/** stepUpChallenge reads a WWW-Authenticate header's RFC 9470 challenge, or
 * null when the 401 is an ordinary missing or expired session. */
export function stepUpChallenge(header: string | null): { maxAgeSeconds: number } | null {
  if (!header || !/error="insufficient_user_authentication"/.test(header)) return null;
  const maxAge = /max_age="?(\d+)"?/.exec(header);
  return { maxAgeSeconds: maxAge ? Number(maxAge[1]) : 0 };
}

/** Authorization refusals need an explicit session or permission change, not
 * automatic transport retries. Keep them visible to the query layer. */
export function isAccessDenied(error: unknown): boolean {
  return error instanceof UnauthorizedError || (error instanceof ApiError && (error.status === 401 || error.status === 403));
}

/** parseRetryAfter reads a Retry-After header (RFC 7231: either delta-seconds or an
 * HTTP-date) into seconds, or undefined when absent/unparseable. */
function parseRetryAfter(h: string | null): number | undefined {
  if (!h) return undefined;
  const secs = Number(h);
  if (Number.isFinite(secs)) return Math.max(0, Math.round(secs));
  const when = Date.parse(h);
  if (!Number.isNaN(when)) return Math.max(0, Math.round((when - Date.now()) / 1000));
  return undefined;
}

function isUnsafeMethod(method: string | undefined): boolean {
  const m = (method ?? "GET").toUpperCase();
  return m !== "GET" && m !== "HEAD" && m !== "OPTIONS" && m !== "TRACE";
}

function readCookie(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  const prefix = `${name}=`;
  for (const part of document.cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) return decodeURIComponent(trimmed.slice(prefix.length));
  }
  return undefined;
}

// Exported for the audit-export workflow, which issues a blob fetch rather
// than a JSON request and so cannot go through req<T> (epic J1).
export function csrfHeaders(method: string | undefined): Record<string, string> {
  if (!isUnsafeMethod(method)) return {};
  const token = readCookie("trstctl_csrf");
  return token ? { "X-CSRF-Token": token } : {};
}

/** Preview transport isolation (mirrors probectl's demo model): while preview
 * mode is active, the client refuses EVERY server call before fetch — the
 * showcase runs entirely in the browser, so a hosted demo bundle can never
 * leak a request. The demo host's Worker 404s /api/* as belt-and-suspenders;
 * this is the wall. Set by AuthProvider on preview start/stop. */
let previewTransportIsolated = false;
export function setPreviewTransportIsolation(isolated: boolean): void {
  previewTransportIsolated = isolated;
}

// The machine-login exchange is intentionally public because the submitted
// machine credential is what authenticates the workload. The server still
// needs an explicit tenant lookup hint before it can choose a verifier. The
// browser may use only the tenant returned by /auth/me; it never accepts this
// value from a route, query string, form field, or the machine credential.
let authenticatedBrowserTenantID = "";
export function setAuthenticatedBrowserTenantID(tenantID: string | null | undefined): void {
  authenticatedBrowserTenantID = tenantID?.trim() ?? "";
}

/** Read the preview-isolation wall. A reader rather than an exported binding,
 * so this module stays the only writer (epic J1's audit download needs to
 * honor the same wall without being able to lower it). */
export function previewTransportIsIsolated(): boolean {
  return previewTransportIsolated;
}

const previewFixturesCompiled = import.meta.env.DEV || import.meta.env.VITE_TRSTCTL_DEMO === "1";

// The query the console was opened with, kept for preview reads: a redirect
// (a built bundle's /styleguide, say) can drop it before the first read, and a
// preview read may choose its fixtures from it (MSP-1's white-labeled tenant,
// ?preview_brand=msp). Always empty in the ordinary product build.
const previewLaunchSearch = previewFixturesCompiled && typeof window !== "undefined" ? window.location.search : "";

export function previewRefusal(): ApiError {
  const refusal = new ApiError(0, translateNow("preview.transportIsolated"));
  refusal.message = refusal.body;
  return refusal;
}

async function previewResponse(method: string): Promise<unknown> {
  // This branch is a compile-time constant. Vite removes both the import and
  // its chunk from the ordinary embedded product build; dev and the explicit
  // demo build retain it.
  if (previewFixturesCompiled) {
    const { previewRead } = await import("./previewData");
    const response = previewRead(method, previewLaunchSearch);
    if (response.matched) return response.value;
  }
  throw previewRefusal();
}

// Exported for the estate-shape workflow module (H1/H2/H4/I1), which must go
// through this same bounded transport.
export async function req<T>(path: string, init?: RequestInit, keepReceived = false): Promise<T> {
  if (previewTransportIsolated) {
    // api methods are intercepted before reaching req. Keep this second wall
    // for direct/internal callers and future code that accidentally bypasses
    // the exported client wrapper.
    throw previewRefusal();
  }
  const method = init?.method;
  // A read that the server never answers would leave its page waiting for ever.
  const limit = isUnsafeMethod(method) ? undefined : new AbortController();
  let timedOut = false;
  const timer = limit
    ? setTimeout(() => {
        timedOut = true;
        limit.abort();
      }, readTimeoutMs)
    : undefined;
  const caller = init?.signal;
  if (limit && caller instanceof AbortSignal) {
    if (caller.aborted) limit.abort(caller.reason);
    else caller.addEventListener("abort", () => limit.abort(caller.reason), { once: true });
  }
  let res: Response;
  try {
    res = await fetch(path, {
      credentials: "include",
      ...init,
      ...(limit ? { signal: limit.signal } : {}),
      headers: { Accept: "application/json", ...csrfHeaders(method), ...(init?.headers ?? {}) },
    });
  } catch (error) {
    if (timedOut) throw new RequestTimeoutError();
    if (error instanceof TypeError) throw new ServerUnreachableError();
    throw error;
  } finally {
    clearTimeout(timer);
  }
  if (res.status === 401) {
    const challenge = stepUpChallenge(res.headers.get("WWW-Authenticate"));
    if (challenge) throw new ReauthenticationRequiredError(await res.text(), challenge.maxAgeSeconds);
    // The auth layer asks the person to sign in again over the page, which keeps its input.
    if (!path.startsWith("/auth/") && typeof window !== "undefined") window.dispatchEvent(new Event(sessionEndedEventName));
    throw new UnauthorizedError(path === "/auth/me" ? providerEnded(await res.text()) : undefined);
  }
  if (res.status === 429) {
    // Rate limited: surface Retry-After so the UI can show a concrete retry hint
    // (SURFACE-007). The server emits Retry-After on its per-tenant bulkhead/limit.
    throw new ApiError(429, await res.text(), parseRetryAfter(res.headers.get("Retry-After")));
  }
  if (res.status === 403) {
    const refusal = new ApiError(403, inApprovalWords(inRoleWords(await res.text())));
    // A page may draw this itself. A change that is refused is said aloud in any case,
    // so that no button ever does nothing without a word.
    if (isUnsafeMethod(method)) window.dispatchEvent(new CustomEvent(changeRefusedEventName, { detail: refusal.message }));
    throw refusal;
  }
  if (!res.ok) throw new ApiError(res.status, await res.text());
  if (res.status === 204) return undefined as T;
  if (!keepReceived) {
    const answer = (await res.json()) as T;
    rememberRevisions(answer);
    return answer;
  }
  const received = await res.text();
  return { ...(JSON.parse(received) as object), received } as T;
}

/** newIdempotencyKey returns a fresh key so a retried mutation cannot execute
 * twice (AN-5). */
export function newIdempotencyKey(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) return crypto.randomUUID();
  return `idem-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

/** mutate issues a state-changing request with an optional JSON body and an
 * Idempotency-Key. A body that carries edit_revision sends it as If-Match, so that a save made
 * from an older copy of the record is not applied over somebody else's change. */
export async function mutate<T>(
  method: string,
  path: string,
  body?: unknown,
  idempotencyKey = newIdempotencyKey(),
  reviewedBy?: { tenant_id: string; subject: string },
  signal?: AbortSignal,
): Promise<T> {
  const { edit_revision: revision, ...fields } = (body ?? {}) as EditRecord;
  const sent = typeof revision === "string" ? revision : "";
  try {
    const answer = await req<T>(path, {
      method,
      signal,
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": idempotencyKey,
        ...(sent ? { "If-Match": `"${sent}"` } : {}),
        ...(reviewedBy ? { "X-Tenant-ID": reviewedBy.tenant_id, "X-Trstctl-Expected-Subject": encodeURIComponent(reviewedBy.subject) } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(revision === undefined ? body : fields),
    });
    if (savesInput(method, path)) forgetUnsavedInput();
    return answer;
  } catch (error) {
    const conflict = sent && error instanceof ApiError && error.status === 409 ? readConflict(error.body) : null;
    const review = editConflictReviewer();
    if (!conflict || !review) throw error;
    const chosen = await review({ ...conflict, yours: fields, base: rememberedRecord(sent) });
    if (!chosen) throw error;
    rememberRevisions(conflict.current);
    return mutate<T>(method, path, { ...chosen, edit_revision: conflict.current?.edit_revision }, newIdempotencyKey(), reviewedBy, signal);
  }
}

/** A public mutation whose tenant hint comes only from the authenticated
 * browser session. Refuse before serializing or sending a credential when the
 * session tenant has not been resolved. The server still authenticates the
 * credential and rejects a tenant/MAC mismatch. */
export function mutateForAuthenticatedBrowserTenant<T>(path: string, body: unknown, idempotencyKey = newIdempotencyKey()): Promise<T> {
  if (!authenticatedBrowserTenantID) {
    return Promise.reject(new ApiError(0, "The browser session has no verified tenant. Reload and sign in before testing a machine credential."));
  }
  return req<T>(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Idempotency-Key": idempotencyKey,
      "X-Tenant-ID": authenticatedBrowserTenantID,
    },
    body: JSON.stringify(body),
  });
}

/** One stable wrapper per API method keeps normal query function identities
 * unchanged. In preview, only methods explicitly present in previewData can
 * resolve; mutations and unmodeled reads fail before liveApi can reach req or
 * fetch. */
export function createPreviewAwareApi<T extends object>(implementation: T): T {
  const wrapped: Record<string, (...args: unknown[]) => Promise<unknown>> = {};
  for (const [method, candidate] of Object.entries(implementation)) {
    const invoke = candidate as (...args: unknown[]) => Promise<unknown>;
    wrapped[method] = (...args: unknown[]) => (previewTransportIsolated ? previewResponse(method) : invoke(...args));
  }
  return wrapped as unknown as T;
}
