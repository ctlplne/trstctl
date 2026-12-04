import http from "node:http";
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { createHash, createPrivateKey, randomBytes, scryptSync, sign, timingSafeEqual } from "node:crypto";

const host = process.env.OIDC_HOST || "127.0.0.1";
const port = Number(process.env.OIDC_PORT || "18081");
const issuer = process.env.OIDC_ISSUER || `http://${host}:${port}`;
const clientID = process.env.OIDC_CLIENT_ID || "trstctl-local-eval-ui";
const configuredRedirectURI = process.env.OIDC_REDIRECT_URI;
const tenant = process.env.OIDC_TENANT || "11111111-1111-4111-8111-111111111111";
const usersPath = process.env.OIDC_USERS_FILE || "";
const keyID = process.env.OIDC_KEY_ID || "trstctl-local-eval-idp";
const keyPath = process.env.OIDC_PRIVATE_KEY || "/local-oidc/idp-private.pem";
const jwksPath = process.env.OIDC_JWKS || "/local-oidc/jwks.json";
const authorizationCodeTTL = 2 * 60 * 1000;
const maxAuthorizationCodes = 256;
const maxFormBytes = 16 * 1024;

if (!configuredRedirectURI) {
  throw new Error("OIDC_REDIRECT_URI is required; the local IdP must allow exactly one callback");
}
const callbackOrigin = new URL(configuredRedirectURI).origin;

const privateKey = createPrivateKey(readFileSync(keyPath, "utf8"));
const jwks = readFileSync(jwksPath, "utf8");
const authorizationCodes = new Map();
const loginChallenges = new Map();
const loginChallengeTTL = 2 * 60 * 1000;
const maxLoginChallenges = 256;
const idpSessions = new Map();
const idpSessionTTL = 60 * 60 * 1000;
const maxIdpSessions = 256;
let tenantUsers = [];
if (usersPath) {
  // Checks and reads the same open file (no swap between check and read; no symlink).
  const fd = openSync(usersPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  let document;
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || (info.mode & 0o077) !== 0) throw new Error("OIDC_USERS_FILE must be a private regular file (0600)");
    document = JSON.parse(readFileSync(fd, "utf8"));
  } finally {
    closeSync(fd);
  }
  if (document.version !== 1 || document.tenant !== tenant || !Array.isArray(document.users) || document.users.length < 1) {
    throw new Error("OIDC_USERS_FILE has an invalid tenant or identity roster");
  }
  const seen = new Set();
  tenantUsers = document.users.map((user) => {
    const salt = Buffer.from(user.salt || "", "base64url");
    const verifier = Buffer.from(user.password_hash || "", "base64url");
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(user.subject || "") ||
        typeof user.email !== "string" || typeof user.name !== "string" ||
        salt.length !== 16 || verifier.length !== 32 || seen.has(user.subject)) {
      throw new Error("OIDC_USERS_FILE has an invalid or duplicate identity");
    }
    seen.add(user.subject);
    return { subject: user.subject, email: user.email, name: user.name, salt, verifier };
  });
}

// Provider-operator sign-in (opt-in). A licensed deployment's provider plane
// accepts bearer tokens from an offline-pinned IdP that carries role and MFA
// claims. This local IdP mints such a token for exactly one registered provider
// client when OIDC_PROVIDER_CLIENT_ID is set: GET /provider/sign-in shows who
// you are signing in as and a single-use form; POST /provider/token with that
// form's nonce and the generated provider operator password returns the bearer.
// This IdP is a loopback-only evaluation stand-in, never an internet identity. Provider
// routes answer only to the issuer Host (127.0.0.1 / localhost), not to any other name.
const providerClientID = process.env.OIDC_PROVIDER_CLIENT_ID || "";
const providerSubject = process.env.OIDC_PROVIDER_SUBJECT || "provider-admin";
const providerEmail = process.env.OIDC_PROVIDER_EMAIL || "provider-admin@trstctl.local";
const providerName = process.env.OIDC_PROVIDER_NAME || "Provider Admin";
const providerRoles = (process.env.OIDC_PROVIDER_ROLES || "provider-admin").split(",").map((r) => r.trim()).filter(Boolean);
const providerMFA = (process.env.OIDC_PROVIDER_MFA || "mfa").split(",").map((r) => r.trim()).filter(Boolean);
// OIDC_PROVIDER_OPERATORS registers further operator identities as
// "subject:email:role[+role]" entries separated by ";" (for example
// "op-2:op-2@trstctl.local:provider-operator"), so a lab can prove delegation
// and refusal between operators. The default identity above is always first.
const providerOperators = [{ subject: providerSubject, email: providerEmail, name: providerName, roles: providerRoles }];
for (const entry of (process.env.OIDC_PROVIDER_OPERATORS || "").split(";").map((e) => e.trim()).filter(Boolean)) {
  const [subject, email, roles] = entry.split(":");
  if (!subject || !email || !roles) throw new Error(`OIDC_PROVIDER_OPERATORS entry must be subject:email:role[+role]: ${entry}`);
  providerOperators.push({ subject, email, name: subject, roles: roles.split("+").map((r) => r.trim()).filter(Boolean) });
}
// A registered provider client also needs OIDC_PROVIDER_VERIFIER_FILE, a private
// (0600) {version, salt, password_hash} scrypt verifier made by oidc-usergen.mjs;
// /provider/token asks for that password (C0538).
let providerSalt = null;
let providerVerifier = null;
if (providerClientID) {
  const verifierPath = process.env.OIDC_PROVIDER_VERIFIER_FILE || "";
  if (!verifierPath) throw new Error("OIDC_PROVIDER_VERIFIER_FILE is required when OIDC_PROVIDER_CLIENT_ID is set");
  const fd = openSync(verifierPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || (info.mode & 0o077) !== 0) throw new Error("OIDC_PROVIDER_VERIFIER_FILE must be a private regular file (0600)");
    const document = JSON.parse(readFileSync(fd, "utf8"));
    providerSalt = Buffer.from(document.salt || "", "base64url");
    providerVerifier = Buffer.from(document.password_hash || "", "base64url");
  } finally {
    closeSync(fd);
  }
  if (providerSalt.length !== 16 || providerVerifier.length !== 32) throw new Error("OIDC_PROVIDER_VERIFIER_FILE is invalid");
}
const providerSignInNonces = new Map();
const providerNonceTTL = 5 * 60 * 1000;
const maxProviderNonces = 256;

function b64url(input) {
  return Buffer.from(input).toString("base64url");
}

function responseHeaders(contentType) {
  return {
    "content-type": contentType,
    "cache-control": "no-store",
    pragma: "no-cache",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    // Chromium checks form-action against every redirect in the submission.
    // The code response must travel from this IdP to its one registered client.
    "content-security-policy": `default-src 'none'; form-action 'self' ${callbackOrigin}; frame-ancestors 'none'`,
  };
}

function json(res, status, body) {
  const raw = JSON.stringify(body);
  res.writeHead(status, { ...responseHeaders("application/json"), "content-length": Buffer.byteLength(raw) });
  res.end(raw);
}

function redirect(res, location, extraHeaders = {}) {
  res.writeHead(302, { ...responseHeaders("text/plain; charset=utf-8"), location, ...extraHeaders });
  res.end();
}

function signIDToken(claims) {
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: keyID }));
  const payload = b64url(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const signature = sign("RSA-SHA256", Buffer.from(signingInput), privateKey).toString("base64url");
  return `${signingInput}.${signature}`;
}

function constantTimeEqual(left, right) {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

function cleanupExpiredCodes(now = Date.now()) {
  for (const [code, record] of authorizationCodes) {
    if (now - record.createdAt > authorizationCodeTTL) authorizationCodes.delete(code);
  }
}

function cleanupExpiredLoginChallenges(now = Date.now()) {
  for (const [challenge, record] of loginChallenges) {
    if (now - record.createdAt > loginChallengeTTL) loginChallenges.delete(challenge);
  }
}

function cleanupExpiredIdpSessions(now = Date.now()) {
  for (const [cookie, record] of idpSessions) {
    if (now - record.createdAt > idpSessionTTL) idpSessions.delete(cookie);
  }
}

function idpSession(req) {
  cleanupExpiredIdpSessions();
  const raw = (req.headers.cookie || "").split(";").map((part) => part.trim());
  const cookie = raw.find((part) => part.startsWith("trstctl_local_idp_session="));
  const value = cookie?.slice("trstctl_local_idp_session=".length) || "";
  return /^[A-Za-z0-9_-]{43}$/.test(value) ? idpSessions.get(value) : undefined;
}

async function readForm(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxFormBytes) throw new Error("request_too_large");
    chunks.push(chunk);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

function authorize(url, res) {
  const redirectURI = url.searchParams.get("redirect_uri") || "";
  const requestedClientID = url.searchParams.get("client_id") || "";
  const responseType = url.searchParams.get("response_type") || "";
  const scope = (url.searchParams.get("scope") || "").split(/\s+/);
  const state = url.searchParams.get("state") || "";
  const nonce = url.searchParams.get("nonce") || "";
  const codeChallenge = url.searchParams.get("code_challenge") || "";
  const codeChallengeMethod = url.searchParams.get("code_challenge_method") || "";

  // Never redirect an error to an untrusted URL. The local evaluator has one
  // client and one callback, so an exact allowlist is both simpler and safer.
  if (redirectURI !== configuredRedirectURI) {
    return json(res, 400, { error: "invalid_request", error_description: "redirect_uri is not allowed" });
  }
  if (requestedClientID !== clientID || responseType !== "code" || !scope.includes("openid")) {
    return json(res, 400, { error: "invalid_request", error_description: "client_id, response_type=code, and openid scope are required" });
  }
  if (!state || !nonce) {
    return json(res, 400, { error: "invalid_request", error_description: "state and nonce are required" });
  }
  if (codeChallengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
    return json(res, 400, { error: "invalid_request", error_description: "PKCE S256 is required" });
  }

  cleanupExpiredLoginChallenges();
  if (!tenantUsers.length) return json(res, 503, { error: "temporarily_unavailable", error_description: "local evaluator users are not provisioned" });
  // N0304: a full map drops its oldest challenge (Map keeps insertion order)
  // instead of refusing new sign-ins until the entries expire.
  while (loginChallenges.size >= maxLoginChallenges) {
    loginChallenges.delete(loginChallenges.keys().next().value);
  }
  const challenge = randomBytes(32).toString("base64url");
  loginChallenges.set(challenge, {
    clientID,
    redirectURI,
    state,
    nonce,
    codeChallenge,
    createdAt: Date.now(),
  });
  return html(res, 200, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Evaluation operator sign-in</title></head><body>
<main><h1>Evaluation operator sign-in</h1><p>Enter your own operator ID and password. Each custodian must sign in separately.</p>
<form method="post" action="/authorize"><input type="hidden" name="login_challenge" value="${challenge}">
<label>Operator ID <input name="subject" autocomplete="username" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<button type="submit">Sign in</button></form></main></body></html>`);
}

async function finishAuthorize(req, res) {
  let form;
  try { form = await readForm(req); }
  catch { return json(res, 413, { error: "invalid_request", error_description: "sign-in request is too large" }); }
  cleanupExpiredLoginChallenges();
  const challenge = form.get("login_challenge") || "";
  const record = loginChallenges.get(challenge);
  loginChallenges.delete(challenge);
  if (!record || Date.now() - record.createdAt > loginChallengeTTL) {
    return json(res, 400, { error: "invalid_request", error_description: "sign-in challenge is missing, used, or expired" });
  }
  const user = tenantUsers.find((candidate) => candidate.subject === form.get("subject"));
  const salt = user?.salt || Buffer.alloc(16);
  const expected = user?.verifier || Buffer.alloc(32);
  const password = Buffer.from(form.get("password") || "", "utf8");
  const calculated = scryptSync(password, salt, 32);
  password.fill(0);
  const valid = user && timingSafeEqual(calculated, expected);
  calculated.fill(0);
  if (!valid) {
    return html(res, 401, '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign-in refused</title></head><body><h1>Sign-in refused</h1><p>Check your operator ID and password, then return to trstctl to start a new sign-in.</p></body></html>');
  }
  cleanupExpiredCodes();
  if (authorizationCodes.size >= maxAuthorizationCodes) return json(res, 503, { error: "temporarily_unavailable" });
  cleanupExpiredIdpSessions();
  if (idpSessions.size >= maxIdpSessions) return json(res, 503, { error: "temporarily_unavailable" });
  const code = randomBytes(32).toString("base64url");
  const sid = randomBytes(32).toString("base64url");
  const cookie = randomBytes(32).toString("base64url");
  idpSessions.set(cookie, { user, sid, challenge: randomBytes(32).toString("base64url"), createdAt: Date.now() });
  authorizationCodes.set(code, { ...record, user, sid });
  const target = new URL(record.redirectURI);
  target.searchParams.set("code", code);
  target.searchParams.set("state", record.state);
  const secure = issuer.startsWith("https://") ? "; Secure" : "";
  return redirect(res, target.toString(), {
    "set-cookie": `trstctl_local_idp_session=${cookie}; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600${secure}`,
  });
}

async function exchange(req, res) {
  let form;
  try {
    form = await readForm(req);
  } catch {
    return json(res, 413, { error: "invalid_request", error_description: "token request is too large" });
  }
  const code = form.get("code") || "";
  const record = authorizationCodes.get(code);
  // Consume an opaque code exactly once, including on a bad verifier. An
  // attacker cannot safely probe one code repeatedly and a browser retry cannot
  // accidentally mint a second session credential.
  authorizationCodes.delete(code);

  if (!record || Date.now() - record.createdAt > authorizationCodeTTL) {
    return json(res, 400, { error: "invalid_grant" });
  }
  if (
    form.get("grant_type") !== "authorization_code" ||
    form.get("client_id") !== record.clientID ||
    form.get("redirect_uri") !== record.redirectURI
  ) {
    return json(res, 400, { error: "invalid_grant" });
  }
  const codeVerifier = form.get("code_verifier") || "";
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(codeVerifier)) {
    return json(res, 400, { error: "invalid_grant" });
  }
  const calculatedChallenge = createHash("sha256").update(codeVerifier).digest("base64url");
  if (!constantTimeEqual(calculatedChallenge, record.codeChallenge)) {
    return json(res, 400, { error: "invalid_grant" });
  }

  const now = Math.floor(Date.now() / 1000);
  const idToken = signIDToken({
    iss: issuer,
    aud: clientID,
    sub: record.user.subject,
    sid: record.sid,
    email: record.user.email,
    name: record.user.name,
    tenant,
    nonce: record.nonce,
    iat: now,
    exp: now + 3600,
  });
  return json(res, 200, { id_token: idToken, token_type: "Bearer", expires_in: 3600 });
}

// This is a loopback evaluation IdP, so a stock client can obtain a real signed
// logout assertion for the exact separately authenticated IdP browser session.
// The private signing key never leaves this fixture. A lost response can fetch
// the same signed assertion, while a changed scope cannot reuse its challenge.
function logoutTokenPage(req, res) {
  const session = idpSession(req);
  if (!session) return json(res, 401, { error: "login_required" });
  return html(res, 200, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Evaluation IdP logout</title></head><body>
<main><h1>Evaluation IdP logout assertion</h1><p>Signed for the current authenticated IdP session. Post the returned assertion to the local trstctl back-channel endpoint with a stock client.</p>
<form method="post" action="/backchannel/logout-token"><input type="hidden" name="logout_challenge" value="${session.challenge}">
<label>Scope <select name="scope"><option value="sid">This IdP session</option><option value="both">This subject and IdP session</option><option value="subject">All older sessions for this subject</option></select></label>
<button type="submit">Create signed logout assertion</button></form></main></body></html>`);
}

async function logoutToken(req, res) {
  const session = idpSession(req);
  if (!session) return json(res, 401, { error: "login_required" });
  let form;
  try { form = await readForm(req); }
  catch { return json(res, 413, { error: "invalid_request" }); }
  const challenge = form.get("logout_challenge") || "";
  const scope = form.get("scope") || "";
  if (!constantTimeEqual(challenge, session.challenge) || !["sid", "both", "subject"].includes(scope)) {
    return json(res, 400, { error: "invalid_request" });
  }
  if (session.assertion && session.scope !== scope) return json(res, 409, { error: "scope_changed" });
  if (!session.assertion) {
    const now = Math.floor(Date.now() / 1000);
    session.assertion = signIDToken({
      iss: issuer, aud: clientID,
      ...(scope === "sid" ? {} : { sub: session.user.subject }),
      ...(scope === "subject" ? {} : { sid: session.sid }),
      jti: randomBytes(32).toString("base64url"), iat: now, exp: now + 300,
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
    });
    session.scope = scope;
  }
  return json(res, 200, { logout_token: session.assertion, token_type: "logout_token" });
}

function html(res, status, body) {
  res.writeHead(status, { ...responseHeaders("text/html; charset=utf-8"), "content-length": Buffer.byteLength(body) });
  res.end(body);
}

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

// providerHostAllowed refuses provider-plane requests whose Host header is not the
// configured issuer host (or its localhost alias), so a lab container reaching this
// listener by another name (or a DNS-rebinding page) cannot mint operator tokens (C0538).
function providerHostAllowed(req) {
  const host = String(req.headers.host || "").toLowerCase();
  const issuerURL = new URL(issuer);
  const allowed = new Set([issuerURL.host.toLowerCase()]);
  if (issuerURL.hostname === "127.0.0.1" || issuerURL.hostname === "localhost") {
    const port = issuerURL.port ? `:${issuerURL.port}` : "";
    allowed.add(`127.0.0.1${port}`);
    allowed.add(`localhost${port}`);
  }
  return allowed.has(host);
}

function providerSignInPage(res) {
  for (const [nonce, createdAt] of providerSignInNonces) {
    if (Date.now() - createdAt > providerNonceTTL) providerSignInNonces.delete(nonce);
  }
  if (providerSignInNonces.size >= maxProviderNonces) {
    return json(res, 503, { error: "temporarily_unavailable" });
  }
  const nonce = randomBytes(24).toString("base64url");
  providerSignInNonces.set(nonce, Date.now());
  const options = providerOperators.map((op) => `<option value="${escapeHTML(op.subject)}">${escapeHTML(op.name)} (${escapeHTML(op.email)}) — ${escapeHTML(op.roles.join(", "))}</option>`).join("");
  return html(res, 200, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Provider operator sign-in</title></head>
<body style="font-family:system-ui;max-width:40rem;margin:3rem auto;line-height:1.5">
<h1>Provider operator sign-in</h1>
<p>Local evaluation identity provider for <code>${escapeHTML(issuer)}</code>. Enter the generated provider operator password. It is a loopback-only
stand-in for your workforce identity provider. Tokens carry the operator's signed roles and MFA proof
(<code>${escapeHTML(providerMFA.join(", "))}</code>) for client <code>${escapeHTML(providerClientID)}</code>.</p>
<form method="post" action="/provider/token"><input type="hidden" name="nonce" value="${escapeHTML(nonce)}">
<label>Sign in as <select name="subject">${options}</select></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<button type="submit">Sign in and show the operator token</button></form>
<p>Paste the token into the console's Provider page (<code>/provider</code>). It expires after one hour.</p>
</body></html>`);
}

async function providerToken(req, res) {
  let form;
  try {
    form = await readForm(req);
  } catch {
    return json(res, 413, { error: "invalid_request", error_description: "token request is too large" });
  }
  const nonce = form.get("nonce") || "";
  const createdAt = providerSignInNonces.get(nonce);
  providerSignInNonces.delete(nonce);
  if (!createdAt || Date.now() - createdAt > providerNonceTTL) {
    return json(res, 400, { error: "invalid_grant", error_description: "sign-in form nonce is missing, used, or expired" });
  }
  const password = Buffer.from(form.get("password") || "", "utf8");
  const calculated = scryptSync(password, providerSalt, 32);
  password.fill(0);
  const passwordOK = timingSafeEqual(calculated, providerVerifier);
  calculated.fill(0);
  if (!passwordOK) {
    return json(res, 401, { error: "invalid_grant", error_description: "provider operator password is incorrect" });
  }
  const requested = form.get("subject") || providerSubject;
  const operator = providerOperators.find((op) => op.subject === requested);
  if (!operator) {
    return json(res, 400, { error: "invalid_request", error_description: "unknown provider operator" });
  }
  const now = Math.floor(Date.now() / 1000);
  const token = signIDToken({
    iss: issuer,
    aud: providerClientID,
    sub: operator.subject,
    email: operator.email,
    name: operator.name,
    roles: operator.roles,
    amr: providerMFA,
    iat: now,
    exp: now + 3600,
  });
  if ((req.headers.accept || "").includes("application/json") || form.get("format") === "json") {
    return json(res, 200, { access_token: token, token_type: "Bearer", expires_in: 3600 });
  }
  return html(res, 200, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Provider operator token</title></head>
<body style="font-family:system-ui;max-width:40rem;margin:3rem auto;line-height:1.5">
<h1>Operator token issued</h1><p>Copy the token below into the console's Provider page. It is shown once and expires in one hour.</p>
<pre style="white-space:pre-wrap;word-break:break-all;border:1px solid #999;padding:1rem">${escapeHTML(token)}</pre>
</body></html>`);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", issuer);
    if (req.method === "GET" && url.pathname === "/healthz") {
      return json(res, 200, { status: "ok" });
    }
    if (req.method === "GET" && url.pathname === "/.well-known/openid-configuration") {
      return json(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: ["RS256"],
        code_challenge_methods_supported: ["S256"],
      });
    }
    if (req.method === "GET" && url.pathname === "/jwks") {
      res.writeHead(200, responseHeaders("application/json"));
      return res.end(jwks);
    }
    if (req.method === "GET" && url.pathname === "/authorize") return authorize(url, res);
    if (req.method === "POST" && url.pathname === "/authorize") return finishAuthorize(req, res);
    if (req.method === "POST" && url.pathname === "/token") return exchange(req, res);
    if (req.method === "GET" && url.pathname === "/backchannel/logout-token") return logoutTokenPage(req, res);
    if (req.method === "POST" && url.pathname === "/backchannel/logout-token") return logoutToken(req, res);
    if (providerClientID && url.pathname.startsWith("/provider/") && !providerHostAllowed(req)) {
      return json(res, 421, { error: "misdirected_request", error_description: "provider sign-in is served only on the issuer host" });
    }
    if (providerClientID && req.method === "GET" && url.pathname === "/provider/sign-in") return providerSignInPage(res);
    if (providerClientID && req.method === "POST" && url.pathname === "/provider/token") return providerToken(req, res);
    return json(res, 404, { error: "not_found" });
  } catch {
    return json(res, 500, { error: "server_error" });
  }
});

server.requestTimeout = 10_000;
server.headersTimeout = 10_000;
server.listen(port, host, () => {
  console.log(`local evaluation OIDC IdP listening on ${issuer}`);
});
