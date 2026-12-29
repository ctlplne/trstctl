// Signs in to the demo as its administrator, the way a browser does, and makes that person's
// own access key for the seed. Attesting an owner is a person's decision, which no token of the
// host may make, and the seed never sees the password. The organization is there once the seed
// has its own token, so this waits for that file. A key that is there already is kept.
import { chownSync, existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";

const server = process.env.TRSTCTL_SERVER || "https://trstctl:8443";
const provider = process.env.TRSTCTL_DEMO_IDP || "http://demo-oidc:19081";
const credentialsFile = process.env.OIDC_CREDENTIALS_FILE || "/demo-oidc-credentials/operator-credentials.json";
const keyFile = process.env.TRSTCTL_DEMO_PERSON_KEY_FILE || "/seed-state/person.token";
const organizationReady = process.env.TRSTCTL_DEMO_BOOTSTRAP_TOKEN_FILE || "/seed-state/bootstrap.token";
const subject = "eval-admin";
const seedAccount = 65532;

const jar = new Map();
const cookies = () => [...jar].map(([name, value]) => `${name}=${value}`).join("; ");

async function visit(path, init = {}) {
  const res = await fetch(new URL(path, server), { ...init, redirect: "manual", headers: { ...init.headers, cookie: cookies() } });
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const at = pair.indexOf("=");
    jar.set(pair.slice(0, at), pair.slice(at + 1));
  }
  return res;
}

// The two addresses are fixed services of this Compose network; a redirect only says which path
// of the other one comes next.
function next(res, step) {
  const location = res.headers.get("location");
  if (!location) {
    throw new Error(`${step} answered ${res.status} without a redirect`);
  }
  const url = new URL(location, server);
  return url.pathname + url.search;
}

async function signIn() {
  const person = JSON.parse(readFileSync(credentialsFile, "utf8")).users.find((user) => user.subject === subject);
  const authorize = next(await visit("/auth/login"), "the start of the sign-in");
  const form = await (await fetch(new URL(authorize, provider))).text();
  const challenge = /name="login_challenge" value="([A-Za-z0-9_-]+)"/.exec(form)?.[1] || "";
  const signedIn = await fetch(new URL("/authorize", provider), {
    method: "POST",
    redirect: "manual",
    body: new URLSearchParams({ login_challenge: challenge, subject: person.subject, password: person.password }),
  });
  const landed = await visit(next(signedIn, "the identity provider"));
  const csrf = [...jar].find(([name]) => name.endsWith("trstctl_csrf"))?.[1];
  if (landed.status >= 400 || !csrf) {
    throw new Error(`the end of the sign-in answered ${landed.status} without a session`);
  }
  return csrf;
}

async function makeKey() {
  const csrf = await signIn();
  const res = await visit("/api/v1/access/api-tokens", {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": `demo-person-key-${Date.now()}`, "x-csrf-token": csrf },
    body: JSON.stringify({ subject, scopes: ["owners:read", "owners:write"] }),
  });
  const body = await res.json();
  if (res.status !== 201 && res.status !== 200) {
    throw new Error(`the access key was refused (${res.status}): ${body.detail || ""}`);
  }
  writeFileSync(`${keyFile}.new`, `${body.token}\n`, { mode: 0o600 });
  chownSync(`${keyFile}.new`, seedAccount, seedAccount);
  renameSync(`${keyFile}.new`, keyFile);
}

async function waitForOrganization() {
  for (let second = 0; second < 300; second += 1) {
    if (existsSync(organizationReady)) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error("the seed did not register the demo's organization within five minutes");
}

if (existsSync(keyFile)) {
  console.log("the demo administrator's access key is there already");
} else {
  await waitForOrganization();
  await makeKey();
  console.log("the demo administrator signed in and made an access key for the seed");
}
