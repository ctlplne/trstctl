import { expect, test, type APIRequestContext, type Page, type TestInfo } from "@playwright/test";

type AuthMethods = {
  oidc: boolean;
  saml: boolean;
  ldap: boolean;
  kerberos: boolean;
  ntlm: boolean;
  ldap_password_change: boolean;
  local: boolean;
  local_setup: boolean;
  local_passkey?: true;
  provider_plane: boolean;
};

const supportedViewports = [
  { name: "desktop-1440x900", width: 1440, height: 900 },
  { name: "mobile-390x844", width: 390, height: 844 },
] as const;

async function readAuthMethods(request: APIRequestContext): Promise<AuthMethods> {
  const response = await request.get("/auth/methods");
  expect(response.status()).toBe(200);
  expect(response.headers()["cache-control"]).toBe("no-store");

  const methods = (await response.json()) as AuthMethods;
  // Keep the anonymous contract closed. Only local_passkey is omitted
  // when false. Unexpected fields could disclose deployment metadata.
  const required = ["kerberos", "ldap", "ldap_password_change", "local", "local_setup", "ntlm", "oidc", "provider_plane", "saml"] as const;
  const keys: string[] = [...required];
  if ("local_passkey" in methods) {
    keys.push("local_passkey");
    expect(methods.local_passkey).toBe(true);
    expect(methods.local).toBe(true);
  }
  expect(Object.keys(methods).sort()).toEqual(keys.sort());
  for (const key of required) expect(typeof methods[key], key).toBe("boolean");
  if (methods.ldap_password_change) expect(methods.ldap).toBe(true);
  return methods;
}

async function assertLoginPage(page: Page, methods: AuthMethods, testInfo: TestInfo, viewport: (typeof supportedViewports)[number]) {
  await page.setViewportSize(viewport);
  // The shared Playwright storage state is authenticated for the route matrix.
  // This oracle owns the anonymous login surface, so remove that session before
  // each viewport instead of accidentally asserting login copy on the console.
  await page.context().clearCookies();
  await page.goto("/");

  const sso = page.getByRole("button", {
    name: /(?:continue|sign in) with sso/i,
  });
  const available = methods.oidc || methods.saml || methods.ldap || methods.kerberos || methods.ntlm || methods.local;
  if (available) {
    await expect(page.getByRole("heading", { name: "Sign in to trstctl", exact: true })).toBeVisible();
  } else {
    await expect(page.getByRole("heading", { name: "Browser sign-in is not configured" })).toBeVisible();
    await expect(page.getByText(/control plane is running.*browser sign-in is off/i)).toBeVisible();
    await expect(page.getByText(/scoped API token.*trstctl-cli/i)).toBeVisible();
  }

  const button = (name: string) => page.getByRole("button", { name, exact: true });
  const actions = [
    [sso, methods.oidc],
    [button("Continue with SAML"), methods.saml],
    [button("Continue with Kerberos"), methods.kerberos],
    [button("Continue with Windows sign-in (NTLM)"), methods.ntlm],
    [button("Sign in with LDAP"), methods.ldap],
    [button("Change directory password"), methods.ldap_password_change],
    [button("Sign in with passphrase"), methods.local],
    [button("Sign in with a passkey"), methods.local_passkey === true],
    [page.getByText(/waiting for its first administrator/i), methods.local_setup && !available],
  ] as const;
  // Wait for configured methods, including lazy forms, before asserting absence.
  for (const [action, enabled] of actions) if (enabled) await expect(action).toBeVisible();
  for (const [action, enabled] of actions) if (!enabled) await expect(action).toHaveCount(0);

  const widths = await page.evaluate(() => ({
    client: document.documentElement.clientWidth,
    scroll: document.documentElement.scrollWidth,
  }));
  expect(widths.scroll).toBeLessThanOrEqual(widths.client);

  await testInfo.attach(`login-${viewport.name}`, {
    body: await page.screenshot({ fullPage: true }),
    contentType: "image/png",
  });
}

test("served login actions match the public capability oracle at supported viewports", async ({ page, request }, testInfo) => {
  const methods = await readAuthMethods(request);
  const login = await request.get("/auth/login", { failOnStatusCode: false, maxRedirects: 0 });
  expect(login.status()).toBe(methods.oidc ? 302 : 404);

  for (const viewport of supportedViewports) {
    await assertLoginPage(page, methods, testInfo, viewport);
  }
});
