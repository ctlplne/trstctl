import { chromium, expect, test } from "@playwright/test";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import { localSetupLink, parseLocalSetupLink } from "./local-install";

test("reject extra setup-link output before submitting a claim", () => {
  const link = "https://127.0.0.1:8443/setup#code=example";
  expect(parseLocalSetupLink(link)).toEqual({ origin: "https://127.0.0.1:8443", code: "example" });
  expect(() => parseLocalSetupLink(link + "\nExpires: 2026-12-01T00:00:00Z")).toThrow(/first line/);
  expect(() => parseLocalSetupLink(link + "\r\n" + link)).toThrow(/first line/);
});

test("register a discoverable passkey and use it to sign in, retaining passphrase access on a new server name", async () => {
  const { origin, code } = await localSetupLink();
  const endpoint = new URL(origin);
  endpoint.hostname = "localhost";
  const certificateFile = process.env.TRSTCTL_E2E_SERVER_CERT_FILE;
  if (!certificateFile) throw new Error("Provide the fresh installation’s public server certificate.");
  const publicCert = await readFile(certificateFile, "utf8");
  if (publicCert.includes("PRIVATE KEY")) throw new Error("Use the public server certificate file.");
  const root = new X509Certificate(publicCert);
  const fingerprint = createHash("sha256")
    .update(root.publicKey.export({ format: "der", type: "spki" }))
    .digest("base64");
  const browser = await chromium.launch({ args: ["--ignore-certificate-errors-spki-list=" + fingerprint, "--host-resolver-rules=MAP trstctl 127.0.0.1"] });
  const context = await browser.newContext({ baseURL: endpoint.origin });
  const password = randomBytes(36).toString("base64url");
  try {
    const page = await context.newPage();
    const dev = await context.newCDPSession(page);
    await dev.send("WebAuthn.enable");
    await dev.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    await page.goto("/setup");
    try {
      await page.getByLabel("Setup code", { exact: true }).fill(code);
      await page.getByLabel("Administrator user name", { exact: true }).fill("passkey-admin");
      await page.getByLabel("Passphrase", { exact: true }).fill(password);
      await page.getByLabel("Confirm passphrase", { exact: true }).fill(password);
      await page.getByRole("button", { name: "Create administrator" }).click();
      await page.waitForURL("**/wizard");
    } catch {
      throw Error("The blank installation did not complete the administrator claim");
    }
    await page.getByRole("button", { name: "Account and preferences" }).click();
    const menu = page.getByRole("dialog", { name: "Account and preferences" });
    await menu.getByRole("button", { name: "Add a passkey" }).click();
    await expect(menu.getByRole("status")).toContainText("Passkey added", { timeout: 15000 });
    await menu.getByRole("button", { name: "Sign out" }).click();
    await page.goto("/login");
    await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    await expect(page.getByRole("button", { name: "Account and preferences" })).toBeVisible({ timeout: 15000 });
    const me = await page.evaluate(async () => {
      const r = await fetch("/auth/me");
      const x = await r.json();
      return { status: r.status, subject: x.subject, local: x.passkey_enrollment };
    });
    expect(me).toEqual({ status: 200, subject: "passkey-admin", local: "available" });
    const readSession = () =>
      page.evaluate(async () => {
        const response = await fetch("/auth/me", { cache: "no-store" });
        if (!response.ok) throw Error("The account session is missing");
        const { subject, tenant_id, signed_in_at, local_reauthentication } = await response.json();
        return { subject, tenant_id, time: Date.parse(signed_in_at), local_reauthentication };
      });
    for (const method of ["passkey", "passphrase"]) {
      const before = await readSession();
      expect(before.local_reauthentication).toBe(true);
      // Local signed_in_at has whole-second precision. Exercise the actual
      // clock boundary so a reused session cannot satisfy the check.
      await expect.poll(() => Date.now()).toBeGreaterThanOrEqual(before.time + 1000);
      await page.goto("/login?reauth=1&return_to=%2Freauthenticated");
      const account = page.getByLabel("User name", { exact: true });
      await expect(account).toHaveValue("passkey-admin");
      await expect(account).toHaveAttribute("readonly", "");
      if (method === "passkey") {
        await page.getByRole("button", { name: "Sign in with a passkey" }).click();
      } else {
        try {
          await page.getByLabel("Passphrase", { exact: true }).fill(password);
          await page.getByRole("button", { name: "Sign in with passphrase" }).click();
        } catch {
          throw Error("Could not confirm the local account using its passphrase");
        }
      }
      await page.waitForURL("**/reauthenticated", { timeout: 15000 });
      const after = await readSession();
      expect(after).toMatchObject({ subject: before.subject, tenant_id: before.tenant_id, local_reauthentication: true });
      expect(after.time).toBeGreaterThan(before.time);
    }
    for (const name of ["127.0.0.1", "trstctl"]) {
      const host = new URL(endpoint.origin);
      host.hostname = name;
      const other = await browser.newContext({ baseURL: host.origin });
      try {
        const sign = await other.newPage();
        await sign.goto("/login");
        await expect(sign.getByRole("button", { name: "Sign in with passphrase" })).toBeVisible();
        await expect(sign.getByRole("button", { name: "Sign in with a passkey" })).toHaveCount(0);
        if (name === "127.0.0.1") await expect(sign.getByText(/Passkeys need a server name/)).toBeVisible();
        try {
          await sign.getByLabel("User name", { exact: true }).fill("passkey-admin");
          await sign.getByLabel("Passphrase", { exact: true }).fill(password);
          await sign.getByRole("button", { name: "Sign in with passphrase" }).click();
        } catch {
          throw Error("The local passphrase form could not be submitted");
        }
        await expect(sign.getByRole("button", { name: "Account and preferences" })).toBeVisible();
      } finally {
        await other.close();
      }
    }
  } finally {
    await context.close();
    await browser.close();
  }
});
