import { chromium, expect, test } from "@playwright/test";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import { localSetupLink } from "./local-install";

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
