import { expect, test, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, randomBytes, verify, X509Certificate, type JsonWebKey } from "node:crypto";
import type { CBOMCycloneDXExport, CBOMInventory, ComplianceReportSchedulePreview, EvidenceReport } from "../src/lib/api-types.gen";
import { localSetupLink } from "./local-install";
import { chmod, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

async function downloadPublicPEM(page: Page, label: string, destination: string) {
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: label, exact: true }).click()]);
  await download.saveAs(destination);
}

async function openConsolePage(page: Page, label: string) {
  await page.keyboard.press("Control+k");
  const palette = page.getByRole("dialog");
  await palette.getByRole("searchbox").fill(label);
  await palette
    .getByRole("button")
    .filter({ has: page.getByText(label, { exact: true }) })
    .first()
    .click();
}

async function verifyFirstCertificateHistory(page: Page, name: string, leaf: X509Certificate, originalChain: string, downloadPath: string) {
  const fingerprint = leaf.fingerprint256.replaceAll(":", "").toLowerCase();
  await openConsolePage(page, "Certificates");
  await page.getByPlaceholder("Subject, issuer, serial, fingerprint...").fill(name);
  const inventory = page.getByRole("table", { name: "Inventoried certificates", exact: true });
  const certificateRow = inventory.getByRole("row").filter({ hasText: name });
  await expect(certificateRow).toHaveCount(1);
  await certificateRow.getByRole("button", { name: "Review", exact: true }).click();
  await expect(page.getByRole("dialog").getByTitle(fingerprint, { exact: true })).toBeVisible();
  await downloadPublicPEM(page, "Download public chain (.pem)", downloadPath);
  const saved = await readFile(downloadPath);
  expect(new X509Certificate(saved).serialNumber).toBe(leaf.serialNumber);
  expect(saved.equals(await readFile(originalChain))).toBe(true);
  await page.keyboard.press("Escape");

  await openConsolePage(page, "Change history");
  const audit = page.getByRole("table", { name: "Tenant audit events", exact: true });
  const search = page.locator("details").filter({ has: page.getByText("Search and inspect activity", { exact: true }) });
  if ((await search.getAttribute("open")) === null) await search.locator("summary").click();
  const recorded = audit.getByRole("row").filter({ has: page.getByText("certificate.recorded", { exact: true }) });
  await expect(recorded.first()).toBeVisible();
  const detail = page.getByRole("region", { name: "Event detail", exact: true });
  for (const row of await recorded.all()) {
    await row.getByRole("button", { name: /^View event / }).click();
    const data = detail.locator("pre").last();
    await expect(data).toBeVisible();
    const event = JSON.parse(await data.innerText());
    if (event.fingerprint === fingerprint) {
      // Node formats whole bytes. The event records the serial as a hexadecimal integer.
      expect(event.serial).toBe(BigInt("0x" + leaf.serialNumber).toString(16));
      expect(event.sans).toContain(name);
      return;
    }
  }
  throw new Error("No certificate recording in Change history matched the downloaded leaf.");
}

async function verifyFirstCertificateReports(page: Page, leaf: X509Certificate) {
  async function read<T>(path: string): Promise<T> {
    return page.evaluate(async (path) => {
      const response = await fetch(path);
      if (!response.ok) throw new Error(path + " returned HTTP " + response.status);
      return response.json();
    }, path);
  }
  const fingerprint = leaf.fingerprint256.replaceAll(":", "").toLowerCase();
  const [inventory, lifecycle, auditKeys, exported] = await Promise.all([
    read<CBOMInventory>("/api/v1/cbom/assets"),
    read<EvidenceReport>("/api/v1/reports/evidence/lifecycle_evidence"),
    read<{ keys: (JsonWebKey & { kid: string })[] }>("/api/v1/audit/verification-keys"),
    read<CBOMCycloneDXExport>("/api/v1/cbom/export/cyclonedx"),
  ]);
  expect(inventory.items).toHaveLength(0);
  expect(inventory.certificate_keys?.items).toHaveLength(1);
  const [key] = inventory.certificate_keys!.items;
  expect(key).toMatchObject({ fingerprint, evidence: "verified_leaf", algorithm: "ECDSA", key_bits: 256 });
  expect(lifecycle.sections).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ name: "issued", events: 1 }),
      expect.objectContaining({ name: "recorded from outside trstctl", events: 0 }),
    ]),
  );

  const parts = exported.signed_bom.split(".");
  expect(parts).toHaveLength(3);
  const [header, payload, signature] = parts;
  const protectedHeader = JSON.parse(Buffer.from(header, "base64url").toString());
  expect(protectedHeader).toMatchObject({ alg: "RS256", trstctl_artifact: "trstctl.audit-evidence/cbom-cyclonedx-export/v1" });
  const verifier = auditKeys.keys.find((jwk) => jwk.kid === protectedHeader.kid && jwk.kty === "RSA");
  if (!verifier) throw new Error("The report signer was missing from the audit verification keys.");
  expect(
    verify("RSA-SHA256", Buffer.from(header + "." + payload), createPublicKey({ key: verifier, format: "jwk" }), Buffer.from(signature, "base64url")),
  ).toBe(true);
  const signedBytes = Buffer.from(payload, "base64url");
  expect(exported.bom_sha256).toBe("sha256:" + createHash("sha256").update(signedBytes).digest("hex"));
  expect(JSON.parse(signedBytes.toString())).toEqual(exported.bom);
  expect(exported.bom.components).toContainEqual(
    expect.objectContaining({
      evidence: expect.objectContaining({ occurrences: expect.arrayContaining([{ location: "certificate-inventory/" + key.certificate_id }]) }),
      properties: expect.arrayContaining([{ name: "trstctl:certificate_fingerprint", value: fingerprint }]),
    }),
  );
}

async function reviewReportDeliveryOnCleanInstall(page: Page) {
  await page.goto("/policy");
  await page.getByText("Framework evidence and reports", { exact: true }).click();
  const draft = page.getByRole("textbox", { name: "Schedule", exact: true });
  // The public installer has no Enterprise license. Check the server's decision
  // and the UI independently. A licensed rehearsal must request the paid path.
  const expectedMode = process.env.TRSTCTL_E2E_REPORT_SCHEDULE_MODE ?? "off";
  expect(["off", "enabled"]).toContain(expectedMode);
  const edition = await page.evaluate(async () => {
    const response = await fetch("/api/v1/editions");
    if (!response.ok) throw new Error("Could not read the installed edition");
    const { tier, features } = await response.json();
    return { tier, mode: features.find((feature: { name: string }) => feature.name === "audit_compliance")?.mode };
  });
  expect(edition.mode).toBe(expectedMode);
  const licenseMessage = "Scheduled compliance reports need an Enterprise license.";
  const notice = page.getByRole("note").filter({ hasText: licenseMessage });
  if (expectedMode === "off") {
    expect(edition.tier).toBe("community");
    await expect(notice).toBeVisible();
    await expect(draft).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Review exact schedule" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Create schedule" })).toHaveCount(0);
    // Preview is a read. It must still report both blockers even when
    // the UI cannot offer the licensed scheduling form.
    const { preview, status, reason, schedules } = await page.evaluate(async () => {
      const channels = await fetch("/api/v1/notification-channels");
      if (!channels.ok) throw new Error("Could not read available delivery channels");
      const { items } = await channels.json();
      if (items.some((item: { configured: boolean; enabled: boolean }) => item.configured && item.enabled)) {
        throw new Error("Fresh install unexpectedly has a configured delivery channel");
      }
      const csrf = document.cookie.split("; ").find((pair) => pair.startsWith("trstctl_csrf="));
      if (!csrf) throw new Error("Missing CSRF cookie");
      const path = "/api/v1/compliance/report-schedules";
      const headers = { "Content-Type": "application/json", "X-CSRF-Token": decodeURIComponent(csrf.slice("trstctl_csrf=".length)) };
      const request = {
        name: "First certificate audit",
        framework: "soc2",
        report_type: "inventory_snapshot",
        interval_seconds: 90 * 86400,
        enabled: true,
        delivery: "audit_export",
      };
      const response = await fetch(path + "/preview", {
        method: "POST",
        headers,
        body: JSON.stringify({ ...request, dispatch: { channels: ["webhook"] } }),
      });
      if (response.status !== 200) throw new Error("Unexpected schedule preview status " + response.status);
      const preview: ComplianceReportSchedulePreview = await response.json();

      // Remove the unavailable channel. Even a valid request directly to
      // the API must fail the license check and leave no schedule behind.
      const create = await fetch(path, {
        method: "POST",
        headers: { ...headers, "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(request),
      });
      const list = await fetch(path);
      if (!list.ok) throw new Error("Could not check saved schedules");
      return { preview, status: create.status, reason: (await create.json()).detail, schedules: (await list.json()).items.length };
    });
    expect(status).toBe(503);
    expect(reason).toContain(licenseMessage);
    expect(schedules).toBe(0);
    expect(preview.ready).toBe(false);
    expect(preview.blockers).toEqual(expect.arrayContaining([licenseMessage, expect.stringMatching(/webhook/i)]));
    const alerts = await page.context().newPage();
    try {
      await alerts.goto("/notifications");
      await expect(alerts).toHaveURL(/\/notifications(?:[?#]|$)/);
      await expect(alerts.getByRole("heading", { name: "Alerts and delivery", exact: true })).toBeVisible();
    } finally {
      await alerts.close();
    }
    await expect(notice).toBeVisible();
    process.stdout.write("Verified report scheduling off\n");
    return;
  }
  expect(edition.tier).toBe("enterprise");
  await expect(notice).toHaveCount(0);
  const name = "First certificate audit";
  await draft.fill(name);
  const channels = page.getByRole("group", { name: "Available delivery channels" });
  await expect(channels.getByText(/No delivery channels are enabled/)).toBeVisible();
  const settings = page.waitForEvent("popup");
  await channels.getByRole("link", { name: "Configure delivery channels" }).click();
  const alerts = await settings;
  try {
    await expect(alerts).toHaveURL(/\/notifications(?:[?#]|$)/);
    await expect(alerts.getByRole("heading", { name: "Alerts and delivery", exact: true })).toBeVisible();
  } finally {
    await alerts.close();
  }
  await expect(draft).toHaveValue(name);
  await page.getByLabel("Announce on notification channels (optional)").fill("webhook");
  const response = page.waitForResponse((res) => new URL(res.url()).pathname === "/api/v1/compliance/report-schedules/preview");
  await page.getByRole("button", { name: "Review exact schedule" }).click();
  const reviewed = await response;
  expect(reviewed.status()).toBe(200);
  const preview: ComplianceReportSchedulePreview = await reviewed.json();
  expect(preview.ready).toBe(false);
  expect(preview.blockers).toEqual(expect.arrayContaining([expect.stringMatching(/webhook/i)]));
  expect(preview.blockers).not.toContain(licenseMessage);
  await expect(page.getByRole("heading", { name: "Exact schedule review" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Create schedule" })).toBeDisabled();
  await page.getByLabel("Announce on notification channels (optional)").fill("");
  await expect(page.getByRole("heading", { name: "Exact schedule review" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Create schedule" })).toBeDisabled();
  process.stdout.write("Verified report scheduling enabled\n");
}

async function importExistingCertificate(page: Page, work: string) {
  // Mint the test input outside trstctl. Compare the public bytes to the
  // certificate in the restored import and in the independent inventory read.
  const name = "import-" + randomBytes(6).toString("hex") + ".example.test";
  const pemFile = join(work, "external-leaf.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-nodes",
      "-days",
      "90",
      "-subj",
      "/CN=" + name,
      "-addext",
      "basicConstraints=critical,CA:FALSE",
      "-keyout",
      join(work, "external.key"),
      "-out",
      pemFile,
    ],
    { stdio: "pipe" },
  );
  const pem = await readFile(pemFile, "utf8");
  const fingerprint = new X509Certificate(pem).fingerprint256.replaceAll(":", "").toLowerCase();
  const exported = JSON.stringify([{ leaf: pem }, { fingerprint_sha256: fingerprint }, { fingerprint_sha256: "invalid" }]);
  await page.getByRole("link", { name: "Import inventory", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Import certificate inventory" });
  await dialog.getByLabel("Certificate export").setInputFiles({ name: "inventory.json", mimeType: "application/json", buffer: Buffer.from(exported) });
  await dialog.getByLabel("Import name").fill(name);
  await dialog.getByText("Map column headings").click();
  await dialog.getByLabel("Certificate PEM", { exact: true }).fill("leaf");
  await dialog.getByRole("button", { name: "Preview import" }).click();
  await expect(dialog.getByText("Duplicate of row 1")).toBeVisible();
  await expect(dialog.getByText("Could not parse", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Apply reviewed import" }).click();
  await expect(dialog.getByText("Import complete", { exact: true })).toBeVisible({ timeout: 30_000 });
  await page.reload();
  await expect(dialog.getByText("Recorded 3 of 3 source rows and applied 1 to inventory.")).toBeVisible();
  await expect(dialog.getByText(fingerprint, { exact: true }).first()).toBeVisible();
  await dialog.getByRole("button", { name: "Close", exact: true }).click();
  await page.getByPlaceholder("Subject, issuer, serial, fingerprint...").fill(fingerprint);
  const inventory = page.getByRole("table", { name: "Inventoried certificates", exact: true });
  await expect(inventory.getByRole("row").filter({ hasText: name })).toHaveCount(1);
  process.stdout.write("Verified imported certificate " + JSON.stringify({ name, fingerprint, rows_recorded: 3, rows_applied: 1 }) + "\n");
  return { name, fingerprint };
}

async function verifyImportedCertificate(page: Page, imported: { name: string; fingerprint: string }) {
  await openConsolePage(page, "Certificates");
  await page.getByPlaceholder("Subject, issuer, serial, fingerprint...").fill(imported.fingerprint);
  const inventory = page.getByRole("table", { name: "Inventoried certificates", exact: true });
  const row = inventory.getByRole("row").filter({ hasText: imported.name });
  await expect(row).toHaveCount(1);
  await row.getByRole("button", { name: "View", exact: true }).click();
  const detail = page.getByRole("dialog");
  await expect(detail.getByTitle(imported.fingerprint, { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(detail).toBeHidden();
}

test("a new administrator claims the installation, issues a CSR-backed certificate and finishes setup", async ({ browser }) => {
  const { origin, code } = await localSetupLink();
  const issuerFile = process.env.TRSTCTL_E2E_ISSUER_CA_FILE;
  if (!issuerFile) throw new Error("Set TRSTCTL_E2E_ISSUER_CA_FILE to the public issuing CA certificate from this installation.");
  const expectedCA = new X509Certificate(await readFile(issuerFile));
  expect(expectedCA.ca).toBe(true);
  const context = await browser.newContext({ baseURL: origin });
  const work = await mkdtemp(join(tmpdir(), "trstctl-first-admin-"));
  const name = "first-workload.example.test";
  const passphrase = randomBytes(36).toString("base64url");
  try {
    const page = await context.newPage();
    await page.goto("/setup");
    await expect(page.getByRole("heading", { level: 1, name: "Claim this install" })).toBeVisible();
    // Do not include the setup fragment in navigation or a traced browser context.
    // Keep the credential fields out of Playwright failure diagnostics.
    try {
      await page.getByLabel("Setup code", { exact: true }).fill(code);
      await page.getByLabel("Administrator user name", { exact: true }).fill("first-admin");
      await page.getByLabel("Passphrase", { exact: true }).fill(passphrase);
      await page.getByLabel("Confirm passphrase", { exact: true }).fill(passphrase);
      await page.getByRole("button", { name: "Create administrator" }).click();
      await page.waitForURL("**/wizard");
    } catch {
      throw new Error("Administrator claim did not open the setup wizard.");
    }

    await page.getByLabel("Organization name").fill("First Run Engineering");
    await page.getByLabel("Who approves requests?").selectOption("others");
    await page.getByRole("button", { name: "Save and continue" }).click();
    await page.getByRole("button", { name: "Check signing health" }).click();
    await expect(page.getByText(/separate signer health check passed/i)).toBeVisible();
    await page.getByRole("button", { name: /decide later.*use the setup issuer/i }).click();
    await expect(page.getByText("The setup issuer is selected for evaluation.")).toBeVisible();
    await page.getByRole("button", { name: "Next: enable protocols" }).click();
    // Production and no-IdP configurations leave protocol activation to the operator.
    const next = page.getByRole("button", { name: "Next: issue certificate" });
    const activate = page.getByRole("button", { name: /activate eval protocol profile/i });
    await expect(activate.or(next.and(page.locator(":enabled"))).first()).toBeVisible();
    if (await activate.isVisible()) await activate.click();
    const [guide] = await Promise.all([page.waitForEvent("popup"), page.getByRole("link", { name: /open protocol setup and readiness/i }).click()]);
    try {
      await expect(guide.getByRole("heading", { name: "Choose how each machine asks" })).toBeVisible();
      await expect(guide.getByRole("list", { name: "Credential request methods" }).getByText(/ACME/).first()).toBeVisible();
    } finally {
      await guide.close();
    }
    await next.click();

    const csr = join(work, "workload.csr");
    const key = join(work, "workload.key");
    execFileSync(
      "openssl",
      [
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-subj",
        `/CN=${name}`,
        "-addext",
        `subjectAltName=DNS:${name}`,
        "-keyout",
        key,
        "-out",
        csr,
      ],
      { stdio: "pipe" },
    );
    await chmod(key, 0o600);
    await page.getByLabel(/service name/i).fill(name);
    await page.getByLabel("Application ID").fill("APP-FIRST-RUN");
    await page.getByLabel("Environment").fill("evaluation");
    await page.getByLabel(/alert contact/i).fill("first-run@example.test");
    await page.getByLabel("I confirm this application owns the certificate").check();
    await page.getByLabel("Public certificate request (CSR)").fill(await readFile(csr, "utf8"));
    await page.getByRole("button", { name: "Issue certificate", exact: true }).click();
    const leaf = join(work, "leaf.pem");
    const chain = join(work, "chain.pem");
    await expect(page.getByRole("button", { name: "Download leaf certificate" })).toBeVisible({ timeout: 60_000 });
    await downloadPublicPEM(page, "Download leaf certificate", leaf);
    await downloadPublicPEM(page, "Download returned certificate chain", chain);
    const publicKey = (args: string[]) => execFileSync("openssl", args, { encoding: "utf8" }).trim();
    expect(publicKey(["x509", "-in", leaf, "-pubkey", "-noout"])).toBe(publicKey(["req", "-in", csr, "-pubkey", "-noout"]));
    const certificates = (await readFile(chain, "utf8")).match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
    const roots = certificates.filter((pem) => {
      const cert = new X509Certificate(pem);
      return cert.ca && cert.checkIssued(cert) && cert.verify(cert.publicKey);
    });
    expect(roots).toHaveLength(1);
    expect(new X509Certificate(roots[0]).fingerprint256).toBe(expectedCA.fingerprint256);
    execFileSync("openssl", ["verify", "-purpose", "sslserver", "-verify_hostname", name, "-CAfile", issuerFile, "-untrusted", chain, leaf]);
    const certificate = new X509Certificate(await readFile(leaf));
    const publicReceipt = { hostname: name, serial: certificate.serialNumber, leaf_sha256: certificate.fingerprint256, ca_sha256: expectedCA.fingerprint256 };
    process.stdout.write("Verified first certificate " + JSON.stringify(publicReceipt) + "\n");

    await page.getByRole("button", { name: "Next: prove integrations" }).click();
    await page.getByRole("button", { name: /skip integration proof/i }).click();
    await page.getByRole("button", { name: "Next: optional agent" }).click();
    await page.getByRole("button", { name: "Skip agent for now" }).click();
    await page.getByRole("button", { name: "Next: warnings", exact: true }).click();
    const review = page.getByRole("button", { name: "Next: review setup", exact: true });
    await expect(review).toBeDisabled();
    await page.getByRole("button", { name: "Later", exact: true }).click();
    await expect(page.getByText("Later. Home reminds you once.", { exact: true })).toBeVisible();
    await expect(review).toBeEnabled();
    await review.click();
    await page.getByRole("button", { name: "Complete setup" }).click();
    await expect(page.getByRole("button", { name: "Reopen setup guide" })).toBeVisible();
    await page.reload();
    await expect(page.getByRole("button", { name: "Reopen setup guide" })).toBeVisible();
    const facts = await page.evaluate(async () => {
      const response = await fetch("/api/v1/setup/checklist");
      if (!response.ok) throw new Error("Setup checklist read failed");
      const { organization_name, guide_complete, first_workload_certificate, key_backup_confirmed, agent_seen, setup_issuer_source } = await response.json();
      return { organization_name, guide_complete, first_workload_certificate, key_backup_confirmed, agent_seen, setup_issuer_source };
    });
    expect(facts).toEqual({
      organization_name: "First Run Engineering",
      guide_complete: true,
      first_workload_certificate: true,
      key_backup_confirmed: false,
      agent_seen: false,
      setup_issuer_source: "deferred",
    });
    await verifyFirstCertificateReports(page, certificate);
    const imported = await importExistingCertificate(page, work);
    await reviewReportDeliveryOnCleanInstall(page);
    await verifyFirstCertificateHistory(page, name, certificate, chain, join(work, "inventory.pem"));

    const returning = await browser.newContext({ baseURL: origin });
    try {
      const signIn = await returning.newPage();
      await signIn.goto("/login");
      expect(await signIn.evaluate(async () => (await fetch("/auth/me")).status)).toBe(401);
      try {
        await signIn.getByLabel("User name", { exact: true }).fill("first-admin");
        await signIn.getByLabel("Passphrase", { exact: true }).fill(passphrase);
        await signIn.getByRole("button", { name: "Sign in with passphrase" }).click();
        await signIn.waitForURL((url) => url.pathname !== "/login");
      } catch {
        throw new Error("The returning administrator could not sign in with the claimed passphrase.");
      }
      await expect(signIn.getByRole("button", { name: "Account and preferences" })).toBeVisible();
      const me = await signIn.evaluate(async () => {
        const response = await fetch("/auth/me");
        return { status: response.status, subject: (await response.json()).subject };
      });
      expect(me).toEqual({ status: 200, subject: "first-admin" });
      await verifyFirstCertificateHistory(signIn, name, certificate, chain, join(work, "returning-inventory.pem"));
      await verifyImportedCertificate(signIn, imported);
      await signIn.keyboard.press("Control+k");
      const palette = signIn.getByRole("dialog");
      await palette.getByRole("searchbox").fill("ACME");
      await palette.getByRole("button", { name: /How machines request credentials/ }).click();
      await expect(signIn).toHaveURL(/\/protocols(?:[?#]|$)/);
      await expect(signIn.getByRole("heading", { name: "How machines request credentials", exact: true })).toBeVisible();
    } finally {
      await returning.close();
    }
  } finally {
    await context.close();
    await rm(work, { recursive: true, force: true });
  }
});
