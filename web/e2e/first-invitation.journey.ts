import { chromium, expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { localSetupLink } from "./local-install";

test("two local people request and approve a certificate from the selected authority", async () => {
  const { origin, code } = await localSetupLink();
  const issuerFile = process.env.TRSTCTL_E2E_ISSUER_CA_FILE;
  if (!issuerFile) throw new Error("Set TRSTCTL_E2E_ISSUER_CA_FILE to the public issuing CA certificate from this installation.");
  const expectedCA = new X509Certificate(await readFile(issuerFile));
  expect(expectedCA.ca).toBe(true);
  const certFile = process.env.TRSTCTL_E2E_SERVER_CERT_FILE;
  if (!certFile) throw new Error("Supply the public HTTPS certificate for this install.");
  const tls = new X509Certificate(await readFile(certFile));
  const fingerprint = createHash("sha256")
    .update(tls.publicKey.export({ format: "der", type: "spki" }))
    .digest("base64");
  const browser = await chromium.launch({ args: ["--ignore-certificate-errors-spki-list=" + fingerprint] });
  const context = await browser.newContext({ baseURL: origin });
  const reviewer = await browser.newContext({ baseURL: origin });
  const work = await mkdtemp(join(tmpdir(), "trstctl-first-admin-"));
  const name = "first-workload.example.test";
  try {
    let page = await context.newPage();
    page.setDefaultTimeout(10000);
    await page.goto("/setup");
    await expect(page.getByRole("heading", { level: 1, name: "Claim this install" })).toBeVisible();
    // Do not include the setup fragment in navigation or a traced browser context.
    // Keep the credential fields out of Playwright failure diagnostics.
    const passphrase = randomBytes(36).toString("base64url");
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
    await page.getByLabel("Who approves requests?").selectOption("self");
    await page.getByRole("button", { name: "Save and continue" }).click();
    await page.getByRole("button", { name: "Check signing health" }).click();
    await expect(page.getByText(/separate signer health check passed/i)).toBeVisible();
    await page.getByRole("button", { name: "Create a built-in CA" }).click();
    await page.getByRole("button", { name: "Review built-in root CA" }).click();
    await page.getByRole("dialog", { name: "Review CA ceremony" }).getByRole("button", { name: "Start reviewed ceremony" }).click();
    await page.getByRole("button", { name: /approve as the only operator/i }).click();
    await page.getByRole("button", { name: "Record single-operator approval" }).click();
    await page.getByRole("button", { name: "Create approved root CA" }).click();
    await expect(page.getByText(/Selected for setup: private/)).toBeVisible();
    const rootID = await page.evaluate(async () => {
      const res = await fetch("/api/v1/setup/checklist");
      if (!res.ok) throw new Error("checklist read failed");
      const { setup_issuer_source, setup_issuer_id } = await res.json();
      if (setup_issuer_source !== "private" || !setup_issuer_id) throw new Error("private root was not saved");
      return setup_issuer_id;
    });
    await page.getByRole("button", { name: "Next: enable protocols" }).click();
    // Production and no-IdP configurations leave protocol activation to the operator.
    const next = page.getByRole("button", { name: "Next: issue certificate" });
    const activate = page.getByRole("button", { name: /activate eval protocol profile/i });
    await expect(activate.or(next.and(page.locator(":enabled"))).first()).toBeVisible();
    if (await activate.isVisible()) await activate.click();
    await next.click();

    await page.getByRole("link", { name: "Request a certificate from this authority" }).click();
    await expect(page.getByLabel("Certificate authority", { exact: true })).toHaveValue("private:" + rootID);
    await expect(page.getByLabel("Certificate authority", { exact: true })).toBeDisabled();
    const requestURL = page.url();
    await page.getByRole("link", { name: "Configure certificate rules" }).click();
    await page.getByRole("button", { name: "Create rule", exact: true }).click();
    await page.getByLabel("Rule name", { exact: true }).fill("first-workload-rule");
    await page.getByLabel("Allowed DNS suffixes", { exact: true }).fill("example.test");
    await page
      .locator("form")
      .filter({ has: page.getByLabel("Rule name", { exact: true }) })
      .getByRole("button", { name: "Create rule", exact: true })
      .click();
    await expect(page.getByText("first-workload-rule", { exact: true }).first()).toBeVisible();
    await page.goto(requestURL);
    await page.getByRole("link", { name: "Configure ownership" }).click();
    await page.getByRole("button", { name: "Add owner", exact: true }).first().click();
    await page.locator("#owner-edit-name").fill("Platform Operations");
    await page.locator("#owner-edit-email").fill("first-run@example.test");
    await page.locator("#owner-edit-application").fill("APP-FIRST-RUN");
    await page.locator("#owner-edit-service").fill(name);
    await page.locator("#owner-edit-environment").fill("evaluation");
    await page.getByLabel(/I attest this ownership/).check();
    const ownerSave = page
      .locator("form")
      .filter({ has: page.locator("#owner-edit-name") })
      .locator('button[type="submit"]');
    console.log("Saving the workload owner");
    await ownerSave.click();
    await expect(page.getByRole("option", { name: "Platform Operations", exact: true }).first()).toBeAttached();
    await page.goto(requestURL);
    await expect(page.getByLabel("Certificate authority", { exact: true })).toHaveValue("private:" + rootID);
    await page.getByRole("button", { name: "Next: name it" }).click();
    await page.getByLabel("Credential name", { exact: true }).fill(name);
    const owner = page.locator('select[name="ownerId"]');
    const nextOwner = owner.locator("option").filter({ hasText: "Platform Operations" });
    await expect(nextOwner).toHaveCount(1);
    await owner.selectOption((await nextOwner.getAttribute("value")) ?? "");
    await page.locator('[name="purpose"]').fill("First workload certificate");
    const csr = join(work, "workload.csr"),
      key = join(work, "workload.key");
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
        "/CN=" + name,
        "-addext",
        "subjectAltName=DNS:" + name,
        "-keyout",
        key,
        "-out",
        csr,
      ],
      { stdio: "pipe" },
    );
    await page.getByLabel("Certificate signing request (PKCS#10)", { exact: false }).fill(await readFile(csr, "utf8"));
    await page.getByRole("button", { name: "Next: review" }).click();
    const readyStatus = page.getByRole("status", { name: "Request preview ready" });
    await expect(readyStatus).toBeVisible();
    await page.getByRole("button", { name: "Submit request", exact: true }).click();
    const track = page.getByRole("link", { name: new RegExp(name) });
    await expect(track).toBeVisible();
    await track.click();
    await expect(page).toHaveURL(/request=/);
    console.log("Governed private request", JSON.stringify({ id: new URL(page.url()).searchParams.get("request"), issuer: rootID }));
    const requestID = new URL(page.url()).searchParams.get("request")!;
    // The root was bootstrapped while the tenant still had one operator.
    // Switch back to independent approvals before onboarding the next human.
    await page.goto("/wizard");
    await page.getByLabel("Who approves requests?").selectOption("others");
    await page.getByRole("button", { name: "Save and continue" }).click();
    await expect.poll(() => page.evaluate(async () => (await (await fetch("/api/v1/tenant/single-operator")).json()).enabled)).toBe(false);
    console.log("Independent approval policy saved");
    await page.goto("/admin/access");
    await page.getByRole("button", { name: "Invite a local user", exact: true }).click();
    await page.getByLabel("New local user name").fill("second-admin");
    await expect(page.getByLabel("Initial role")).toHaveValue("viewer");
    await page.getByLabel("Initial role").selectOption("admin");
    await page.getByRole("button", { name: "Create invitation link" }).click();
    const other = await reviewer.newPage();
    other.setDefaultTimeout(10000);
    let stage = "reading the issued link";
    const password = randomBytes(36).toString("base64url");
    try {
      const link = await page.getByLabel("Private invitation link").inputValue();
      await expect(page.getByText("second-admin will join as Administrator.", { exact: true })).toBeVisible();
      stage = "opening the invitation";
      await other.goto(link);
      await other.getByRole("heading", { name: "Accept administrator invitation", level: 1 }).waitFor();
      await expect(other.getByText("second-admin will join as Administrator.", { exact: true })).toBeVisible();
      if (new URL(other.url()).hash) throw new Error("invitation fragment retained");
      await other.getByLabel("Passphrase", { exact: true }).fill(password);
      await other.getByLabel("Confirm passphrase", { exact: true }).fill(password);
      stage = "submitting the invited account";
      const accepted = other.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === "/auth/local/invitations/accept");
      await other.getByRole("button", { name: "Create my administrator account" }).click();
      expect((await accepted).ok()).toBe(true);
      stage = "opening the sign-in form";
      await other.getByRole("link", { name: "Go to sign-in", exact: true }).click();
      stage = "signing in to the invited account";
      await other.locator('input[name="username"]').fill("second-admin");
      await other.locator('input[name="passphrase"]').fill(password);
      await other.getByRole("button", { name: /sign in with passphrase/i }).click();
      await other.waitForURL((url) => url.pathname !== "/login");
    } catch {
      throw new Error("Invitation journey stopped while " + stage + ".");
    }
    await expect.poll(() => other.evaluate(async () => (await (await fetch("/auth/me")).json()).subject)).toBe("second-admin");
    console.log("Opening approval queue");
    await other.goto("/approvals");
    await other.getByText("All pending requests and evidence", { exact: true }).click();
    await other.getByText("Decision lifecycle and history", { exact: true }).click();
    await other.getByRole("button", { name: "Review request", exact: true }).first().click();
    const dialog = other.getByRole("dialog");
    const review = dialog.getByRole("region", { name: "Certificate identifiers to approve" });
    const csrDigest = createHash("sha256")
      .update(execFileSync("openssl", ["req", "-in", csr, "-outform", "DER"]))
      .digest("hex");
    const publicKey = execFileSync("openssl", ["req", "-in", csr, "-noout", "-pubkey"]);
    const keyDigest = createHash("sha256")
      .update(execFileSync("openssl", ["pkey", "-pubin", "-outform", "DER"], { input: publicKey }))
      .digest("hex");
    await expect(review).toContainText(csrDigest);
    await expect(review).toContainText(keyDigest);
    await expect(review).toContainText("ECDSA");
    await expect(review).toContainText("256 bits");
    await expect(review.getByText(name, { exact: true })).toHaveCount(2);
    await expect(review).toContainText("Requested certificate lifetime");
    await expect(review).toContainText("30 days");
    await expect(review).not.toContainText("Effective certificate lifetime");
    await expect(dialog).toContainText("Request deadline");
    const desktop = other.viewportSize();
    await other.setViewportSize({ width: 390, height: 844 });
    await expect.poll(() => dialog.evaluate((node) => node.scrollWidth - node.clientWidth)).toBe(0);
    if (desktop) await other.setViewportSize(desktop);
    await dialog.getByRole("button", { name: "Approve request", exact: true }).click();
    await expect.poll(() => other.evaluate(async (id) => (await (await fetch("/api/v1/issuance-requests/" + id)).json()).status, requestID)).toBe("approved");
    await other.goto("/approvals");
    await other.getByText("All pending requests and evidence", { exact: true }).click();
    await other.getByText("Decision lifecycle and history", { exact: true }).click();
    page = other;
    const issue = page.getByRole("button", { name: "Issue certificate for " + name, exact: true });
    await expect(issue).toBeVisible();
    const preparation = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/issuance-requests/" + requestID + "/prepare"));
    await issue.click();
    const prep = await (await preparation).json();
    expect(prep.issue_idempotency_key).toBeTruthy();

    await expect
      .poll(async () => page.evaluate(async (id) => (await (await fetch("/api/v1/issuance-requests/" + id)).json()).status, requestID), { timeout: 25000 })
      .toBe("issued");
    const proof = await page.evaluate(
      async ({ requestID, rootID, key }) => {
        const request = await (await fetch("/api/v1/issuance-requests/" + requestID)).json();
        if (
          request.status !== "issued" ||
          request.issuer?.id !== rootID ||
          request.sole_operator ||
          request.requester !== "first-admin" ||
          request.decided_by !== "second-admin"
        )
          throw new Error("governed decision or issuer mismatch");
        const url = "/api/v1/identities/" + request.identity_id + "/issuance-result?request_key=" + encodeURIComponent(key);
        const result = await (await fetch(url)).json();
        const roots = await (await fetch("/api/v1/ca/authorities")).json();
        const root = roots.items.find((a: { id: string }) => a.id === rootID);
        if (result.state !== "issued" || !result.certificate_pem || !root?.certificate_pem) throw new Error("public chain or selected authority unavailable");
        return { identity: request.identity_id, pem: result.certificate_pem, root: root.certificate_pem };
      },
      { requestID, rootID, key: prep.issue_idempotency_key },
    );
    const blocks = proof.pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
    expect(blocks?.length).toBeGreaterThan(0);
    const leaf = join(work, "leaf.pem"),
      selected = join(work, "selected.pem"),
      chain = join(work, "chain.pem");
    await writeFile(leaf, blocks![0]);
    await writeFile(selected, proof.root);
    const pubkey = (args: string[]) => execFileSync("openssl", args, { encoding: "utf8" }).trim();
    expect(pubkey(["x509", "-in", leaf, "-pubkey", "-noout"])).toBe(pubkey(["pkey", "-in", key, "-pubout"]));
    const args = ["verify", "-purpose", "sslserver", "-verify_hostname", name, "-CAfile", selected];
    if (blocks!.length > 1) {
      await writeFile(chain, blocks!.slice(1).join("\n"));
      args.push("-untrusted", chain);
    }
    execFileSync("openssl", [...args, leaf]);
    const cert = new X509Certificate(blocks![0]);
    const authority = new X509Certificate(proof.root);
    expect(authority.fingerprint256).not.toBe(expectedCA.fingerprint256);
    console.log(
      "Governed certificate verified",
      JSON.stringify({ requestID, identity: proof.identity, authority: rootID, leaf: cert.fingerprint256, ca: authority.fingerprint256, hostname: name }),
    );
  } finally {
    await reviewer.close();
    await context.close();
    await browser.close();
    await rm(work, { recursive: true, force: true });
  }
});
