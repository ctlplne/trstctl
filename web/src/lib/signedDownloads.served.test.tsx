import { fireEvent, render, waitFor, within } from "@testing-library/react";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import { ComplianceEvidencePackPanel } from "@/components/ComplianceEvidencePackPanel";
import { AssuranceRecordPanel } from "@/components/certs/AssuranceRecordPanel";
import { api } from "@/lib/api";
import { downloadSameOriginFile } from "@/lib/auditExport";
import { AuditEvidenceBundle, AuditEvidenceParts } from "@/pages/audit/AuditEvidenceBundle";
import { AccessReviewSignedResult } from "@/pages/policy/AccessReviewActs";
import { CBOMCycloneDXExport } from "@/pages/posture/CBOMCycloneDXExport";

// Run by the server test TestConsoleDownloadsVerifyOffline: it starts a control plane, names it
// here, and checks every file that this test saves with the command line's verifier. Other runs
// leave this file out (web/vite.config.ts).
const served = process.env.TRSTCTL_CONSOLE_DOWNLOADS
  ? (JSON.parse(process.env.TRSTCTL_CONSOLE_DOWNLOADS) as {
      server: string;
      token: string;
      out: string;
      certificateID: string;
      campaignID: string;
      reportRunID: string;
    })
  : null;

function readBlob(blob: Blob): Promise<string> {
  if (typeof blob.text === "function") return blob.text();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

describe.skipIf(!served)("files the console downloads from a running server", () => {
  it("saves every signed file as the server sent it", { timeout: 60_000 }, async () => {
    const run = served!;
    mkdirSync(run.out, { recursive: true });
    const serverFetch = globalThis.fetch;
    vi.stubGlobal("fetch", (path: string, init?: RequestInit) =>
      serverFetch(new URL(path, run.server), {
        method: init?.method,
        body: init?.body,
        headers: { ...(init?.headers as Record<string, string>), Authorization: `Bearer ${run.token}` },
      }),
    );
    const blobs = new Map<string, Blob>();
    const saved: Promise<void>[] = [];
    URL.createObjectURL = (blob: Blob) => {
      const url = `blob:${blobs.size}`;
      blobs.set(url, blob);
      return url;
    };
    URL.revokeObjectURL = () => {};
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      const name = this.download;
      const href = this.getAttribute("href") ?? this.href;
      const text = href.startsWith("data:") ? Promise.resolve(decodeURIComponent(href.slice(href.indexOf(",") + 1))) : readBlob(blobs.get(href)!);
      saved.push(text.then((content) => writeFileSync(join(run.out, name), content)));
    });
    const clickDownloads = (container: HTMLElement) => container.querySelectorAll<HTMLAnchorElement>("a[download]").forEach((link) => link.click());

    const pack = await api.complianceEvidencePack("soc2");
    clickDownloads(render(<ComplianceEvidencePackPanel pack={pack} label="SOC 2" />).container);

    const bundle = await api.exportAudit({ limit: "all" });
    clickDownloads(render(<AuditEvidenceBundle bundle={bundle} />).container);
    clickDownloads(render(<AuditEvidenceParts parts={[bundle]} />).container);

    await downloadSameOriginFile(`/api/v1/compliance/report-runs/${run.reportRunID}/artifact`, "scheduled-report.json");

    // The panels link into the console, so they render inside its router.
    const inConsole = (element: ReactElement) => render(<MemoryRouter>{element}</MemoryRouter>);
    const assurance = within(inConsole(<AssuranceRecordPanel certificateId={run.certificateID} />).container);
    fireEvent.click(assurance.getByRole("button", { name: /assurance record/i }));
    fireEvent.click(await assurance.findByRole("button", { name: /download/i }, { timeout: 20_000 }));

    const cbom = render(<CBOMCycloneDXExport />).container;
    for (const button of [...cbom.querySelectorAll("button")].slice(-2)) {
      const before = saved.length;
      fireEvent.click(button);
      await waitFor(() => expect(saved.length).toBe(before + 1), { timeout: 20_000 });
      await waitFor(() => expect(button).toBeEnabled());
    }

    const review = render(<AccessReviewSignedResult campaignId={run.campaignID} completed />).container;
    const before = saved.length;
    fireEvent.click(review.querySelector("button")!);
    await waitFor(() => expect(saved.length).toBe(before + 1), { timeout: 20_000 });

    await Promise.all(saved);
    vi.unstubAllGlobals();
  });
});
