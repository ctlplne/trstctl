import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AppQueryProvider } from "@/lib/query";
import type { CAAuthority } from "@/lib/api";
import type { CASignedIntermediateList } from "@/lib/api-types.gen";
import { SignedIntermediatesDialog } from "@/pages/cahierarchy/CAHierarchySignedIntermediatesPart";

const { apiMock, downloadMock } = vi.hoisted(() => ({
  apiMock: { listCASignedIntermediates: vi.fn() },
  downloadMock: vi.fn(),
}));
vi.mock("@/lib/api", () => ({ api: apiMock }));
vi.mock("@/lib/downloadText", () => ({ downloadText: downloadMock }));

beforeEach(() => {
  apiMock.listCASignedIntermediates.mockReset();
  downloadMock.mockReset();
});
afterEach(() => vi.unstubAllGlobals());

const authority = { id: "22222222-2222-4222-8222-222222222222", common_name: "Mesh root" } as CAAuthority;

function page(): CASignedIntermediateList {
  return {
    next_cursor: "",
    before: { count: 2, oldest_serial: "AB12", oldest_signed_at: "2026-01-02T03:04:05Z", complete_since: "2026-03-01T00:00:00Z" },
    items: [
      {
        certificate_id: "33333333-3333-4333-8333-333333333333",
        serial: "0A0B",
        subject: "CN=mesh issuing ca",
        fingerprint: "f".repeat(64),
        status: "active",
        signed_at: "2026-04-01T00:00:00Z",
        not_before: "2026-04-01T00:00:00Z",
        not_after: "2026-05-01T00:00:00Z",
        max_path_len: 0,
        permitted_dns_domains: ["mesh.example.test"],
        excluded_dns_domains: [],
        permitted_uri_domains: [],
        ceremony_id: "44444444-4444-4444-8444-444444444444",
        ceremony_opened_by: "operator",
        ceremony_approved_by: ["custodian-one", "custodian-two"],
        certificate_pem: "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
      },
    ],
  };
}

it("lists what a CA signed for outside keys, who allowed it, and since when the list is complete", async () => {
  apiMock.listCASignedIntermediates.mockResolvedValue(page());
  const user = userEvent.setup();
  render(
    <AppQueryProvider>
      <IntlProvider>
        <SignedIntermediatesDialog authority={authority} onClose={() => {}} />
      </IntlProvider>
    </AppQueryProvider>,
  );
  expect(await screen.findByText("CN=mesh issuing ca")).toBeInTheDocument();
  expect(screen.getByText("only mesh.example.test")).toBeInTheDocument();
  expect(screen.getByText("Ceremony opened by operator, approved by custodian-one, custodian-two")).toBeInTheDocument();
  expect(screen.getByText(/2 CA certificates were signed before trstctl kept the certificate/)).toBeInTheDocument();
  expect(screen.getByText(/serial AB12/)).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Download" }));
  expect(downloadMock).toHaveBeenCalledWith("ca-0A0B.pem", expect.stringContaining("BEGIN CERTIFICATE"), "application/x-pem-file");
});

it("says so when nothing was signed", async () => {
  apiMock.listCASignedIntermediates.mockResolvedValue({ items: [], next_cursor: "", before: { count: 0 } });
  render(
    <AppQueryProvider>
      <IntlProvider>
        <SignedIntermediatesDialog authority={authority} onClose={() => {}} />
      </IntlProvider>
    </AppQueryProvider>,
  );
  expect(await screen.findByText(/has signed no CA certificate for a key held outside trstctl/)).toBeInTheDocument();
});
