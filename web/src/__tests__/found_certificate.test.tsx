import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "@/auth/AuthProvider";
import { ApiError } from "@/lib/api";
import { certificateDNSNames, certificateRequestCommand } from "@/lib/foundCertificate";
import { endpointBindingDefaultsFromSearch } from "@/lib/endpointBindingDefaults";
import { AppQueryProvider } from "@/lib/query";
import { EndpointBindingWorkflow } from "@/pages/connectors/EndpointBindingWorkflow";
import { RequestCredential } from "@/pages/RequestCredential";

const { mock } = vi.hoisted(() => ({
  mock: {
    me: vi.fn(),
    authMethods: vi.fn(),
    owners: vi.fn(),
    caAuthorities: vi.fn(),
    profiles: vi.fn(),
    externalCAs: vi.fn(),
    getCertificate: vi.fn(),
    getIdentity: vi.fn(),
    issuanceRequests: vi.fn(),
    issuanceRequestIssuers: vi.fn(),
  },
}));
vi.mock("@/lib/bootstrapApi", async (orig) => ({ ...(await orig<typeof import("@/lib/bootstrapApi")>()), bootstrapApi: mock }));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...mock } };
});

const owner = { id: "11111111-1111-4111-8111-111111111119", name: "Payments", kind: "team" };
const certificate = {
  id: "cert-1",
  subject: "CN=shop.example.test,O=Example",
  sans: ["www.example.test", "shop.example.test", "admin@example.test", "10.0.0.5"],
  issuer: "CN=Example Internal CA",
  not_after: "2027-02-01T00:00:00Z",
  deployment_location: "10.0.0.5:443",
  owner_id: owner.id,
  status: "active",
  source: "discovery:network",
};

describe("replacing a certificate trstctl only found", () => {
  beforeEach(() => {
    for (const fn of Object.values(mock)) fn.mockReset();
    mock.authMethods.mockResolvedValue({ oidc: true });
    mock.me.mockResolvedValue({ permissions: ["*"], subject: "dev-1", tenant_id: "t1", email: "dev@example.test" });
    mock.owners.mockResolvedValue([owner]);
    mock.caAuthorities.mockResolvedValue({ items: [] });
    mock.profiles.mockResolvedValue([{ id: "p", name: "web-server", version: 1, active: true, spec: {} }]);
    mock.externalCAs.mockResolvedValue([]);
    mock.getCertificate.mockResolvedValue(certificate);
    mock.issuanceRequests.mockResolvedValue({ items: [], open: 0, guidance: "" });
    mock.issuanceRequestIssuers.mockResolvedValue({ items: [{ source: "platform", id: "ca", name: "Built-in CA", type: "x509", availability: "available" }] });
  });

  it("names every DNS name once, the common name first, and nothing a shell could run", () => {
    expect(certificateDNSNames(certificate)).toEqual(["shop.example.test", "www.example.test"]);
    expect(certificateDNSNames({ subject: 'CN=x";rm -rf ~;".example.test', sans: ["*.example.test", "$(id).example.test"] })).toEqual(["*.example.test"]);
    expect(certificateRequestCommand({ subject: "CN=*.example.test", sans: ["example.test", "10.0.0.5", "fd00::5"] })).toContain(
      '-keyout example.test.key -out example.test.csr -subj "/CN=*.example.test" -addext "subjectAltName=DNS:*.example.test,DNS:example.test,IP:10.0.0.5,IP:fd00::5"',
    );
  });

  it("starts the request from the found certificate and asks for all its names", async () => {
    render(
      <AuthProvider>
        <AppQueryProvider>
          <MemoryRouter initialEntries={["/request?replaces=cert-1"]}>
            <RequestCredential />
          </MemoryRouter>
        </AppQueryProvider>
      </AuthProvider>,
    );
    expect(await screen.findByText(/shop\.example\.test, issued by CN=Example Internal CA, valid until .*, found at 10\.0\.0\.5:443\./)).toBeInTheDocument();
    const agent = new URL(screen.getByRole("link", { name: "Let an agent do it" }).getAttribute("href")!, "https://console.test");
    expect(endpointBindingDefaultsFromSearch(agent.searchParams)).toEqual({
      owner_id: owner.id,
      identity_name: "shop.example.test",
      certificate_id: "cert-1",
    });
    await userEvent.selectOptions(await screen.findByLabelText(/certificate authority/i), "platform:ca");
    await userEvent.click(screen.getByRole("button", { name: "Next: name it" }));
    expect(await screen.findByDisplayValue("shop.example.test")).toBeInTheDocument();
    expect(screen.getByLabelText(/^Owner/)).toHaveValue(owner.id);
    expect(screen.getByText(/subjectAltName=DNS:shop\.example\.test,DNS:www\.example\.test,IP:10\.0\.0\.5"/)).toBeInTheDocument();
    expect(screen.getByDisplayValue("Replaces the certificate found for CN=shop.example.test,O=Example")).toBeInTheDocument();
  });

  it("keeps the form usable when the certificate cannot be read", async () => {
    mock.getCertificate.mockRejectedValue(new ApiError(404, "{}"));
    render(
      <AuthProvider>
        <AppQueryProvider>
          <MemoryRouter initialEntries={["/request?replaces=gone"]}>
            <RequestCredential />
          </MemoryRouter>
        </AppQueryProvider>
      </AuthProvider>,
    );
    expect(await screen.findByText("The found certificate could not be read")).toBeInTheDocument();
    expect(await screen.findByLabelText(/certificate authority/i)).toBeEnabled();
  });

  it("starts the agent's destination from the same certificate and says that it covers one name", async () => {
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <EndpointBindingWorkflow
            targets={[]}
            identities={[]}
            defaults={{ owner_id: owner.id, identity_name: "shop.example.test", certificate_id: "cert-1" }}
            onComplete={() => {}}
          />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByText(/A certificate that an agent installs covers one, shop\.example\.test\./)).toBeInTheDocument();
    expect(screen.getByDisplayValue("shop.example.test")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Request one and install it yourself" })).toHaveAttribute("href", "/request?replaces=cert-1");
  });

  it("opens the form with a revoked identity as the one to replace, although its page is not loaded", async () => {
    mock.getIdentity.mockResolvedValue({
      id: "revoked-1",
      kind: "x509_certificate",
      name: "shop.example.test",
      owner_id: owner.id,
      status: "revoked",
      attributes: { deployment_target_id: "target-2" },
    });
    const target = (id: string, name: string) => ({ id, name, connector: "nginx", enabled: true, config: {} });
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <EndpointBindingWorkflow
            targets={[target("target-1", "Other site"), target("target-2", "Shop")] as never}
            identities={[]}
            defaults={{ replace_identity_id: "revoked-1", owner_id: owner.id }}
            onComplete={() => {}}
          />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByDisplayValue("Replace the certificate of shop.example.test")).toBeInTheDocument();
    expect(screen.getByDisplayValue(/^Shop/)).toBeInTheDocument();
    expect(await screen.findByDisplayValue(/^shop\.example\.test — /)).toHaveValue("revoked-1");
  });
});
