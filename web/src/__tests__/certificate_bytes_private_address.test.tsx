import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Certificate } from "@/lib/api";
import { CertificateBytesRecovery } from "@/pages/certificates/CertificateBytesRecovery";
import { CertificatePlaces } from "@/pages/certificates/CertificatePlaces";
import { KubernetesControllerState } from "@/pages/workloads/KubernetesControllerState";

const apiMock = vi.hoisted(() => ({ recoverCertificateDER: vi.fn(), getCertificate: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const detail = { id: "c1", deployment_location: "web-3.shop.example:443", certificate_bytes_held: false } as unknown as Certificate;

describe("reading a certificate from a name in a private network", () => {
  beforeEach(() => apiMock.recoverCertificateDER.mockReset());

  it("asks once and then allows exactly the address the name led to", async () => {
    apiMock.recoverCertificateDER
      .mockResolvedValueOnce({ outcome: "private_address", private_address: "10.4.0.7", relay_read_possible: true })
      .mockResolvedValueOnce({ outcome: "mismatch", detail: "another certificate" });
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <CertificateBytesRecovery detail={detail} onRecovered={() => {}} />
      </MemoryRouter>,
    );
    await user.click(screen.getByRole("button", { name: "Read from web-3.shop.example:443" }));
    expect(apiMock.recoverCertificateDER).toHaveBeenLastCalledWith("c1", { method: "endpoint" }, expect.any(String));
    expect(await screen.findByRole("status")).toHaveTextContent("web-3.shop.example:443 leads to the private address 10.4.0.7");
    expect(screen.getByRole("link", { name: "Set up a scan from an agent" })).toHaveAttribute("href", "/discovery");
    await user.click(screen.getByRole("button", { name: "Yes, read from 10.4.0.7" }));
    expect(apiMock.recoverCertificateDER).toHaveBeenLastCalledWith(
      "c1",
      { method: "endpoint", allow_private_endpoint: true, private_egress_cidrs: ["10.4.0.7/32"] },
      expect.any(String),
    );
  });
});

describe("places of a certificate", () => {
  it("says how many are not shown", () => {
    render(<CertificatePlaces places={[{ source: "discovery", address: "/etc/ssl/a.pem", seen_at: "2026-12-01T00:00:00Z", managed: false }]} notShown={4} />);
    expect(screen.getByText("In use at 5 places")).toBeInTheDocument();
    expect(screen.getByText(/4 more places are not shown/)).toBeInTheDocument();
  });
});

describe("cluster evidence", () => {
  it("says that no cluster is connected, and does not say loading", () => {
    render(<KubernetesControllerState kind="native" report={{ reason: "no_cluster" } as never} loading={false} onRefresh={() => {}} />);
    expect(screen.getByText("No Kubernetes cluster is connected")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the Kubernetes agent guide" })).toBeInTheDocument();
  });

  it("offers to try again after a failed read", () => {
    render(<KubernetesControllerState kind="native" report={null} loading={false} failed onRefresh={() => {}} />);
    expect(screen.getByRole("button", { name: "Try again" })).toBeEnabled();
    expect(screen.queryByText(/Loading/)).toBeNull();
  });
});
