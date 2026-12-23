import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { expect, it } from "vitest";
import { RevokedStillServedPanel } from "@/components/RevokedStillServedPanel";

const service = { identity_id: "identity-shop", name: "shop.example.test", target: "nginx-shop-1", serial: "0c0ffe", revoked_at: "2026-12-20T10:00:00Z" };

function mount(health: Parameters<typeof RevokedStillServedPanel>[0]["health"]) {
  return render(
    <MemoryRouter>
      <RevokedStillServedPanel health={health} />
    </MemoryRouter>,
  );
}

it("names the site that still serves a revoked certificate, links to its replacement and counts the others", () => {
  mount({ revoked_in_service: [service], revoked_in_service_total: 1201 });
  expect(screen.getByText("shop.example.test was revoked, and a site still serves it")).toBeInTheDocument();
  expect(screen.getByText(/^nginx-shop-1 still serves the revoked certificate/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Replace the certificate" })).toHaveAttribute("href", "/identities?identity=identity-shop");
  expect(screen.getByText("1,200 more sites serve a revoked certificate.")).toBeInTheDocument();
});

it("stays quiet when no site serves one, and while nothing is known", () => {
  const { container, rerender } = mount({ revoked_in_service: [], revoked_in_service_total: 0 });
  expect(container).toBeEmptyDOMElement();
  rerender(
    <MemoryRouter>
      <RevokedStillServedPanel health={undefined} />
    </MemoryRouter>,
  );
  expect(container).toBeEmptyDOMElement();
});
