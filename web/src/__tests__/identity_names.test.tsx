import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { useIdentityNames } from "@/components/identityNames";
import { AppQueryProvider } from "@/lib/query";

const { apiMock } = vi.hoisted(() => ({ apiMock: { identities: vi.fn(), connectorTargets: vi.fn() } }));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: apiMock }));

function Choices({ rows }: { rows: { id: string; name: string }[] }) {
  const nameOf = useIdentityNames(rows);
  return (
    <ul>
      {rows.map((row) => (
        <li key={row.id}>{nameOf(row.id, row.name)}</li>
      ))}
    </ul>
  );
}

describe("useIdentityNames", () => {
  it("says where each identity of a shared name is installed", async () => {
    apiMock.identities.mockResolvedValue([
      { id: "1", name: "payroll", attributes: { deployment_target_id: "a" } },
      { id: "2", name: "payroll", attributes: { deployment_target_id: "b" } },
    ]);
    apiMock.connectorTargets.mockResolvedValue({
      items: [
        { id: "a", name: "web1-nginx" },
        { id: "b", name: "web2-apache" },
      ],
    });
    render(
      <AppQueryProvider>
        <Choices
          rows={[
            { id: "1", name: "payroll" },
            { id: "2", name: "payroll" },
            { id: "3", name: "mail" },
          ]}
        />
      </AppQueryProvider>,
    );
    expect(await screen.findByText("payroll on web1-nginx")).toBeInTheDocument();
    expect(screen.getByText("payroll on web2-apache")).toBeInTheDocument();
    expect(screen.getByText("mail")).toBeInTheDocument();
  });
});
