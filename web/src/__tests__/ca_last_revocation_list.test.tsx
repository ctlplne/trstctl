import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { CALastRevocationList, type OpenCeremonyReview } from "@/pages/cahierarchy/CALastRevocationList";

const { req } = vi.hoisted(() => ({ req: vi.fn() }));
vi.mock("@/lib/apiTransport", async (orig) => ({ ...(await orig<typeof import("@/lib/apiTransport")>()), req }));
vi.mock("@/components/rbac", () => ({ useCan: () => true }));

const list = { certificates_end: "2027-06-01T00:00:00Z", covered: false, list_until: "2027-01-08T00:00:00Z" };
const openCeremonyReview: OpenCeremonyReview = vi.fn(async (request, onCreated) => {
  onCreated({ id: "ceremony-1", purpose: request.operation } as never);
});
const view = (status: string, keyDestroyed: boolean) =>
  render(
    <CALastRevocationList caId="ca-1" list={list} status={status} keyDestroyed={keyDestroyed} openCeremonyReview={openCeremonyReview} onPublished={vi.fn()} />,
  );

describe("the last revocation list of a CA", () => {
  beforeEach(() => req.mockReset().mockResolvedValue({}));

  it("is published for a replaced CA with the approved request", async () => {
    view("superseded", false);
    await userEvent.click(screen.getByRole("button", { name: "Ask for approval of the last list" }));
    expect(openCeremonyReview).toHaveBeenCalledWith(
      expect.objectContaining({ operation: "publish_last_crl", authority_id: "ca-1" }),
      expect.anything(),
      expect.anything(),
      expect.anything(),
    );
    await userEvent.click(screen.getByRole("button", { name: "Publish the last revocation list" }));
    await waitFor(() => expect(req).toHaveBeenCalled());
    expect(JSON.parse(req.mock.calls[0][1].body)).toEqual({ ceremony_id: "ceremony-1" });
  });

  it("says what clients get once the key is destroyed, and offers nothing", () => {
    view("superseded", true);
    expect(screen.getByText(/clients get no list/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
