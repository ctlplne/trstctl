import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { ReviewedFindingClaims } from "@/pages/discovery/ReviewedFindingClaims";
import type { DiscoveryFinding, Identity } from "@/lib/api";
import { AppQueryProvider } from "@/lib/query";

it("gives a long list of identities only to the select in use, and keeps each choice", () => {
  const findings = [1, 2, 3].map((n) => ({ id: `f${n}`, ref: `host-${n}`, run_id: "r1", triage_status: "unmanaged" })) as unknown as DiscoveryFinding[];
  const identities = Array.from({ length: 300 }, (_, n) => ({ id: `i${n}`, name: `identity-${n}`, kind: "x509_certificate" })) as unknown as Identity[];
  render(
    <ReviewedFindingClaims
      findings={findings}
      identities={identities}
      principal={{ tenant_id: "t1", subject: "operator" }}
      onUpdated={vi.fn()}
      onClose={vi.fn()}
    />,
    { wrapper: AppQueryProvider },
  );
  const [first, second, third] = screen.getAllByRole<HTMLSelectElement>("combobox");
  // The dialog opens with the first one in use.
  expect(first!.options).toHaveLength(301);
  expect(second!.options).toHaveLength(1);
  fireEvent.change(first!, { target: { value: "i299" } });

  fireEvent.focus(second!);
  expect(second!.options).toHaveLength(301);
  expect(first).toHaveValue("i299");
  expect(first!.options).toHaveLength(2);
  expect(third!.options).toHaveLength(1);
});
