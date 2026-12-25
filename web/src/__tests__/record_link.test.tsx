import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { RecordLink } from "@/App";

function Where() {
  const { pathname, search } = useLocation();
  return <p>{pathname + search}</p>;
}

describe("the address of one record", () => {
  it.each([
    ["/certificates/9c1a-1", "/certificates?certificate=9c1a-1"],
    ["/identities/4f2b%2F7", "/identities?identity=4f2b%2F7"],
  ])("%s opens its list with the details of that record", (address, expected) => {
    render(
      <MemoryRouter initialEntries={[address]}>
        <Routes>
          <Route path="certificates/:id" element={<RecordLink list="certificates" param="certificate" />} />
          <Route path="identities/:id" element={<RecordLink list="identities" param="identity" />} />
          <Route path="*" element={<Where />} />
        </Routes>
        <Where />
      </MemoryRouter>,
    );
    expect(screen.getAllByText(expected).length).toBeGreaterThan(0);
  });
});
