import { expect, it, vi } from "vitest";
import { renderHook, waitFor } from "@testing-library/react";
import { resetPublicBrand, usePublicBrand } from "@/lib/usePublicBrand";

const { getPublicBrand } = vi.hoisted(() => ({ getPublicBrand: vi.fn() }));
vi.mock("@/lib/brandApi", () => ({ getPublicBrand }));
vi.mock("@/lib/api", () => {
  throw new Error("Public sign-in must load without the authenticated API client");
});

it("shares a single public brand read before sign-in and falls back on failure", async () => {
  resetPublicBrand();
  getPublicBrand.mockResolvedValueOnce({ product_name: "Orders", custom: true });
  const first = renderHook(usePublicBrand);
  const second = renderHook(usePublicBrand);
  await waitFor(() => expect(first.result.current.product_name).toBe("Orders"));
  expect(second.result.current.product_name).toBe("Orders");
  expect(getPublicBrand).toHaveBeenCalledTimes(1);
  first.unmount();
  second.unmount();
  resetPublicBrand();
  getPublicBrand.mockRejectedValueOnce(new Error("unavailable"));
  const retry = renderHook(usePublicBrand);
  await waitFor(() => expect(getPublicBrand).toHaveBeenCalledTimes(2));
  expect(retry.result.current).toEqual({ product_name: "trstctl", custom: false });
});
