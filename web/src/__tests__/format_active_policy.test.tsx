import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { formatDateTime } from "@/i18n/format";
import { IntlProvider } from "@/i18n/I18nProvider";

function Direct() {
  return <span data-testid="time">{formatDateTime("2026-12-24T05:14:00Z")}</span>;
}

describe("a time formatted without a policy", () => {
  it("follows the zone of the page, like the pages that read it from the provider", () => {
    const { unmount } = render(
      <IntlProvider initialTimeZone="Asia/Kolkata">
        <Direct />
      </IntlProvider>,
    );
    expect(screen.getByTestId("time").textContent).toContain("10:44");
    unmount();
    expect(formatDateTime("2026-12-24T05:14:00Z")).toContain("5:14");
  });
});
