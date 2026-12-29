import { describe, expect, it } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ShowMore, useShowMore } from "@/components/ShowMore";
import { I18nProvider } from "@/i18n/I18nProvider";

function List({ count, capped = false }: { count: number; capped?: boolean }) {
  const items = Array.from({ length: count }, (_, index) => `item-${index + 1}`);
  const more = useShowMore(items, 5);
  return (
    <div>
      <ul>
        {more.visible.map((item, index) => (
          <li key={item} {...more.itemProps(index)}>
            {item}
          </li>
        ))}
      </ul>
      <ShowMore state={more} capped={capped} />
    </div>
  );
}

const renderList = (count: number, capped = false) =>
  render(
    <I18nProvider>
      <List count={count} capped={capped} />
    </I18nProvider>,
  );

describe("ShowMore", () => {
  it("says how much is shown, reveals twenty at a time, then all, and moves focus to the first new entry", async () => {
    const user = userEvent.setup();
    renderList(60);
    expect(screen.getByRole("status")).toHaveTextContent("Showing 5 of 60");
    expect(screen.queryByText("item-6")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show 20 more" }));
    expect(screen.getByRole("status")).toHaveTextContent("Showing 25 of 60");
    await waitFor(() => expect(screen.getByText("item-6")).toHaveFocus());
    await user.click(screen.getByRole("button", { name: "Show all 60" }));
    expect(screen.getByText("item-60")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Showing all 60");
    await user.click(screen.getByRole("button", { name: "Show fewer" }));
    expect(screen.getByRole("status")).toHaveTextContent("Showing 5 of 60");
  });

  it("stays out of the way when the whole list fits", () => {
    renderList(5);
    expect(screen.queryByTestId("show-more")).not.toBeInTheDocument();
  });

  it("does not present a list the server cut as the whole", () => {
    renderList(5, true);
    expect(screen.getByRole("status")).toHaveTextContent("Showing the newest 5. Older entries are not loaded here.");
  });
});
