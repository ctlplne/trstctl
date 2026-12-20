import { fireEvent, render, screen } from "@testing-library/react";
import { describe, it, expect } from "vitest";
import { AgentChannelSetup } from "@/components/AgentChannelSetup";
import { IntlProvider } from "@/i18n/I18nProvider";

function openGuide() {
  render(
    <IntlProvider>
      <AgentChannelSetup />
    </IntlProvider>,
  );
  fireEvent.click(screen.getByRole("button", { name: "Set up a local agent channel" }));
}

describe("Local installer enrollment recovery", () => {
  it.each(["0", "1023", "019443", "19444", "65536", "99999", " 19443", "2000.1", "2000+1", "port", "19443;"])(
    "rejects an invalid or duplicate port %s without a runnable command",
    (value) => {
      openGuide();
      fireEvent.change(screen.getByLabelText("Agent port"), { target: { value } });
      expect(screen.getByRole("alert")).toHaveTextContent(/two different free ports/);
      expect(screen.queryByLabelText("Check the local agent settings")).toBeNull();
      expect(screen.queryByRole("checkbox")).toBeNull();
      expect(screen.queryByRole("button", { name: /copy command/i })).toBeNull();
    },
  );

  it("requires a new review for either port and when the panel reopens", () => {
    openGuide();
    const agree = () => fireEvent.click(screen.getByRole("checkbox"));
    const start = () => screen.queryByLabelText("Start with the local agent channel") as HTMLTextAreaElement | null;
    agree();
    expect(start()?.value).toContain("127.0.0.1:19443");
    fireEvent.change(screen.getByLabelText("Agent port"), { target: { value: "1024" } });
    expect(start()).toBeNull();
    agree();
    expect(start()?.value).toContain("localhost:1024");
    fireEvent.change(screen.getByLabelText("Certificate renewal port"), { target: { value: "65535" } });
    expect(start()).toBeNull();
    agree();
    expect(start()?.value).toContain("ADDR=127.0.0.1:65535");
    expect(start()?.value).not.toContain("19444");
    const button = screen.getByRole("button", { name: "Set up a local agent channel" });
    fireEvent.click(button);
    fireEvent.click(button);
    expect(start()).toBeNull();
    expect(screen.getByRole("checkbox")).not.toBeChecked();
  });
});
