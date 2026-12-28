// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "@/i18n/I18nProvider";
import { DestinationPanel } from "../pages/appliancehsm/DestinationPanel";

function Editor({ initial, seen }: { initial: string; seen: (value: string) => void }) {
  const [config, setConfig] = useState(initial);
  return (
    <DestinationPanel
      config={config}
      onChange={(value) => {
        setConfig(value);
        seen(value);
      }}
    />
  );
}

describe("keys in a BIG-IP's HSM", () => {
  let last = "";
  beforeEach(() => {
    last = "";
  });

  it("writes only the settings of the chosen HSM and takes the other way of making a key away", async () => {
    const user = userEvent.setup();
    const seen = vi.fn((value: string) => {
      last = value;
    });
    render(
      <I18nProvider>
        <Editor initial={JSON.stringify({ endpoint: "https://bigip", key_generation: "appliance" })} seen={seen} />
      </I18nProvider>,
    );
    await user.selectOptions(screen.getByLabelText("Where new keys are made"), "network_hsm");
    await user.selectOptions(screen.getByLabelText("Network HSM vendor"), "nshield");
    expect(JSON.parse(last)).toEqual({ endpoint: "https://bigip", key_storage: "network_hsm", hsm_vendor: "nshield" });
    await user.click(screen.getByRole("checkbox", { name: /Allow commands on the device/ }));
    expect(JSON.parse(last).hsm_device_commands).toBe(true);
    await user.selectOptions(screen.getByLabelText("Where new keys are made"), "");
    await waitFor(() => expect(JSON.parse(last)).toEqual({ endpoint: "https://bigip" }));
  });
});
