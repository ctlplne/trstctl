import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { AgentInstallInstructions } from "@/components/AgentInstallInstructions";
import { buildAgentInstallPlan } from "@/lib/agentInstall";

describe("agent command options", () => {
  it("lists the roots of the host only after a person asks", async () => {
    const plan = buildAgentInstallPlan({
      origin: "https://trstctl.example:8443",
      agentName: "web-1",
      agentServer: "agents.trstctl.example:443",
      agentServerName: "agents.trstctl.example",
      multiline: true,
    });
    render(<AgentInstallInstructions plan={plan} />);
    const command = () => screen.getByLabelText("Runnable Linux agent command").textContent ?? "";
    expect(command()).not.toContain("--inventory-os-trust-roots");
    await userEvent.setup().click(screen.getByRole("checkbox", { name: /roots this host trusts/i }));
    expect(command()).toContain(" \\\n  --inventory-os-trust-roots /etc/ssl/certs");
  });
});
