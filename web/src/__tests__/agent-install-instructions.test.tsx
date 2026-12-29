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

it("gives an agent from a package its settings line and the command that needs no root", () => {
  const plan = buildAgentInstallPlan({
    origin: "https://trstctl.example:8443",
    agentName: "web1.example",
    roles: ["host"],
    agentServer: "trstctl.example:9443",
    agentServerName: "trstctl.example",
  });
  expect(plan.packaged?.steps).toContain("sudo /usr/lib/trstctl-agent/allow-service nginx");
  expect(plan.packaged?.env).toContain('TRSTCTL_AGENT_ARGS="--enroll-url=https://trstctl.example:8443 ');
  expect(plan.packaged?.env).toContain("--bootstrap-token-file=/etc/trstctl-agent/bootstrap-token");
  expect(plan.packaged?.env).toContain("--host-exec-profile=/etc/trstctl-agent/host-profile.json");
  expect(plan.packaged?.env).not.toContain("./");
});

it("leaves the job options out of the settings line for a host agent that only looks", () => {
  const plan = buildAgentInstallPlan({
    origin: "https://trstctl.example:8443",
    agentName: "web1.example",
    roles: ["host"],
    agentServer: "trstctl.example:9443",
    agentServerName: "trstctl.example",
  });
  render(<AgentInstallInstructions plan={plan} deploy={false} />);
  const env = screen.getByLabelText("Settings line for a packaged agent").textContent ?? "";
  expect(env).toContain("--server=trstctl.example:9443");
  expect(env).not.toContain("--relay-claim");
  expect(env).not.toContain("--host-exec-profile");
  expect(screen.getByLabelText("Commands for a packaged agent").textContent).not.toContain("allow-service");
});
