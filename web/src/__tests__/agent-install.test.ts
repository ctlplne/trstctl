import { describe, expect, it } from "vitest";
import { buildAgentInstallPlan } from "@/lib/agentInstall";

describe("agent install command contract", () => {
  it("builds an explicit, runnable loopback evaluation command from the base origin", () => {
    const plan = buildAgentInstallPlan({
      origin: "http://127.0.0.1:60280",
      agentName: "qa relay",
      roles: ["network"],
      agentServer: "localhost:61943",
      agentServerName: "localhost",
    });

    expect(plan.blockedReason).toBeUndefined();
    expect(plan.command).toContain("--enroll-url http://127.0.0.1:60280");
    expect(plan.command).toContain("--allow-insecure-loopback-enrollment");
    expect(plan.command).toContain("--server localhost:61943");
    expect(plan.command).toContain("--server-name localhost");
    expect(plan.command).toContain("--name 'qa relay'");
    expect(plan.command).toContain("--ca-bundle ./trstctl-agent-ca.pem");
    expect(plan.command).not.toContain("--enroll-ca-bundle");
    expect(plan.hostCommand).toBeUndefined();
    expect(plan.command).toContain("--relay-claim");
    expect(plan.command).not.toContain("/enroll/bootstrap");
    expect(plan.command).not.toContain("<control-plane");
  });

  it("names the public address when the console is open on a loopback address, and warns when there is none", () => {
    const input = {
      origin: "https://127.0.0.1:62000",
      agentName: "web3",
      roles: ["host" as const],
      agentServer: "host.test:443",
      agentServerName: "host.test",
    };
    const published = buildAgentInstallPlan({ ...input, publicOrigin: "https://trstctl.example:8443" });
    expect(published.command).toContain("--enroll-url https://trstctl.example:8443");
    expect(published.loopbackOnly).toBe(false);
    const unpublished = buildAgentInstallPlan(input);
    expect(unpublished.command).toContain("--enroll-url https://127.0.0.1:62000");
    expect(unpublished.loopbackOnly).toBe(true);
  });

  it("asks for the trust store of the host only when a person adds the option", () => {
    const plan = buildAgentInstallPlan({
      origin: "https://trstctl.example:8443",
      agentName: "host-1",
      roles: ["host"],
      agentServer: "agents.trstctl.example:443",
      agentServerName: "agents.trstctl.example",
    });
    expect(plan.command).not.toContain("--inventory-os-trust-roots");
    expect(plan.hostCommand).not.toContain("--inventory-os-trust-roots");
    expect(plan.trustStoreOption).toBe("--inventory-os-trust-roots /etc/ssl/certs");
  });

  it("uses pinned HTTPS semantics without the loopback escape hatch", () => {
    const plan = buildAgentInstallPlan({
      origin: "https://trstctl.example:8443",
      agentName: "host-1",
      roles: ["host"],
      agentServer: "agents.trstctl.example:443",
      agentServerName: "agents.trstctl.example",
    });

    expect(plan.blockedReason).toBeUndefined();
    expect(plan.command).toContain("--enroll-url https://trstctl.example:8443");
    expect(plan.command).toContain("--server agents.trstctl.example:443");
    expect(plan.command).toContain("--server-name agents.trstctl.example");
    expect(plan.command).not.toContain("--allow-insecure-loopback-enrollment");
    expect(plan.command).not.toContain("--relay-claim");
    expect(plan.command).not.toContain("--host-exec-profile");
    expect(plan.command).toContain("--enroll-ca-bundle ./trstctl-https-ca.pem");
    expect(plan.command).toContain("--ca-bundle ./trstctl-agent-ca.pem");
    expect(plan.hostCommand).toBe(plan.command + " --relay-claim --host-exec-profile ./trstctl-host.json");
  });

  it("can add a host profile to a network relay only for a host grant, without duplicating claims", () => {
    const endpoint = { origin: "https://console.example", agentName: "east", agentServer: "channel.example:9443", agentServerName: "channel.example" };
    const plan = buildAgentInstallPlan({ ...endpoint, roles: ["network", "host"] });
    expect(plan.hostCommand).toBe(plan.command + " --host-exec-profile ./trstctl-host.json");
    expect(plan.hostCommand?.match(/--relay-claim/g)).toHaveLength(1);
    expect(buildAgentInstallPlan(endpoint).hostCommand).toBeUndefined();
    expect(buildAgentInstallPlan({ ...endpoint, roles: ["host"], origin: "http://console.example" }).hostCommand).toBeUndefined();
    expect(buildAgentInstallPlan({ ...endpoint, roles: ["host"], agentServerName: "" }).hostCommand).toBeUndefined();
  });

  it("refuses to print a token-bearing enrollment command on non-loopback HTTP", () => {
    const plan = buildAgentInstallPlan({ origin: "http://trstctl.example:8080", agentName: "host-1" });

    expect(plan.command).toBe("");
    expect(plan.blockedReason).toMatch(/need HTTPS/i);
  });

  it("refuses to guess an agent endpoint when the server did not publish one", () => {
    const plan = buildAgentInstallPlan({ origin: "https://trstctl.example:8443", agentName: "host-1" });

    expect(plan.command).toBe("");
    expect(plan.blockedReason).toMatch(/agent_channel\.public_address/i);
  });
});
