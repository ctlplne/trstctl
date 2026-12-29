import type { EnrollmentToken } from "@/lib/api";

export interface AgentInstallPlan {
  command: string;
  blockedReason?: string;
  /** Available only for a server-issued host grant. The operator must explicitly select it. */
  hostCommand?: string;
  enrollmentTLS?: boolean;
  /** For an agent from a .deb or .rpm package: the lines that enroll it and run it as a service. */
  packaged?: { env: string; steps: string };
  /** The same for a host agent that only lists what it finds: it takes no jobs and may write no service. */
  packagedLook?: { env: string; steps: string };
  /** The command names a loopback address, so it works on the control plane's own computer only. */
  loopbackOnly?: boolean;
  /** The option that also lists the roots this host trusts. A person adds it on purpose: the roots are not services of the host. */
  trustStoreOption?: string;
}

interface AgentInstallPlanInput {
  origin: string;
  agentName: string;
  roles?: EnrollmentToken["roles"];
  agentServer?: string;
  agentServerName?: string;
  /** The installation's public address, when it has one. */
  publicOrigin?: string;
  multiline?: boolean;
}

const trustStoreOption = "--inventory-os-trust-roots /etc/ssl/certs";

/** Build the single agent command used by every console enrollment journey. */
export function buildAgentInstallPlan({
  origin,
  agentName,
  roles = [],
  agentServer,
  agentServerName,
  publicOrigin,
  multiline = false,
}: AgentInstallPlanInput): AgentInstallPlan {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return {
      command: "",
      trustStoreOption,
      blockedReason: "The console URL is not a valid enrollment base URL. Open trstctl from its configured HTTPS address.",
    };
  }

  url = reachableURL(url, publicOrigin);
  const loopback = isLoopbackHostname(url.hostname);
  const loopbackHTTP = url.protocol === "http:" && loopback;
  if (url.protocol !== "https:" && !loopbackHTTP) {
    return {
      command: "",
      trustStoreOption,
      blockedReason:
        "Agent enrollment is blocked on this page because bootstrap tokens need HTTPS. Open trstctl from its configured HTTPS address; plain HTTP is allowed only on this machine's loopback address.",
    };
  }

  const server = agentServer?.trim() ?? "";
  const serverName = agentServerName?.trim() ?? "";
  if (!server || !serverName) {
    return {
      command: "",
      trustStoreOption,
      blockedReason:
        "Agent enrollment is not ready because this control plane did not publish its agent endpoint. Set agent_channel.public_address (TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS) and reload the console.",
    };
  }

  const args = [
    "trstctl-agent",
    `--enroll-url ${shellArg(url.origin)}`,
    ...(loopbackHTTP ? ["--allow-insecure-loopback-enrollment"] : []),
    "--bootstrap-token-file ./trstctl-bootstrap-token",
    `--server ${shellArg(server)}`,
    `--server-name ${shellArg(serverName)}`,
    `--name ${shellArg(agentName.trim() || "edge-agent-1")}`,
    ...(!loopbackHTTP ? ["--enroll-ca-bundle ./trstctl-https-ca.pem"] : []),
    "--ca-bundle ./trstctl-agent-ca.pem",
    "--inventory-cert-roots /etc/ssl,/etc/pki/tls/certs",
    "--inventory-private-key-roots /etc/ssl/private,/etc/ssh",
    ...(roles.includes("network") ? ["--relay-claim"] : []),
  ];
  const separator = multiline ? " \\\n  " : " ";
  const command = args.join(separator);
  const host = roles.includes("host");
  const packagedLook = host ? packagedAgent(args, false) : undefined;
  const plan = {
    command,
    trustStoreOption,
    enrollmentTLS: !loopbackHTTP,
    loopbackOnly: loopback,
    packaged: packagedAgent(args, host),
  };
  if (!roles.includes("host")) return plan;
  if (!roles.includes("network")) args.push("--relay-claim");
  args.push("--host-exec-profile ./trstctl-host.json");
  return { ...plan, packagedLook, hostCommand: args.join(separator) };
}

// The package's service reads its arguments from agent.env, split on spaces, and
// keeps its files in its own folders.
function packagedAgent(command: string[], host: boolean): { env: string; steps: string } {
  const files: Record<string, string> = {
    "--bootstrap-token-file": "/etc/trstctl-agent/bootstrap-token",
    "--enroll-ca-bundle": "/etc/trstctl-agent/https-ca.pem",
    "--ca-bundle": "/etc/trstctl-agent/ca-bundle.pem",
  };
  const args = command.slice(1).map((arg) => {
    const [flag, ...value] = arg.split(" ");
    if (value.length === 0) return flag;
    return `${flag}=${files[flag] ?? value.join(" ").replace(/^'|'$/g, "")}`;
  });
  args.push("--key=/var/lib/trstctl-agent/agent.key", "--cert=/var/lib/trstctl-agent/agent.crt");
  if (host) {
    if (!args.includes("--relay-claim")) args.push("--relay-claim");
    args.push("--host-exec-profile=/etc/trstctl-agent/host-profile.json");
  }
  const copies = [
    "sudo install -m 0640 -g trstctl-agent trstctl-bootstrap-token /etc/trstctl-agent/bootstrap-token",
    ...(args.some((arg) => arg.startsWith("--enroll-ca-bundle=")) ? ["sudo install -m 0644 trstctl-https-ca.pem /etc/trstctl-agent/https-ca.pem"] : []),
    "sudo install -m 0644 trstctl-agent-ca.pem /etc/trstctl-agent/ca-bundle.pem",
    ...(host ? ["sudo /usr/lib/trstctl-agent/allow-service nginx"] : []),
    "sudoedit /etc/trstctl-agent/agent.env",
    "sudo systemctl enable --now trstctl-agent",
  ];
  return { env: `TRSTCTL_AGENT_ARGS="${args.join(" ")}"`, steps: copies.join("\n") };
}

/** A command for another computer must not name this computer's loopback address. */
function reachableURL(url: URL, publicOrigin?: string): URL {
  if (!publicOrigin || !isLoopbackHostname(url.hostname)) return url;
  try {
    const published = new URL(publicOrigin);
    return published.protocol === "https:" && !isLoopbackHostname(published.hostname) ? published : url;
  } catch {
    return url;
  }
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return normalized === "localhost" || normalized === "127.0.0.1" || normalized === "::1";
}

/** A word as a POSIX shell reads it back, for a command that a person is asked to run. */
export function shellArg(value: string): string {
  if (/^[A-Za-z0-9._:/@-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, "'\\''")}'`;
}
