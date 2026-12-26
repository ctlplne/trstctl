import type { EnrollmentToken } from "@/lib/api";

export interface AgentInstallPlan {
  command: string;
  blockedReason?: string;
  /** Available only for a server-issued host grant. The operator must explicitly select it. */
  hostCommand?: string;
  enrollmentTLS?: boolean;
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
  const plan = { command, trustStoreOption, enrollmentTLS: !loopbackHTTP, loopbackOnly: loopback };
  if (!roles.includes("host")) return plan;
  if (!roles.includes("network")) args.push("--relay-claim");
  args.push("--host-exec-profile ./trstctl-host.json");
  return { ...plan, hostCommand: args.join(separator) };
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

function shellArg(value: string): string {
  if (/^[A-Za-z0-9._:/@-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, "'\\''")}'`;
}
