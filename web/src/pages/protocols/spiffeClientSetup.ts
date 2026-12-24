import { translateNow } from "@/i18n/I18nProvider";
import type { SPIFFEHostEntry, SPIFFEQualification } from "@/lib/api";

const requiredChecks = [
  "configured",
  "workload-api-built",
  "activation",
  "tenant-binding",
  "socket-listening",
  "socket-permissions",
  "registration-policy",
  "issuing-path",
  "bounded-capacity",
];

// Never put a remote, relative, ambiguous or multi-line address into an operator's shell.
export function isLocalSocket(uri: string): boolean {
  if (!uri.startsWith("unix:///") || uri.startsWith("unix:////") || uri.endsWith("/")) return false;
  const path = uri.slice("unix:///".length);
  if (/[?#%\\]|[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(path)) return false;
  return path.split("/").every((segment) => segment !== "" && segment !== "." && segment !== "..");
}

export function readySocketEvidence(result: SPIFFEQualification): boolean {
  return (
    isLocalSocket(result.socket_uri) &&
    result.trust_domain.trim() !== "" &&
    result.blockers.length === 0 &&
    result.checks.every((check) => check.passed) &&
    requiredChecks.every((id) => result.checks.some((check) => check.id === id)) &&
    result.supported_operations.includes("FetchX509Bundles") &&
    result.local_workloads_served === result.supported_operations.includes("FetchX509SVID")
  );
}

function shellLiteral(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

// spiffe-helper v0.11 adds unix:// internally. go-spiffe takes a complete URI.
export function spiffeCommands(result: SPIFFEQualification) {
  if (!result.ready || !readySocketEvidence(result)) return [];
  const uri = result.socket_uri;
  const addr = `workloadapi.WithAddr(${JSON.stringify(uri)})`;
  const goLabel = translateNow("source.go.spiffe.7ccff8bcaf");
  if (!result.local_workloads_served || result.hybrid_svids) {
    return [
      { label: translateNow("protocols.spiffeCheck.validatorEnv"), command: `export SPIFFE_ENDPOINT_SOCKET=${shellLiteral(uri)}` },
      { label: goLabel, command: `bundles, err := workloadapi.FetchX509Bundles(ctx, ${addr})` },
    ];
  }
  return [
    {
      label: translateNow("source.spiffe.helper.7ba7061b6b"),
      command: `SPIFFE_ENDPOINT_SOCKET=${shellLiteral(uri.slice("unix://".length))} spiffe-helper -config ./spiffe-helper.conf`,
    },
    { label: goLabel, command: `source, err := workloadapi.NewX509Source(ctx, workloadapi.WithClientOptions(${addr}))` },
  ];
}

/** The host agents that serve workloads, and what each registration entry last received. */
export interface SPIFFEHosts {
  serving: number;
  entries: SPIFFEHostEntry[];
}

export const noSPIFFEHosts: SPIFFEHosts = { serving: 0, entries: [] };

export function spiffeHostsOf(result: Partial<SPIFFEQualification> | null | undefined): SPIFFEHosts {
  return { serving: result?.host_agents_serving ?? 0, entries: result?.host_entries ?? [] };
}
