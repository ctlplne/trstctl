import { useEffect, useState } from "react";
import { hasPermission } from "@/lib/access";
import { api, type Me, type Agent, type Api, type Certificate, type Identity, type Issuer, type SecretMeta } from "@/lib/api";

export type SearchClient = Pick<Api, "certificatePage" | "identities"> & Partial<Pick<Api, "agents" | "issuers" | "secretPage">>;
export type GlobalSearchKind = "agent" | "certificate" | "identity" | "issuer" | "secret";
export type SearchSource = "agents" | "certificates" | "identities" | "issuers" | "secrets";

export interface GlobalSearchResult {
  id: string;
  kind: GlobalSearchKind;
  label: string;
  description: string;
  to: string;
  source: SearchSource;
}

export interface GlobalSearchResponse {
  results: GlobalSearchResult[];
  unavailableSources: SearchSource[];
}

export interface GlobalSearchState extends GlobalSearchResponse {
  loading: boolean;
}

const emptyResponse: GlobalSearchResponse = { results: [], unavailableSources: [] };

function norm(value: unknown): string {
  return String(value ?? "").toLowerCase();
}

function matches(query: string, values: unknown[]): boolean {
  const needle = norm(query).trim();
  if (!needle) return false;
  return values.some((value) => norm(value).includes(needle));
}

function certificateResult(certificate: Certificate): GlobalSearchResult {
  const fingerprint = certificate.fingerprint ? ` · ${certificate.fingerprint}` : "";
  return {
    id: `certificate:${certificate.id}`,
    kind: "certificate",
    label: certificate.subject,
    description: `Certificate · ${certificate.status}${fingerprint}`,
    to: "/certificates",
    source: "certificates",
  };
}

function identityResult(identity: Identity): GlobalSearchResult {
  return {
    id: `identity:${identity.id}`,
    kind: "identity",
    label: identity.name,
    description: `Identity · ${identity.kind} · ${identity.status}`,
    to: "/identities",
    source: "identities",
  };
}

function issuerResult(issuer: Issuer): GlobalSearchResult {
  return {
    id: `issuer:${issuer.id}`,
    kind: "issuer",
    label: issuer.name,
    description: `Issuer · ${issuer.kind} · ${issuer.internal ? "internal" : "external"}`,
    to: "/ca-hierarchy",
    source: "issuers",
  };
}

function secretResult(secret: SecretMeta): GlobalSearchResult {
  return {
    id: `secret:${secret.name}`,
    kind: "secret",
    label: secret.name,
    description: `Secret metadata · version ${secret.version}`,
    to: "/secrets",
    source: "secrets",
  };
}

function agentResult(agent: Agent): GlobalSearchResult {
  return {
    id: `agent:${agent.id}`,
    kind: "agent",
    label: agent.name ?? agent.id,
    description: `Agent · ${agent.status}`,
    to: "/agents",
    source: "agents",
  };
}

function canSearch(user: Me | null | undefined, source: SearchSource): boolean {
  return hasPermission(user, source === "certificates" ? "certs:read" : `${source}:read`);
}

export async function searchInventory(
  query: string,
  client: SearchClient = api,
  allowed: (source: SearchSource) => boolean = () => true,
): Promise<GlobalSearchResponse> {
  const trimmed = query.trim();
  if (!trimmed) return emptyResponse;

  const tasks: Array<{ source: SearchSource; load: () => Promise<GlobalSearchResult[]> }> = [
    {
      source: "certificates",
      load: async () => {
        const page = await client.certificatePage({ limit: 25 });
        return (page.items ?? [])
          .filter((certificate) =>
            matches(trimmed, [
              certificate.subject,
              certificate.fingerprint,
              certificate.serial,
              certificate.issuer,
              certificate.status,
              ...(certificate.sans ?? []),
            ]),
          )
          .map(certificateResult);
      },
    },
    ...(client.issuers
      ? [
          {
            source: "issuers" as const,
            load: async () =>
              (await client.issuers!())
                .filter((issuer) => matches(trimmed, [issuer.name, issuer.id, issuer.kind, issuer.internal ? "internal" : "external"]))
                .map(issuerResult),
          },
        ]
      : []),
    {
      source: "identities",
      load: async () =>
        (await client.identities())
          .filter((identity) => matches(trimmed, [identity.name, identity.id, identity.kind, identity.status, identity.owner_id, identity.issuer_id]))
          .map(identityResult),
    },
    ...(client.secretPage
      ? [
          {
            source: "secrets" as const,
            load: async () => {
              const page = await client.secretPage!({ limit: 25 });
              return (page.items ?? [])
                .filter((secret) => matches(trimmed, [secret.name, secret.version, secret.created_at, secret.updated_at]))
                .map(secretResult);
            },
          },
        ]
      : []),
    ...(client.agents
      ? [
          {
            source: "agents" as const,
            load: async () =>
              (await client.agents!()).filter((agent) => matches(trimmed, [agent.name, agent.id, agent.status, agent.version])).map(agentResult),
          },
        ]
      : []),
  ];

  const permitted = tasks.filter((task) => allowed(task.source));
  const settled = await Promise.allSettled(permitted.map((task) => task.load()));
  const results: GlobalSearchResult[] = [];
  const unavailableSources: SearchSource[] = [];

  settled.forEach((entry, index) => {
    if (entry.status === "fulfilled") {
      results.push(...entry.value);
    } else {
      unavailableSources.push(permitted[index].source);
    }
  });

  return {
    results: results.slice(0, 12),
    unavailableSources,
  };
}

export function useGlobalSearch(query: string, options: { user: Me | null | undefined; client?: SearchClient; enabled?: boolean }): GlobalSearchState {
  const { user, client = api, enabled = true } = options;
  const [state, setState] = useState<GlobalSearchState & { user?: Me | null }>({ ...emptyResponse, loading: false });

  useEffect(() => {
    if (!enabled || !query.trim()) {
      setState({ ...emptyResponse, loading: false });
      return;
    }

    let active = true;
    const allowed = (source: SearchSource) => canSearch(user, source);
    setState({ ...emptyResponse, user, loading: true });
    searchInventory(query, client, allowed)
      .then((response) => {
        if (active) setState({ ...response, user, loading: false });
      })
      .catch(() => {
        const sources: SearchSource[] = ["certificates", "issuers", "identities", "secrets", "agents"];
        if (active) setState({ results: [], unavailableSources: sources.filter(allowed), user, loading: false });
      });
    return () => {
      active = false;
    };
  }, [client, enabled, query, user]);

  return enabled && state.user === user ? state : { ...emptyResponse, loading: false };
}
