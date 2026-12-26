import { useEffect, useState } from "react";
import { hasPermission } from "@/lib/access";
import { certificateDisplayName } from "@/lib/certificatePresentation";
import { ApiError, api, type Me, type Agent, type Api, type Certificate, type DiscoveryFinding, type Identity, type Issuer, type SecretMeta } from "@/lib/api";

export type SearchClient = Pick<Api, "certificatePage" | "identityPage"> & Partial<Pick<Api, "agentPage" | "issuers" | "secretPage" | "discoveryFindings">>;
export type GlobalSearchKind = "sshKey" | "agent" | "certificate" | "identity" | "issuer" | "secret";
export type SearchSource = "sshKeys" | "agents" | "certificates" | "identities" | "issuers" | "secrets";

export interface GlobalSearchResult {
  id: string;
  kind: GlobalSearchKind;
  label: string;
  description: string;
  to: string;
  source: SearchSource;
}

/** A source with more matches than are shown, and the page that lists them. */
export interface MoreResults {
  source: SearchSource;
  to: string;
}

export interface GlobalSearchResponse {
  results: GlobalSearchResult[];
  more: MoreResults[];
  unavailableSources: SearchSource[];
}

/** Matches shown of each source. */
const shownPerSource = 5;

export interface GlobalSearchState extends GlobalSearchResponse {
  loading: boolean;
}

const emptyResponse: GlobalSearchResponse = { results: [], more: [], unavailableSources: [] };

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
    label: certificateDisplayName(certificate),
    description: `Certificate · ${certificate.status}${fingerprint}`,
    to: certificate.fingerprint ? `/certificates?fingerprint=${encodeURIComponent(certificate.fingerprint)}` : "/certificates",
    source: "certificates",
  };
}

function identityResult(identity: Identity): GlobalSearchResult {
  return {
    id: `identity:${identity.id}`,
    kind: "identity",
    label: identity.name,
    description: `Identity · ${identity.kind} · ${identity.status}`,
    to: `/identities?identity=${encodeURIComponent(identity.id)}`,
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
    to: `/agents?agent=${encodeURIComponent(agent.id)}`,
    source: "agents",
  };
}

// The comment is what the host's user wrote; it names the key better than its file does.
function sshKeyResult(finding: DiscoveryFinding): GlobalSearchResult {
  const comment = String((finding.metadata as Record<string, unknown> | undefined)?.comment ?? "");
  return {
    id: `sshKey:${finding.id}`,
    kind: "sshKey",
    label: comment || finding.ref,
    description: comment ? finding.ref : "",
    to: `/discovery?finding_id=${encodeURIComponent(finding.id)}`,
    source: "sshKeys",
  };
}

function canSearch(user: Me | null | undefined, source: SearchSource): boolean {
  const permissions: Partial<Record<SearchSource, string>> = { certificates: "certs:read", sshKeys: "discovery:read" };
  return hasPermission(user, permissions[source] ?? `${source}:read`);
}

interface SearchTask {
  source: SearchSource;
  /** Where all matches are listed. */
  page: string;
  load: () => Promise<{ items: GlobalSearchResult[]; more: boolean }>;
}

/** The server searches the whole inventory of a source. Reading a list and filtering it here
 * missed every match beyond the page that was read. */
export async function searchInventory(
  query: string,
  client: SearchClient = api,
  allowed: (source: SearchSource) => boolean = () => true,
): Promise<GlobalSearchResponse> {
  const trimmed = query.trim();
  if (!trimmed) return emptyResponse;
  const search = { limit: shownPerSource, query: trimmed };
  const listed = (path: string) => `${path}?q=${encodeURIComponent(trimmed)}`;

  const tasks: SearchTask[] = [
    {
      source: "certificates",
      page: listed("/certificates"),
      load: async () => {
        const page = await client.certificatePage(search);
        return { items: (page.items ?? []).map(certificateResult), more: Boolean(page.next_cursor) };
      },
    },
  ];
  if (client.issuers) {
    // A tenant has a handful of issuers, and their list has no search of its own.
    const read = client.issuers;
    tasks.push({
      source: "issuers",
      page: "/ca-hierarchy",
      load: async () => {
        const found = (await read()).filter((issuer) => matches(trimmed, [issuer.name, issuer.id, issuer.kind, issuer.internal ? "internal" : "external"]));
        return { items: found.slice(0, shownPerSource).map(issuerResult), more: found.length > shownPerSource };
      },
    });
  }
  tasks.push({
    source: "identities",
    page: listed("/identities"),
    load: async () => {
      const page = await client.identityPage(search);
      return { items: (page.items ?? []).map(identityResult), more: Boolean(page.next_cursor) };
    },
  });
  if (client.secretPage) {
    const read = client.secretPage;
    tasks.push({
      source: "secrets",
      page: "/secrets",
      load: async () => {
        const page = await read(search);
        return { items: (page.items ?? []).map(secretResult), more: Boolean(page.next_cursor) };
      },
    });
  }
  if (client.agentPage) {
    const read = client.agentPage;
    tasks.push({
      source: "agents",
      page: listed("/agents"),
      load: async () => {
        const page = await read(search);
        return { items: (page.agents ?? []).map(agentResult), more: Boolean(page.next_cursor) };
      },
    });
  }

  if (client.discoveryFindings) {
    const read = client.discoveryFindings;
    tasks.push({
      source: "sshKeys",
      page: "/discovery",
      load: async () => {
        const page = await read({ kind: "ssh_key", ...search });
        return { items: (page.items ?? []).map(sshKeyResult), more: Boolean(page.next_cursor) };
      },
    });
  }

  const permitted = tasks.filter((task) => allowed(task.source));
  const settled = await Promise.allSettled(permitted.map((task) => task.load()));
  const response: GlobalSearchResponse = { results: [], more: [], unavailableSources: [] };
  settled.forEach((entry, index) => {
    const { source, page } = permitted[index];
    if (entry.status === "fulfilled") {
      response.results.push(...entry.value.items);
      if (entry.value.more) response.more.push({ source, to: page });
    } else if (!(entry.reason instanceof ApiError && entry.reason.status === 404)) {
      // A service that is switched off answers 404. It holds nothing to search, so nothing
      // is missing from the results.
      response.unavailableSources.push(source);
    }
  });
  return response;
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
        const sources: SearchSource[] = ["certificates", "issuers", "identities", "secrets", "agents", "sshKeys"];
        if (active) setState({ ...emptyResponse, unavailableSources: sources.filter(allowed), user, loading: false });
      });
    return () => {
      active = false;
    };
  }, [client, enabled, query, user]);

  return enabled && state.user === user ? state : { ...emptyResponse, loading: false };
}
