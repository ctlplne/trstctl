import { isOfflineRoot } from "@/lib/caAuthority";
import type { CAAuthority, EndpointIssuer, ExternalCA } from "./api-types.gen";
import type { useTranslation } from "@/i18n/I18nProvider";

const platformIssuer: EndpointIssuer = {
  source: "platform",
  id: "trstctl-issuing-ca",
  name: "trstctl issuing CA",
  type: "built-in",
  availability: "available",
};

export function endpointIssuers(externalCAs: ExternalCA[], privateCAs: CAAuthority[]): (EndpointIssuer & { available: boolean })[] {
  return [
    { ...platformIssuer, available: true },
    ...externalCAs.map((issuer) => ({
      source: "external" as const,
      id: issuer.id,
      name: issuer.name,
      type: issuer.type,
      availability: issuer.status,
      available: issuer.status === "available",
    })),
    // An offline root cannot sign here, so it is never a choice.
    ...privateCAs
      .filter((issuer) => !isOfflineRoot(issuer))
      .map((issuer) => ({
        source: "private" as const,
        id: issuer.id,
        name: issuer.common_name,
        type: issuer.kind,
        availability: issuer.status,
        available: issuer.status === "active",
      })),
  ];
}

export function encodeIssuer(issuer: Pick<EndpointIssuer, "source" | "id">): string {
  return `${issuer.source}:${issuer.id}`;
}

export function decodeIssuer(value: string): Pick<EndpointIssuer, "source" | "id"> | null {
  const separator = value.indexOf(":");
  if (separator < 1) return null;
  const source = value.slice(0, separator);
  const id = value.slice(separator + 1);
  if ((source !== "platform" && source !== "private" && source !== "external") || !id) return null;
  return { source, id };
}

export function sourceLabel(source: EndpointIssuer["source"], t: ReturnType<typeof useTranslation>["t"]): string {
  if (source === "external") return t("connectors.binding.sourceExternal");
  if (source === "private") return t("connectors.binding.sourcePrivate");
  return t("connectors.binding.sourcePlatform");
}
