import { mutate, req } from "./apiTransport";
import type { CloudFootprint, CloudRemovalPlan, CloudRemovalReceipt } from "./api-types.gen";

// What trstctl wrote into cloud accounts and other targets, and removing the secret copies.
export type { CloudFootprint, CloudRemovalPlan, CloudRemovalReceipt };

export const cloudFootprint = () => req<CloudFootprint>("/api/v1/cloud-footprint");

export const previewCloudRemoval = (target: string, name: string) =>
  req<CloudRemovalPlan>("/api/v1/cloud-footprint/removals/preview", { method: "POST", body: JSON.stringify({ target, name }) });

export const removeCloudCopy = (target: string, name: string, planDigest: string) =>
  mutate<CloudRemovalReceipt>("POST", "/api/v1/cloud-footprint/removals", { target, name, plan_digest: planDigest });

export const deleteDiscoverySource = (id: string, findings: "keep" | "delete") =>
  mutate<void>("DELETE", `/api/v1/discovery/sources/${encodeURIComponent(id)}?findings=${findings}`);
