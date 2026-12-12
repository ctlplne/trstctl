import { z } from "zod";
import type { ApplicationCatalogComparison, ApplicationEstate } from "@/lib/api";

const fingerprint = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const record = z.object({
  repository: z.string(),
  commit: z.string(),
  image_digest: z.string(),
  source_report: fingerprint,
  build_record: fingerprint,
  runtime_record: fingerprint,
  built_at: z.iso.datetime({ offset: true }),
});
const catalog = z.object({
  tenant_id: z.string(),
  application_id: z.string(),
  source: z.string(),
  revision: z.string(),
  services: z.array(z.object({ service: z.string(), environment: z.string(), trace: record.optional() })),
});

export type TraceFiles = z.infer<typeof record> & { source: string; revision: string; reviewer?: string };
type Service = ApplicationCatalogComparison["services"][number];
function key(service: Pick<Service, "service" | "environment">) {
  return JSON.stringify([service.service, service.environment]);
}

// The comparison describes the running image. The original file digests belong
// to the submitted catalog. Never carry them over from a previous selection.
export function traceFiles(estate: ApplicationEstate, preview?: string) {
  const files: Record<string, TraceFiles> = {};
  const comparison = estate.comparison;
  if (!comparison?.services.some((item) => item.trace)) return files;
  let input: unknown = estate.reviewed_catalog;
  if (preview !== undefined) {
    // Parse only the exact bytes already accepted by the comparison request.
    try {
      input = JSON.parse(preview);
    } catch {
      return files;
    }
  } else if (!estate.catalog_review?.reviewer || !estate.catalog_sha256 || estate.catalog_review.catalog_sha256 !== estate.catalog_sha256) {
    return files;
  }
  const result = catalog.safeParse(input);
  if (!result.success) return files;
  const data = result.data;
  if (
    data.tenant_id !== estate.tenant_id ||
    data.tenant_id !== comparison.tenant_id ||
    data.application_id !== estate.application_id ||
    data.application_id !== comparison.application_id ||
    data.source !== comparison.source ||
    data.revision !== comparison.revision
  )
    return files;
  const byService = new Map(data.services.map((service) => [key(service), service.trace]));
  if (byService.size !== data.services.length) return files;
  for (const service of comparison.services) {
    const current = service.trace;
    const original = byService.get(key(service));
    if (
      !current ||
      !original ||
      current.commit !== original.commit ||
      current.repository !== original.repository ||
      current.image_digest !== original.image_digest
    )
      continue;
    files[key(service)] = {
      ...original,
      source: data.source,
      revision: data.revision,
      reviewer: preview === undefined ? estate.catalog_review?.reviewer : undefined,
    };
  }
  return files;
}

export function filesForService(files: Record<string, TraceFiles>, service: Service) {
  return files[key(service)];
}
