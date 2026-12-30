// SPDX-License-Identifier: BUSL-1.1

import type {
  ADCSDependencies,
  ADCSForest,
  ADCSForestCertificateList,
  ADCSForestList,
  ADCSForestRequest,
  ADCSProgram,
  ADCSProgramList,
  ADCSProgramPreview,
  ADCSProgramRequest,
  ADCSRetirement,
  ADCSWaveResult,
  ADCSEvidencePackage,
} from "@/lib/api-types.gen";
import { mutate, req } from "@/lib/apiTransport";

const base = "/api/v1/adcs-forests";
const one = (id: string) => encodeURIComponent(id);

export const adcsForestsApi = {
  forests: () => req<ADCSForestList>(`${base}/forests`),
  forest: (id: string) => req<ADCSForest>(`${base}/forests/${one(id)}`),
  add: (input: ADCSForestRequest) => mutate<ADCSForest>("POST", `${base}/forests`, input),
  schedule: (id: string, enabled: boolean) => mutate<ADCSForest>("POST", `${base}/forests/${one(id)}/schedule`, { enabled }),
  read: (id: string) => mutate<ADCSForest>("POST", `${base}/forests/${one(id)}/read`),
  remove: (id: string) => mutate<ADCSForest>("DELETE", `${base}/forests/${one(id)}`),
  certificates: (id: string, cursor = "") =>
    req<ADCSForestCertificateList>(`${base}/forests/${one(id)}/certificates?limit=50${cursor ? `&cursor=${one(cursor)}` : ""}`),
  dependencies: (id: string) => req<ADCSDependencies>(`${base}/forests/${one(id)}/dependencies`),
  programs: () => req<ADCSProgramList>(`${base}/programs`),
  program: (id: string) => req<ADCSProgram>(`${base}/programs/${one(id)}`),
  save: (input: ADCSProgramRequest) => mutate<ADCSProgram>("POST", `${base}/programs`, input),
  removeProgram: (id: string) => mutate<ADCSProgram>("DELETE", `${base}/programs/${one(id)}`),
  preview: (id: string) => req<ADCSProgramPreview>(`${base}/programs/${one(id)}/preview`),
  decide: (id: string, group: string, approve: boolean, reason: string, digest: string) =>
    mutate<ADCSProgram>("POST", `${base}/programs/${one(id)}/groups/${one(group)}/decision`, { approve, reason, digest }),
  start: (id: string, wave: number) => mutate<ADCSWaveResult>("POST", `${base}/programs/${one(id)}/waves/${wave}/start`),
  continue: (id: string, group: string) => mutate<ADCSProgram>("POST", `${base}/programs/${one(id)}/groups/${one(group)}/continue`),
  rollback: (id: string, group: string, reason: string) => mutate<ADCSProgram>("POST", `${base}/programs/${one(id)}/groups/${one(group)}/rollback`, { reason }),
  retirement: (id: string) => req<ADCSRetirement>(`${base}/programs/${one(id)}/retirement`),
  accept: (id: string, forest_id: string, ca_config: string, serial: string, reason: string) =>
    mutate<ADCSRetirement>("POST", `${base}/programs/${one(id)}/exceptions`, {
      forest_id,
      ca_config,
      serial,
      reason,
    }),
  retire: (id: string, forest_id: string, ca_config: string) =>
    mutate<ADCSRetirement>("POST", `${base}/programs/${one(id)}/retirement`, {
      forest_id,
      ca_config,
    }),
  evidence: (id: string) => req<ADCSEvidencePackage>(`${base}/programs/${one(id)}/evidence`),
};
