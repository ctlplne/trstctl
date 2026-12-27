// SPDX-License-Identifier: BUSL-1.1
export declare function paidSentences(paid: { key: string; value: string }[], core: { key: string; value: string }[]): string[];
export declare function findPaidContent(
  report: { edition: string; styleSources: string[]; outputs: Record<string, string[]> },
  dist: string,
  sentences: string[],
): string[];
