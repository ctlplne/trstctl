// SPDX-License-Identifier: BUSL-1.1
import type { Plugin } from "vite";

export type ConsoleEdition = "core" | "official";
export declare const webRoot: string;
export declare const repoRoot: string;
export declare const coreSourceRoot: string;
export declare const paidSourceRoot: string;
export declare const paidConsoleModule: string;
export declare function consoleEdition(env?: Record<string, string | undefined>, root?: string): ConsoleEdition;
export declare function sourceRoots(edition?: ConsoleEdition): string[];
export declare function seamEntry(edition?: ConsoleEdition): string;
export declare function tsconfigFile(options?: { build?: boolean; edition?: ConsoleEdition }): string;
export declare function messagesFile(sourceRoot: string): string;
export declare function isPaidSource(file: string): boolean;
export declare function resolvePaidDependencies(): Plugin;
export declare function scanPaidStyles(edition?: ConsoleEdition): Plugin;
export declare function consoleAliases(edition?: ConsoleEdition): Record<string, string>;
