import { normalizePath } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";
import { configDefaults, defineConfig } from "vitest/config";
import { internMessageKeys } from "./src/i18n/internMessageKeys.ts";
import { consoleAliases, consoleEdition, isPaidSource, paidSourceRoot, resolvePaidDependencies, scanPaidStyles } from "./edition.mjs";
import { buildReport } from "./scripts/build-report.mjs";
import { consoleNotices } from "./scripts/console-notices.mjs";

const webRoot = import.meta.dirname;
const repoRoot = path.resolve(webRoot, "..");
const edition = consoleEdition();
const measuredRoots = edition === "official" ? ["web/src", "ee/web/src"] : ["web/src"];
const sourcePrefix = normalizePath(path.resolve(webRoot, "src")) + "/";
const webModules = path.resolve(webRoot, "node_modules");
const webDependencyAliases = {
  "@testing-library/jest-dom": path.resolve(webModules, "@testing-library/jest-dom"),
  "@testing-library/react": path.resolve(webModules, "@testing-library/react"),
  "@testing-library/user-event": path.resolve(webModules, "@testing-library/user-event"),
  "@vitest/coverage-v8": path.resolve(webModules, "@vitest/coverage-v8"),
  "class-variance-authority": path.resolve(webModules, "class-variance-authority"),
  clsx: path.resolve(webModules, "clsx"),
  "lucide-react": path.resolve(webModules, "lucide-react"),
  react: path.resolve(webModules, "react"),
  "react-dom": path.resolve(webModules, "react-dom"),
  "react/jsx-dev-runtime": path.resolve(webModules, "react/jsx-dev-runtime.js"),
  "react/jsx-runtime": path.resolve(webModules, "react/jsx-runtime.js"),
  "react-router-dom": path.resolve(webModules, "react-router-dom"),
  "tailwind-merge": path.resolve(webModules, "tailwind-merge"),
  vitest: path.resolve(webModules, "vitest"),
  "vitest-axe": path.resolve(webModules, "vitest-axe"),
};

// The production build is emitted into internal/webui/dist so the Go binary can
// embed it (//go:embed). During dev, /api and /auth are proxied to the control
// plane on :8080.
export default defineConfig({
  // Caches of the two consoles never mix.
  cacheDir: path.resolve(webRoot, ".vite", edition),
  plugins: [
    resolvePaidDependencies(),
    scanPaidStyles(edition),
    buildReport({ edition, reportFile: process.env.TRSTCTL_CONSOLE_REPORT, styleSources: edition === "official" ? [paidSourceRoot] : [] }),
    {
      name: "share-translation-keys",
      apply: "build",
      enforce: "pre",
      transform(code, id) {
        const source = id.startsWith(sourcePrefix) || isPaidSource(id);
        if (!source || !/\.tsx?$/.test(id) || id.endsWith(".gen.ts") || id.endsWith("/i18n/messages.ts")) return null;
        const result = internMessageKeys(code, id);
        return result === null ? null : { code: result, map: null };
      },
    },
    react(),
    consoleNotices(webRoot),
  ],
  resolve: { alias: consoleAliases(edition) },
  build: {
    outDir: process.env.TRSTCTL_CONSOLE_OUT ?? path.resolve(webRoot, "../internal/webui/dist"),
    emptyOutDir: true,
    // Repeated safe compression passes remove route scaffolding while
    // preserving the existing shipped-byte budgets.
    minify: "terser",
    terserOptions: { module: true, toplevel: true, compress: { passes: 6 } },
    rollupOptions: {
      output: {
        // Keep the shared glyphs in groups, without loading the whole
        // authenticated console's icon set on the sign-in screen.
        codeSplitting: {
          groups: [
            {
              // All six panels mount together when the user opens decoy
              // credentials. Share one lazy download for this task.
              name: "HoneyTokenWorkflow",
              test: (id) => /\/src\/pages\/secrets\/(?:AWSHoneyToken|HoneyToken|Decoy(?:Database|File|Kubernetes|Secret))Workflow\.tsx$/.test(id),
              includeDependenciesRecursively: false,
              priority: 2,
            },
            {
              name: "transport",
              // Sign-in needs the transport and the calls of the start. The full
              // client is built from those calls while it loads, so they must
              // not lie in the start file, which may load the client itself.
              test: (id) => ["/src/lib/apiTransport.ts", "/src/lib/bootstrapApi.ts"].some((modulePath) => id.includes(modulePath)),
              priority: 3,
            },
            {
              // The frame opens dialogs of its own: an ended session, a change
              // that somebody else made first.
              name: "dialog",
              test: (id) => id.includes("/src/components/Dialog.tsx"),
              includeDependenciesRecursively: false,
              priority: 2,
            },
            {
              name: "icons",
              // ToastProvider uses five icons before sign-in. Leave those
              // and Lucide's common renderer in the initial graph. Only
              // route-specific glyphs belong in this deferred chunk.
              test: (id) => id.includes("/lucide-react/dist/esm/icons/") && !/\/(circle-check|circle-x|info|triangle-alert|x)\.js$/.test(id),
              includeDependenciesRecursively: false,
              priority: 2,
            },
            // These subforms share a page and its validation helpers.
            // Keep the page entry modules separate for the page size checks.
            {
              name: "destination-enrollment",
              test: (id) =>
                /\/src\/(?:pages\/connectors\/(?:ApplianceKeyGenerationField|DestinationFields|DestinationHostField|EndpointBindingWorkflow|EndpointRecoveryReadinessPanel)|lib\/connectorTargetTemplates)\.tsx?$/.test(
                  id,
                ),
              includeDependenciesRecursively: false,
              priority: 2,
            },
            {
              name: "secret-settings",
              test: (id) =>
                /\/src\/(?:pages\/secrets\/(?:DeletedSecrets|SecretSharingWorkflow|SecretRotationScheduleTableParts|ThirdPartyScanResult)|components\/(?:SecretChangePolicy|secrets\/SecretImport))\.tsx$/.test(
                  id,
                ),
              includeDependenciesRecursively: false,
              priority: 2,
            },
            {
              name: "route-support",
              // Keep small route helpers lazy, but compress them as one shared
              // support asset instead of separately wrapped files. Keep
              // certificate helpers off the initial sign-in path.
              test: (id) =>
                [
                  "/src/components/AgentInstallInstructions.tsx",
                  "/src/components/CycloneDXVersionField.tsx",
                  "/src/components/DataGridToolbar.tsx",
                  "/src/components/DataGrid.tsx",
                  "/src/components/SingleOperatorApproval.tsx",
                  "/src/components/wizard/StepShell.tsx",
                  "/src/lib/billingPeriod.ts",
                  "/src/lib/issuanceRequestRecovery.ts",
                  "/src/lib/notificationAttention.ts",
                  "/src/lib/approvalActions.ts",
                  "/src/lib/useProtocolOperation.ts",
                  "/src/lib/backendReview.ts",
                  "/src/components/IdentityPicker.tsx",
                  "/src/components/ShortcutsHelp.tsx",
                  "/src/components/CredentialChip.tsx",
                  "/src/components/DetailDrawer.tsx",
                  "/src/components/EmptyState.tsx",
                  "/src/components/PageHeader.tsx",
                  "/src/components/PageTabs.tsx",
                  "/src/components/ProgressiveTaskList.tsx",
                  "/src/components/ScrollableTableRegion.tsx",
                  "/src/components/dashboard/index.tsx",
                  "/src/components/ui/checkbox.tsx",
                  "/src/components/ui/field.tsx",
                  "/src/components/ui/input.tsx",
                  "/src/components/ui/select.tsx",
                  "/src/components/ui/textarea.tsx",
                  "/src/pages/login/LDAPLoginForm.tsx",
                  "/src/lib/agentInstall.ts",
                  "/src/lib/auditExport.ts",
                  "/src/lib/auditQuery.ts",
                  "/src/lib/apiProblem.ts",
                  "/src/lib/approvalQueue.ts",
                  "/src/lib/cyclonedxVersion.ts",
                  "/src/lib/discoveryAlert.ts",
                  "/src/lib/effectiveOwnership.ts",
                  "/src/lib/endpointIssuers.ts",
                  "/src/lib/importJSONKeys.ts",
                  "/src/lib/onboardingState.ts",
                  "/src/lib/optionalApi.ts",
                  "/src/lib/vaultSigning.ts",
                ].some((modulePath) => id.includes(modulePath)),
              includeDependenciesRecursively: false,
              priority: 1,
            },
          ],
        },
      },
    },
    // Pages remain lazy chunks. English is the only production catalog.
    // `npm run size` enforces the package.json Brotli ceilings for all shipped
    // JavaScript and the complete entry graph, including shared imports.
    // This raw-size warning is an additional signal, not the startup budget.
    chunkSizeWarningLimit: 1300,
  },
  server: {
    fs: { allow: [webRoot, ...(edition === "official" ? [paidSourceRoot] : [])] },
    proxy: {
      "/api": "http://localhost:8080",
      "/auth": "http://localhost:8080",
    },
  },
  test: {
    root: repoRoot,
    include: measuredRoots.map((root) => `${root}/**/*.{test,spec}.{ts,tsx,js,jsx,mts,mtsx,mjs}`),
    // These run against a control plane that a server test starts and names in this variable.
    exclude: [...configDefaults.exclude, ...(process.env.TRSTCTL_CONSOLE_DOWNLOADS ? [] : ["**/*.served.test.tsx"])],
    environment: "jsdom",
    globals: true,
    // This suite is DOM-heavy: every worker owns a complete jsdom + React
    // graph and many files run axe. On the supported audit host, Vitest's
    // CPU-sized default produced 76 false failures, mostly five-second
    // timeouts; the same 156 files passed 670/670 with one worker. Keep the
    // release gate inside that measured memory/CPU envelope. Each CI shard
    // retains this bound, and the required merge checks the full coverage.
    maxWorkers: 1,
    // Longer than the five seconds that findBy and waitFor may wait (src/test/setup.ts):
    // a test on a busy runner then says what was missing instead of only "timed out".
    testTimeout: 15_000,
    setupFiles: [path.resolve(webRoot, "src/test/setup.ts")],
    css: false,
    // The audit harness invokes npm --prefix web with web/src/... file filters.
    // Run Vitest from repo root for those filters, while resolving packages from
    // the web workspace where package.json and node_modules live.
    alias: { ...consoleAliases(edition), ...webDependencyAliases },
    deps: {
      moduleDirectories: [path.resolve(webRoot, "node_modules"), "node_modules"],
    },
    coverage: {
      provider: "v8",
      reporter: ["text", "json-summary"],
      reportsDirectory: path.resolve(webRoot, "coverage"),
      include: [...measuredRoots.map((root) => `${root}/**/*.{ts,tsx}`), "web/scripts/gen-api-types.mjs"],
      exclude: [
        ...measuredRoots.flatMap((root) => [
          `${root}/**/*.gen.ts`,
          // Vitest 4 passes `exclude` directly to picomatch's ignore list.
          // A negated ignore pattern excludes every non-matching file, so the
          // former `!security_sinks` re-include silently produced 0/0 coverage.
          // Express the exception positively: exclude all ordinary test/spec
          // files while retaining security_sinks.test.ts as measured code.
          `${root}/**/!(*security_sinks).{test,spec}.{ts,tsx}`,
          `${root}/**/*.stories.tsx`,
        ]),
        "web/src/main.tsx",
        "web/src/vite-env.d.ts",
        "web/src/test/**",
      ],
      // Shards collect coverage separately; only the required merged run
      // compares the complete result with these unchanged thresholds.
      thresholds:
        process.env.TRSTCTL_WEB_COVERAGE_SHARD === "1"
          ? undefined
          : {
              lines: 75,
              statements: 75,
              functions: 65,
              branches: 70,
              "web/src/lib/api.ts": {
                lines: 80,
                statements: 80,
                functions: 40,
                branches: 75,
              },
              "web/scripts/gen-api-types.mjs": {
                lines: 70,
                statements: 70,
                functions: 65,
                branches: 60,
              },
              "web/src/auth/AuthProvider.tsx": {
                lines: 80,
                statements: 80,
                functions: 60,
                branches: 70,
              },
              "web/src/components/AppShell.tsx": {
                lines: 95,
                statements: 95,
                functions: 95,
                branches: 95,
              },
              "web/src/pages/Identities.tsx": {
                lines: 90,
                statements: 90,
                functions: 90,
                branches: 70,
              },
              "web/src/__tests__/security_sinks.test.ts": {
                lines: 75,
                statements: 75,
                functions: 95,
                branches: 60,
              },
            },
    },
  },
});
