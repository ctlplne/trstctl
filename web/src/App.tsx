import { NotFound } from "@/pages/NotFound";
import { BrowserRouter, Navigate, Route, Routes, useLocation, useParams } from "react-router-dom";
import { lazy, Suspense, useEffect, useRef, type ComponentType, type ReactElement } from "react";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider, useAuth } from "@/auth/AuthProvider";
import { GlobalDialogs } from "@/components/GlobalDialogs";
import { forgetFragment, keepFragment, keptFragment, withLostMark, withoutLostMark } from "@/auth/keptFragment";
import { hasShareToken } from "@/pages/secrets/shareLink";
import { AppErrorBoundary } from "@/components/AppErrorBoundary";
import { ToastProvider } from "@/components/ToastProvider";
import { IntlProvider } from "@/i18n/I18nProvider";
import { RehearsalCopyBanner } from "@/components/RehearsalCopyBanner";
import { isSupportedLocale } from "@/i18n/messages";
import { paidConsole } from "@paid-console";
import { withPaidMessages } from "@/edition/paidMessages";
// Login stays an eager import: it is the pre-auth fast path and must render
// without waiting on a second chunk.
import { Login } from "@/pages/Login";
import { Reauthenticated } from "@/pages/Reauthenticated";
import { ShellFrame } from "@/components/ShellFrame";

/** S-C3: every authenticated page is lazy-loaded, so the entry chunk is the
 * shell (providers, AppShell, Login) and each surface loads on first visit —
 * Vite emits one chunk per page module, which composes naturally with the
 * spaces IA. Pages use named exports; lazyPage adapts them to React.lazy's
 * default-export contract. The Suspense boundary wraps the shell's Outlet. */
function lazyPage<M extends Record<K, ComponentType>, K extends string>(loader: () => Promise<M>, name: K) {
  return lazy(() => loader().then((module) => ({ default: module[name] })));
}

// The navigation shell is needed only after a session is resolved. Keep the
// sign-in entry light while the authenticated shell remains fully available.
const Setup = lazyPage(() => import("@/pages/Setup"), "Setup");
const AppShell = lazyPage(() => import("@/components/AuthenticatedShell"), "AuthenticatedShell");
const Dashboard = lazyPage(() => import("@/pages/Dashboard"), "Dashboard");
const TrustOperations = lazyPage(() => import("@/pages/TrustOperations"), "TrustOperations");
const Certificates = lazyPage(() => import("@/pages/Certificates"), "Certificates");
const Identities = lazyPage(() => import("@/pages/Identities"), "Identities");
const AllIdentities = lazyPage(() => import("@/pages/AllIdentities"), "AllIdentities");
const Owners = lazyPage(() => import("@/pages/Owners"), "Owners");
const Risk = lazyPage(() => import("@/pages/Risk"), "Risk");
const Agents = lazyPage(() => import("@/pages/Agents"), "Agents");
const Wizard = lazyPage(() => import("@/pages/Wizard"), "Wizard");
const Assistant = lazyPage(() => import("@/pages/Assistant"), "Assistant");
const Profiles = lazyPage(() => import("@/pages/Profiles"), "Profiles");
const Audit = lazyPage(() => import("@/pages/Audit"), "Audit");
const Graph = lazyPage(() => import("@/pages/Graph"), "Graph");
const AdcsForests = lazyPage(() => import("@/pages/AdcsForests"), "AdcsForests");
const CmdbSync = lazyPage(() => import("@/pages/CmdbSync"), "CmdbSync");
const Estate = lazyPage(() => import("@/pages/Estate"), "Estate");
const Migration = lazyPage(() => import("@/pages/Migration"), "Migration");
const AdminAccess = lazyPage(() => import("@/pages/AdminAccess"), "AdminAccess");
const PrivilegedAccess = lazyPage(() => import("@/pages/AdminAccess"), "PrivilegedAccess");
const AgentAccess = lazyPage(() => import("@/pages/AgentAccess"), "AgentAccess");
const AdminEditions = lazyPage(() => import("@/pages/Platform"), "AdminEditions");
const AdminSystem = lazyPage(() => import("@/pages/Platform"), "AdminSystem");
const PlatformRedirect = lazyPage(() => import("@/pages/Platform"), "PlatformRedirect");
const Protocols = lazyPage(() => import("@/pages/Protocols"), "Protocols");
const Secrets = lazyPage(() => import("@/pages/Secrets"), "Secrets");
const Policy = lazyPage(() => import("@/pages/Policy"), "Policy");
const ChangeSets = lazyPage(() => import("@/pages/ChangeSets"), "ChangeSets");
const Privacy = lazyPage(() => import("@/pages/Privacy"), "Privacy");
const Integrate = lazyPage(() => import("@/pages/Integrate"), "Integrate");
const ApiExplorer = lazyPage(() => import("@/pages/ApiExplorer"), "ApiExplorer");
const Discovery = lazyPage(() => import("@/pages/Discovery"), "Discovery");
const Posture = lazyPage(() => import("@/pages/Posture"), "Posture");
const CAHierarchy = lazyPage(() => import("@/pages/CAHierarchy"), "CAHierarchy");
const CACompromise = lazyPage(() => import("@/pages/CACompromise"), "CACompromise");
const MoveCertificates = lazyPage(() => import("@/pages/MoveCertificates"), "MoveCertificates");
const Workloads = lazyPage(() => import("@/pages/Workloads"), "Workloads");
const SSHTrust = lazyPage(() => import("@/pages/SSHTrust"), "SSHTrust");
const Connectors = lazyPage(() => import("@/pages/Connectors"), "Connectors");
const OrderedRollouts = lazyPage(() => import("@/pages/ordered/OrderedRollouts"), "OrderedRollouts");
const KeepSiteRenewed = lazyPage(() => import("@/pages/ordered/KeepSiteRenewed"), "KeepSiteRenewed");
const OrderedRolloutPage = lazyPage(() => import("@/pages/ordered/OrderedRolloutPage"), "OrderedRolloutPage");
const CodeSigning = lazyPage(() => import("@/pages/CodeSigning"), "CodeSigning");
const Incidents = lazyPage(() => import("@/pages/Incidents"), "Incidents");
const Approvals = lazyPage(() => import("@/pages/Approvals"), "Approvals");
const Operations = lazyPage(() => import("@/pages/Operations"), "Operations");
const Notifications = lazyPage(() => import("@/pages/Notifications"), "Notifications");
const RequestCredential = lazyPage(() => import("@/pages/RequestCredential"), "RequestCredential");
// The living component catalog is a development instrument, not a customer
// surface. Keeping it out of production removes the full demo-only page from
// every signed image while Vitest and the Vite dev server still exercise it.
const Styleguide = import.meta.env.DEV ? lazyPage(() => import("@/pages/Styleguide"), "Styleguide") : null;
const Journeys = lazyPage(() => import("@/pages/Journeys"), "Journeys");
// The pages that the paid console adds; a console built without it has none.
const paidRoutes = paidConsole.routes.map(({ path, plane, load }) => ({ path, plane, Page: lazy(withPaidMessages(load)) }));

/** RequireAuth gates the app behind a resolved session, redirecting to login
 * when there is none. */
function RequireAuth({ children }: { children: ReactElement }) {
  const location = useLocation();
  const { user, loading } = useAuth();
  const { hash } = location;
  const page = location.pathname + location.search;
  const opened = useRef(false);
  useEffect(() => {
    if (loading) return;
    if (user) {
      opened.current = true;
      forgetFragment();
    } else if (hash && !opened.current) {
      // Not after a sign-out: the next person in this tab must not find it.
      keepFragment(page, hash);
    }
  }, [loading, user, page, hash]);
  if (loading) return <ShellFrame />;
  if (!user) {
    const query = new URLSearchParams({ return_to: hasShareToken(hash) ? withLostMark(page) : page });
    return <Navigate to={`/login?${query}`} replace />;
  }
  const kept = hash ? "" : keptFragment(page);
  if (kept) return <Navigate to={withoutLostMark(page) + kept} replace />;
  return <Suspense fallback={<ShellFrame />}>{children}</Suspense>;
}

/** RecordLink is the address of one record: it opens the list with that record's details. */
export function RecordLink({ list, param }: { list: string; param: string }) {
  const { id = "" } = useParams();
  return <Navigate to={`/${list}?${new URLSearchParams({ [param]: id })}`} replace />;
}

/** AppRoutes is the route table, separated from the router so tests can mount it
 * inside a MemoryRouter. */
export function AppRoutes() {
  return (
    <ToastProvider>
      <Routes>
        <Route path="/login" element={<Login />} />
        {/* First-run: the first administrator claims the install with the setup link. */}
        <Route
          path="/setup"
          element={
            <Suspense fallback={null}>
              <Setup />
            </Suspense>
          }
        />
        {/* A277: where a fresh sign-in window lands before it reports back. */}
        <Route path="/reauthenticated" element={<Reauthenticated />} />
        {/* A standalone page brings its own sign-in, outside the tenant shell. */}
        {paidRoutes
          .filter((route) => route.plane === "standalone")
          .map(({ path, Page }) => (
            <Route
              key={path}
              path={path}
              element={
                <Suspense fallback={null}>
                  <Page />
                </Suspense>
              }
            />
          ))}
        <Route
          element={
            <RequireAuth>
              <AppShell />
            </RequireAuth>
          }
        >
          <Route index element={<Dashboard />} />
          <Route path="trust-operations" element={<TrustOperations />} />
          <Route path="certificates" element={<Certificates />} />
          <Route path="certificates/:id" element={<RecordLink list="certificates" param="certificate" />} />
          <Route path="identities" element={<Identities />} />
          <Route path="identities/all" element={<AllIdentities />} />
          <Route path="identities/:id" element={<RecordLink list="identities" param="identity" />} />
          <Route path="owners" element={<Owners />} />
          <Route path="agents" element={<Agents />} />
          <Route path="discovery" element={<Discovery />} />
          <Route path="profiles" element={<Profiles />} />
          <Route path="request" element={<RequestCredential />} />
          <Route path="ca-hierarchy" element={<CAHierarchy />} />
          <Route path="move-certificates" element={<MoveCertificates />} />
          <Route path="ca-compromise" element={<CACompromise />} />
          <Route path="workloads" element={<Workloads />} />
          <Route path="protocols" element={<Protocols />} />
          <Route path="ssh" element={<SSHTrust />} />
          <Route path="codesign" element={<CodeSigning />} />
          <Route path="secrets" element={<Secrets />} />
          {/* S-C2: the Secrets workspaces are routes in the Secrets space
              sidebar; the page derives its workspace from the pathname, and
              historical /secrets?tab= deep links redirect permanently. */}
          <Route path="secrets/projects" element={<Secrets />} />
          <Route path="secrets/access" element={<Secrets />} />
          <Route path="secrets/developer" element={<Secrets />} />
          <Route path="secrets/sharing" element={<Secrets />} />
          <Route path="secrets/engines" element={<Secrets />} />
          <Route path="secrets/scanning" element={<Secrets />} />
          <Route path="secrets/sync" element={<Secrets />} />
          <Route path="connectors" element={<Connectors />} />
          <Route path="ordered-rollouts" element={<OrderedRollouts />} />
          <Route path="ordered-rollouts/new" element={<KeepSiteRenewed />} />
          <Route path="ordered-rollouts/:id" element={<OrderedRolloutPage />} />
          <Route path="policy" element={<Policy />} />
          <Route path="changes" element={<ChangeSets />} />
          <Route path="risk" element={<Risk />} />
          <Route path="incidents" element={<Incidents />} />
          <Route path="approvals" element={<Approvals />} />
          <Route path="operations" element={<Operations />} />
          <Route path="notifications" element={<Notifications />} />
          <Route path="posture" element={<Posture />} />
          <Route path="graph" element={<Graph />} />
          <Route path="adcs-forests" element={<AdcsForests />} />
          <Route path="cmdb-sync" element={<CmdbSync />} />
          <Route path="estate" element={<Estate />} />
          <Route path="migration" element={<Migration />} />
          <Route path="audit" element={<Audit />} />
          <Route path="privacy" element={<Privacy />} />
          <Route path="integrate" element={<Integrate />} />
          <Route path="integrate/api" element={<ApiExplorer />} />
          <Route path="assistant" element={<Assistant />} />
          <Route path="wizard" element={<Wizard />} />
          <Route path="admin/access" element={<AdminAccess />} />
          <Route path="admin/privileged-access" element={<PrivilegedAccess />} />
          <Route path="admin/agent-access" element={<AgentAccess />} />
          <Route path="admin/system" element={<AdminSystem />} />
          <Route path="admin/editions" element={<AdminEditions />} />
          {/* C-A1: bare /platform is an API-free readiness doorway; its
              historical ?tab= deep links redirect to split /admin/* routes. */}
          <Route path="platform" element={<PlatformRedirect />} />
          {Styleguide ? <Route path="styleguide" element={<Styleguide />} /> : null}
          <Route path="journeys" element={<Journeys />} />
          {paidRoutes
            .filter((route) => route.plane === "shell")
            .map(({ path, Page }) => (
              <Route key={path} path={path} element={<Page />} />
            ))}
          <Route path="*" element={<NotFound />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </ToastProvider>
  );
}

function SessionI18nProvider({ children }: { children: ReactElement }) {
  const { user } = useAuth();
  const serverLocale = user?.locale && isSupportedLocale(user.locale) ? user.locale : undefined;
  return (
    <IntlProvider serverLocale={serverLocale} serverTimeZone={user?.time_zone}>
      {children}
    </IntlProvider>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <SessionI18nProvider>
          <AppErrorBoundary>
            <RehearsalCopyBanner />
            <BrowserRouter>
              <AppRoutes />
            </BrowserRouter>
            <GlobalDialogs />
          </AppErrorBoundary>
        </SessionI18nProvider>
      </AuthProvider>
    </ThemeProvider>
  );
}
