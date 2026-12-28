import { bindFirstCertificatePrincipal } from "@/lib/firstCertificateMemory";
import { withOrganization } from "@/lib/organizationSignIn";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { bootstrapApi as api, loginURL } from "@/lib/bootstrapApi";
import {
  sessionEndedEventName,
  sessionResumedEventName,
  setAuthenticatedBrowserTenantID,
  setPreviewTransportIsolation,
  UnauthorizedError,
} from "@/lib/apiTransport";
import type { Me } from "@/lib/api";

/** The static demo build (demo.trstctl.com) sets VITE_TRSTCTL_DEMO=1 at
 * build time: preview becomes available in a production bundle AND starts
 * automatically, so the visitor lands signed-in on the showcase with the
 * transport isolated. The product embed never sets the flag — the
 * embed-purity gate (internal/webui) proves the shipped dist carries no
 * preview identity. */
const demoBuild = import.meta.env.VITE_TRSTCTL_DEMO === "1";
const previewAllowed = import.meta.env.DEV || demoBuild;

const unavailableMethods = {
  oidc: false,
  saml: false,
  ldap: false,
  kerberos: false,
  ntlm: false,
  ldap_password_change: false,
  local: false,
  local_passkey: false,
  local_setup: false,
};

interface AuthState {
  user: Me | null;
  loading: boolean;
  error: string | null;
  oidcAvailable: boolean;
  samlAvailable: boolean;
  ldapAvailable: boolean;
  kerberosAvailable: boolean;
  ntlmAvailable: boolean;
  ldapPasswordChangeAvailable: boolean;
  /** Passphrase sign-in kept in this control plane is available (first administrator claimed). */
  localAvailable: boolean;
  localPasskeyAvailable: boolean;
  /** The install is waiting for its first administrator to claim it. */
  localSetupAvailable: boolean;
  preview: boolean;
  previewAvailable: boolean;
  /** Why the identity provider ended this browser's sign-in, as the server says it. */
  signInEnded?: string;
  startPreview: () => void;
  logout: () => Promise<void>;
  /** The server no longer knows this session; the page stays until the person signs in again. */
  sessionEnded: boolean;
  resumeSession: () => void;
}

type AuthCoreState = Omit<AuthState, "startPreview" | "logout" | "sessionEnded" | "resumeSession">;

const previewUser: Me = {
  subject: "dev-preview",
  tenant_id: "dev-tenant",
  email: "preview@trstctl.local",
  roles: ["admin"],
  permissions: ["*"],
};

const AuthContext = createContext<AuthState>({
  user: null,
  loading: true,
  error: null,
  oidcAvailable: false,
  samlAvailable: false,
  ldapAvailable: false,
  kerberosAvailable: false,
  ntlmAvailable: false,
  ldapPasswordChangeAvailable: false,
  localAvailable: false,
  localPasskeyAvailable: false,
  localSetupAvailable: false,
  preview: false,
  previewAvailable: false,
  startPreview: () => {},
  logout: async () => {},
  sessionEnded: false,
  resumeSession: () => {},
});

/** AuthProvider resolves the current session from /auth/me on mount. */
export function AuthProvider({ children }: { children: ReactNode }) {
  const previewRef = useRef(demoBuild);
  if (demoBuild) {
    setPreviewTransportIsolation(true);
    setAuthenticatedBrowserTenantID(previewUser.tenant_id);
  }
  const [state, setState] = useState<AuthCoreState>(
    demoBuild
      ? // Demo build: land signed-in on the showcase — no /auth/me round-trip,
        // no login click, transport already isolated above.
        {
          user: previewUser,
          loading: false,
          error: null,
          oidcAvailable: false,
          samlAvailable: false,
          ldapAvailable: false,
          kerberosAvailable: false,
          ntlmAvailable: false,
          ldapPasswordChangeAvailable: false,
          localAvailable: false,
          localPasskeyAvailable: false,
          localSetupAvailable: false,
          preview: true,
          previewAvailable: true,
        }
      : {
          user: null,
          loading: true,
          error: null,
          oidcAvailable: false,
          samlAvailable: false,
          ldapAvailable: false,
          kerberosAvailable: false,
          ntlmAvailable: false,
          ldapPasswordChangeAvailable: false,
          localAvailable: false,
          localPasskeyAvailable: false,
          localSetupAvailable: false,
          preview: false,
          previewAvailable: previewAllowed,
        },
  );

  const startPreview = useCallback(() => {
    if (!previewAllowed) return;
    bindFirstCertificatePrincipal(null);
    previewRef.current = true;
    setPreviewTransportIsolation(true);
    setAuthenticatedBrowserTenantID(previewUser.tenant_id);
    setState((current) => ({
      user: previewUser,
      loading: false,
      error: null,
      oidcAvailable: current.oidcAvailable,
      samlAvailable: current.samlAvailable,
      ldapAvailable: current.ldapAvailable,
      kerberosAvailable: current.kerberosAvailable,
      ntlmAvailable: current.ntlmAvailable,
      ldapPasswordChangeAvailable: current.ldapPasswordChangeAvailable,
      localAvailable: current.localAvailable,
      localPasskeyAvailable: current.localPasskeyAvailable,
      localSetupAvailable: current.localSetupAvailable,
      preview: true,
      previewAvailable: true,
    }));
  }, []);

  const logout = useCallback(async () => {
    if (previewRef.current) {
      previewRef.current = false;
      setPreviewTransportIsolation(false);
      setAuthenticatedBrowserTenantID(null);
      setState((current) => ({
        user: null,
        loading: false,
        error: null,
        oidcAvailable: current.oidcAvailable,
        samlAvailable: current.samlAvailable,
        ldapAvailable: current.ldapAvailable,
        kerberosAvailable: current.kerberosAvailable,
        ntlmAvailable: current.ntlmAvailable,
        ldapPasswordChangeAvailable: current.ldapPasswordChangeAvailable,
        localAvailable: current.localAvailable,
        localPasskeyAvailable: current.localPasskeyAvailable,
        localSetupAvailable: current.localSetupAvailable,
        preview: false,
        previewAvailable: previewAllowed,
      }));
      return;
    }

    setState((current) => ({ ...current, error: null }));
    try {
      const result = await api.logout();
      if (result && typeof result === "object" && result.logout_url) {
        // SAML single logout: the local session is already revoked; the IdP
        // session ends when the browser follows its logout service.
        window.location.assign(result.logout_url);
        return;
      }
      bindFirstCertificatePrincipal(null);
      setAuthenticatedBrowserTenantID(null);
      setState((current) => ({
        user: null,
        loading: false,
        error: null,
        oidcAvailable: current.oidcAvailable,
        samlAvailable: current.samlAvailable,
        ldapAvailable: current.ldapAvailable,
        kerberosAvailable: current.kerberosAvailable,
        ntlmAvailable: current.ntlmAvailable,
        ldapPasswordChangeAvailable: current.ldapPasswordChangeAvailable,
        localAvailable: current.localAvailable,
        localPasskeyAvailable: current.localPasskeyAvailable,
        localSetupAvailable: current.localSetupAvailable,
        preview: false,
        previewAvailable: previewAllowed,
      }));
    } catch (err) {
      setState((current) => ({ ...current, loading: false, error: String(err) }));
      throw err;
    }
  }, []);

  // A 401 means the session is gone. The page stays, with what was typed into it, under a prompt
  // to sign in again.
  const [sessionEnded, setSessionEnded] = useState(false);
  const resumeSession = useCallback(() => {
    void api.me().then((user) => {
      const signedIn = signedInRef.current;
      // Another person signed in: nothing on this page is theirs.
      if (!signedIn || user.subject !== signedIn.subject || user.tenant_id !== signedIn.tenant_id) {
        window.location.reload();
        return;
      }
      setAuthenticatedBrowserTenantID(user.tenant_id);
      setSessionEnded(false);
      window.dispatchEvent(new Event(sessionResumedEventName));
    });
  }, []);
  const signedInRef = useRef<Me | null>(null);
  signedInRef.current = state.user;

  useEffect(() => {
    if (demoBuild) return;
    function onSessionEnded() {
      if (previewRef.current || !signedInRef.current) return;
      setSessionEnded(true);
    }
    window.addEventListener(sessionEndedEventName, onSessionEnded);
    return () => window.removeEventListener(sessionEndedEventName, onSessionEnded);
  }, []);

  useEffect(() => {
    if (demoBuild) return; // no session to resolve — preview is the session
    let active = true;
    void (async () => {
      // Login-method discovery is public UI metadata, not the session
      // authority. A transient failure here must hide login actions safely,
      // but it must not evict an already-authenticated operator.
      const methods = await api.authMethods().catch(() => unavailableMethods);
      try {
        const user = await api.me();
        if (!active || previewRef.current) return;
        bindFirstCertificatePrincipal({ tenantId: user.tenant_id, subject: user.subject });
        setAuthenticatedBrowserTenantID(user.tenant_id);
        setState({
          user,
          loading: false,
          error: null,
          oidcAvailable: methods.oidc,
          samlAvailable: methods.saml,
          ldapAvailable: methods.ldap,
          kerberosAvailable: methods.kerberos ?? false,
          ntlmAvailable: methods.ntlm ?? false,
          ldapPasswordChangeAvailable: methods.ldap_password_change ?? false,
          localAvailable: methods.local ?? false,
          localPasskeyAvailable: methods.local_passkey ?? false,
          localSetupAvailable: methods.local_setup ?? false,
          preview: false,
          previewAvailable: import.meta.env.DEV,
        });
      } catch (err) {
        if (!active || previewRef.current) return;
        bindFirstCertificatePrincipal(null);
        if (err instanceof UnauthorizedError) {
          setAuthenticatedBrowserTenantID(null);
          setState({
            user: null,
            loading: false,
            error: null,
            oidcAvailable: methods.oidc,
            samlAvailable: methods.saml,
            ldapAvailable: methods.ldap,
            kerberosAvailable: methods.kerberos ?? false,
            ntlmAvailable: methods.ntlm ?? false,
            ldapPasswordChangeAvailable: methods.ldap_password_change ?? false,
            localAvailable: methods.local ?? false,
            localPasskeyAvailable: methods.local_passkey ?? false,
            localSetupAvailable: methods.local_setup ?? false,
            preview: false,
            previewAvailable: import.meta.env.DEV,
            signInEnded: err.why,
          });
        } else {
          setState({
            user: null,
            loading: false,
            error: String(err),
            oidcAvailable: methods.oidc,
            samlAvailable: methods.saml,
            ldapAvailable: methods.ldap,
            kerberosAvailable: methods.kerberos ?? false,
            ntlmAvailable: methods.ntlm ?? false,
            ldapPasswordChangeAvailable: methods.ldap_password_change ?? false,
            localAvailable: methods.local ?? false,
            localPasskeyAvailable: methods.local_passkey ?? false,
            localSetupAvailable: methods.local_setup ?? false,
            preview: false,
            previewAvailable: import.meta.env.DEV,
          });
        }
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  return <AuthContext.Provider value={{ ...state, startPreview, logout, sessionEnded, resumeSession }}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  return useContext(AuthContext);
}

/** beginLogin sends the browser into the OIDC flow; reauth asks the provider
 * for a fresh sign-in (A277). */
export function beginLogin(returnTo?: string, options?: { reauth?: boolean }) {
  const params = new URLSearchParams();
  if (returnTo) params.set("return_to", returnTo);
  if (options?.reauth) params.set("reauth", "1");
  const query = params.toString();
  window.location.assign(withOrganization(query ? `${loginURL}?${query}` : loginURL));
}

/** beginKerberosLogin sends the browser to the Negotiate-challenged login route (A79). */
export function beginKerberosLogin(returnTo?: string) {
  const query = returnTo ? new URLSearchParams({ return_to: returnTo }).toString() : "";
  window.location.assign(query ? `/auth/kerberos/login?${query}` : "/auth/kerberos/login");
}

/** beginNTLMLogin sends the browser to the NTLM-challenged login route (A80). */
export function beginNTLMLogin(returnTo?: string) {
  const query = returnTo ? new URLSearchParams({ return_to: returnTo }).toString() : "";
  window.location.assign(query ? `/auth/ntlm/login?${query}` : "/auth/ntlm/login");
}

/** beginSAMLLogin starts the configured SAML provider flow; reauth asks the
 * identity provider to sign the person in again (ForceAuthn, A277-O1). */
export function beginSAMLLogin(returnTo?: string, options?: { reauth?: boolean }) {
  const params = new URLSearchParams();
  if (returnTo) params.set("return_to", returnTo);
  if (options?.reauth) params.set("reauth", "1");
  const query = params.toString();
  window.location.assign(query ? `/auth/saml/login?${query}` : "/auth/saml/login");
}
