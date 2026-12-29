import { lazy, Suspense } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Eyebrow } from "@/components/typography";
import { Button } from "@/components/ui/button";
import { beginLogin, beginSAMLLogin, beginKerberosLogin, beginNTLMLogin, useAuth } from "@/auth/AuthProvider";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { BrandMark } from "@/components/BrandMark";
import { PoweredByTrstctl } from "@/components/PoweredByTrstctl";
import { usePublicBrand } from "@/lib/usePublicBrand";
import { ErrorState } from "@/components/StatePrimitives";
import { translateNow } from "@/i18n/I18nProvider";

const LDAPLoginForm = lazy(() => import("./login/LDAPLoginForm"));
const LocalPasskeyAction = lazy(() => import("@/components/LocalPasskeyAction").then((module) => ({ default: module.LocalPasskeyAction })));
const LocalLoginForm = lazy(() => import("./login/LocalLoginForm"));

export function Login() {
  const {
    user,
    oidcAvailable,
    samlAvailable,
    ldapAvailable,
    kerberosAvailable,
    ntlmAvailable,
    ldapPasswordChangeAvailable,
    localAvailable,
    localPasskeyAvailable,
    localSetupAvailable,
    previewAvailable,
    startPreview,
    signInEnded,
  } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  // MSP-1: a white-labeled tenant's sign-in carries its brand, with
  // "Powered by trstctl" above the fold.
  const brand = usePublicBrand();
  // The outcome of a test sign-in of an organization's draft, which opens no session.
  const testResult = searchParams.get("test");
  const needsTenantAccess = searchParams.get("error") === "tenant_access_not_configured";
  const signInRefused = searchParams.get("error") === "sign_in_refused";
  const accessRemoved = searchParams.get("error") === "access_removed";
  const otherMethod = searchParams.get("error") === "other_sign_in_method";
  // A local session must verify the same account. Integrated methods
  // reuse an earlier authentication and cannot prove a fresh sign-in.
  const reauth = searchParams.get("reauth") === "1";
  const reauthNotProven = reauth && searchParams.get("error") === "reauthentication_not_proven";
  const localSession = reauth && user?.local_reauthentication ? user : undefined;
  const showOIDC = oidcAvailable && !localSession;
  const showSAML = samlAvailable && !localSession;
  const showLDAP = ldapAvailable && !localSession;
  const showKerberos = kerberosAvailable && !reauth;
  const showNTLM = ntlmAvailable && !reauth;
  const showLocal = localAvailable && (!reauth || !!localSession);
  // A passkey is the way in only where no single sign-on is offered beside the passphrase.
  const otherMethodOffered = showOIDC || showSAML || showLDAP || showKerberos || showNTLM;
  const browserLoginAvailable = showOIDC || showSAML || showLDAP || showKerberos || showNTLM || showLocal;
  const freshSignInMessage = showLocal
    ? "auth.login.reauthLocal"
    : browserLoginAvailable
      ? "auth.login.reauthBody"
      : localAvailable || localSession
        ? "auth.login.reauthResume"
        : "auth.login.reauthUnavailable";

  function enterPreview() {
    startPreview();
    navigate("/");
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-muted/30 p-6">
      <div className="w-full max-w-sm space-y-6">
        {brand.custom ? (
          <div className="flex flex-col items-center gap-3 text-center">
            <PoweredByTrstctl />
            {brand.logo_data_uri ? (
              <img src={brand.logo_data_uri} alt="" data-testid="tenant-brand-logo" className="h-12 w-12 rounded-panel object-contain" />
            ) : null}
            <div>
              <Eyebrow as="p">{translateNow("auth.login.eyebrow")}</Eyebrow>
              <h1 className="text-heading font-semibold tracking-tight">{brand.product_name}</h1>
              {brand.login_message ? <p className="mt-1 text-body text-muted-foreground">{brand.login_message}</p> : null}
            </div>
          </div>
        ) : (
          <div className="flex flex-col items-center gap-3 text-center">
            <BrandMark size="md" />
            <div>
              <Eyebrow as="p">{translateNow("auth.login.eyebrow")}</Eyebrow>
              <h1 className="text-heading font-semibold tracking-tight">{translateNow("source.trstctl.74de2c6ee4")}</h1>
            </div>
          </div>
        )}

        <Card className="border-border/90 shadow-elevation1">
          <CardHeader>
            <CardTitle>
              {translateNow(reauth ? "auth.login.reauthTitle" : browserLoginAvailable ? "auth.login.title" : "auth.browserLoginDisabled.title")}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {testResult && (
              <p role="status" className="mb-4 text-body font-medium">
                {translateNow(testResult === "passed" ? "auth.login.testPassed" : "auth.login.testFailed")}
              </p>
            )}
            {needsTenantAccess && (
              <div className="mb-4">
                <ErrorState title={translateNow("auth.login.tenantAccessTitle")}>{translateNow("auth.login.tenantAccessBody")}</ErrorState>
              </div>
            )}
            {signInRefused && (
              <div className="mb-4">
                <ErrorState title={translateNow("auth.login.refusedTitle")}>{translateNow("auth.login.refusedBody")}</ErrorState>
              </div>
            )}
            {accessRemoved && (
              <div className="mb-4">
                <ErrorState title={translateNow("auth.login.accessRemovedTitle")}>{translateNow("auth.login.accessRemovedBody")}</ErrorState>
              </div>
            )}
            {signInEnded && (
              <div className="mb-4">
                <ErrorState title={translateNow("auth.login.accessRemovedTitle")}>{signInEnded}</ErrorState>
              </div>
            )}
            {otherMethod && (
              <div className="mb-4">
                <ErrorState title={translateNow("auth.login.otherMethodTitle")}>{translateNow("auth.login.otherMethodBody")}</ErrorState>
              </div>
            )}
            {reauthNotProven && (
              <div className="mb-4">
                <ErrorState title={translateNow("auth.login.reauthNotProvenTitle")}>{translateNow("auth.login.reauthNotProvenBody")}</ErrorState>
              </div>
            )}
            <p className="mb-4 text-body text-muted-foreground">
              {translateNow(reauth ? freshSignInMessage : browserLoginAvailable ? "auth.login.body" : "auth.browserLoginDisabled.body")}
            </p>
            {showOIDC && (
              <Button className="min-h-11 w-full" onClick={() => beginLogin(searchParams.get("return_to") ?? undefined, { reauth })}>
                {translateNow("auth.login.action")}
              </Button>
            )}
            {showSAML && (
              <Button
                className="mt-3 min-h-11 w-full"
                variant={oidcAvailable ? "outline" : "default"}
                onClick={() => beginSAMLLogin(searchParams.get("return_to") ?? undefined, { reauth })}
              >
                {translateNow("auth.saml.action")}
              </Button>
            )}
            {showKerberos && (
              <Button
                className="mt-3 min-h-11 w-full"
                variant={oidcAvailable || showSAML ? "outline" : "default"}
                onClick={() => beginKerberosLogin(searchParams.get("return_to") ?? undefined)}
              >
                {translateNow("auth.kerberos.action")}
              </Button>
            )}
            {showNTLM && (
              <Button
                className="mt-3 min-h-11 w-full"
                variant={oidcAvailable || showSAML || showKerberos ? "outline" : "default"}
                onClick={() => beginNTLMLogin(searchParams.get("return_to") ?? undefined)}
              >
                {translateNow("auth.ntlm.action")}
              </Button>
            )}
            {showLDAP && (
              <Suspense
                fallback={
                  <p role="status" className="mt-4 text-body">
                    {translateNow("app.loading")}
                  </p>
                }
              >
                <LDAPLoginForm
                  returnTo={searchParams.get("return_to") ?? undefined}
                  secondary={oidcAvailable || showSAML || showKerberos || showNTLM}
                  passwordChange={ldapPasswordChangeAvailable}
                />
              </Suspense>
            )}
            {showLocal && (
              <Suspense
                fallback={
                  <p role="status" className="mt-4 text-body">
                    {translateNow("app.loading")}
                  </p>
                }
              >
                {localPasskeyAvailable && <LocalPasskeyAction purpose="login" prior={localSession} returnTo={searchParams.get("return_to") ?? undefined} />}
                {!localPasskeyAvailable &&
                  !otherMethodOffered &&
                  (/^\d+(?:\.\d+){3}$/.test(window.location.hostname) || window.location.hostname.startsWith("[")) && (
                    <p className="text-caption text-muted-foreground">{translateNow("auth.passkey.nameRequired")}</p>
                  )}
                <LocalLoginForm prior={localSession} returnTo={searchParams.get("return_to") ?? undefined} secondary={otherMethodOffered} />
              </Suspense>
            )}
            {localSetupAvailable && !browserLoginAvailable && <p className="mt-4 text-body">{translateNow("auth.local.setupPending")}</p>}
            {previewAvailable && !reauth && (
              <div className="mt-4 border-t border-border pt-4">
                <p className="mb-3 text-caption text-muted-foreground">{translateNow("source.preview.uses.sample.data.in.this.browser.a.7b39b478d2")}</p>
                <Button className="w-full" variant="outline" onClick={enterPreview}>
                  {translateNow("source.preview.ui.without.backend.ad12297cd6")}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </main>
  );
}
