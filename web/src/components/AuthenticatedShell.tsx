import { AppQueryProvider } from "@/lib/query";
import { useAuth } from "@/auth/AuthProvider";
import { AppShell } from "@/components/AppShell";
import { RbacProvider } from "@/components/rbac";
import { CapabilityProvider } from "@/lib/capabilities";

// Load the tenant catalog with the signed-in shell. None of these providers
// are used by the sign-in, setup or separate provider-plane routes.
export function AuthenticatedShell() {
  const { user, preview } = useAuth();
  if (!user) return null;
  return (
    // Keep the query client inside this lazy route. Leaving the tenant shell
    // discards the client before another session can use its cache.
    <AppQueryProvider>
      <RbacProvider permissions={user.permissions ?? []}>
        <CapabilityProvider enabled={!preview}>
          <AppShell />
        </CapabilityProvider>
      </RbacProvider>
    </AppQueryProvider>
  );
}
