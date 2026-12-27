import { useMemo } from "react";
import { useApiQuery } from "@/lib/query";
import { listSSOPeople } from "@/lib/ssoPeopleApi";

// The names and addresses that sign-ins brought, by the identity provider's ID, so that a
// person is named beside their ID. Only people with access:read may read the list; others
// see the ID alone.
export function useSignInPeople(enabled: boolean): Map<string, string> {
  const people = useApiQuery(["sign-in-people"], () => listSSOPeople({ limit: 200 }), { enabled, retry: false });
  return useMemo(
    () =>
      new Map(
        (people.data?.items ?? []).flatMap((person) => {
          const named = [person.display_name, person.email && `<${person.email}>`].filter(Boolean).join(" ");
          return named ? [[person.subject, named] as const] : [];
        }),
      ),
    [people.data],
  );
}
