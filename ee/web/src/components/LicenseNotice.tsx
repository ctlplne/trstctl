// SPDX-License-Identifier: LicenseRef-trstctl-EE

/** The one sentence a paid place shows instead of a control that the server would refuse. */
export function LicenseNotice({ children }: { children: string }) {
  return (
    <p role="note" className="text-sm text-muted-foreground">
      {children}
    </p>
  );
}
