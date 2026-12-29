import { useAuth } from "@/auth/AuthProvider";
import { EditConflictDialog } from "@/components/EditConflictDialog";
import { LeaveGuard } from "@/components/LeaveGuard";
import { SessionEndedDialog } from "@/components/SessionEndedDialog";

/** What every page needs and no page owns: the prompt of an ended session, the question before
 * typed input is dropped, and the comparison of two edits of one record. */
export function GlobalDialogs() {
  const { user, sessionEnded, resumeSession } = useAuth();
  if (!user) return null;
  return (
    <>
      <LeaveGuard />
      <EditConflictDialog />
      {sessionEnded ? <SessionEndedDialog onSignedIn={resumeSession} /> : null}
    </>
  );
}
