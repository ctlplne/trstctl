/** A stopped organization refuses every sign-in, and the server says why and what to
 * do. Returns that sentence, or null for any other answer. */
export async function organizationStoppedDetail(response: Response): Promise<string | null> {
  if (response.status !== 503) return null;
  const problem = (await response.json().catch(() => null)) as { code?: string; detail?: string } | null;
  return problem?.code === "organization_stopped" ? (problem.detail ?? null) : null;
}
