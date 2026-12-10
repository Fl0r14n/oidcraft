import type { Artifact, Session } from '@oidcraft/adapter'

export const EMAIL_PROOF_WINDOW = 5 * 60_000

// FR-I9: an account with only its inbox proves a change by the email sign-in its token's family began with, moments ago.
export const provenByEmail = (session: Session | undefined, family: Artifact | undefined, accountId: string, now = Date.now()) =>
  session?.accountId === accountId &&
  session.amr?.includes('email') === true &&
  now - session.authTime <= EMAIL_PROOF_WINDOW &&
  family?.payload.sessionId === session.id &&
  typeof family.payload.createdAt === 'number' &&
  family.payload.createdAt >= session.authTime
