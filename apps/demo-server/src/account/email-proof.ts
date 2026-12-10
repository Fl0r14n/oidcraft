import type { Session } from '@oidcraft/adapter'

/** How recent a sign-in by email must be to stand for the person, on an account with nothing else to prove it with. */
export const EMAIL_PROOF_WINDOW = 5 * 60_000

/**
 * An account with neither a password nor a passkey has only its inbox (FR-I9), so the sign-in by email its token was
 * issued in, moments ago, is what proves a change to it: an older token is the one a thief would hold.
 */
export const provenByEmail = (session: Session | undefined, accountId: string, now = Date.now()) =>
  session?.accountId === accountId && session.amr?.includes('email') === true && now - session.authTime <= EMAIL_PROOF_WINDOW
