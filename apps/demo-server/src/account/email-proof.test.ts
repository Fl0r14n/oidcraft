import { describe, expect, test } from 'bun:test'
import type { Artifact, Session } from '@oidcraft/adapter'
import { EMAIL_PROOF_WINDOW, provenByEmail } from './email-proof'

const now = Date.now()
const session = (over: Partial<Session> = {}): Session => ({
  id: 's1',
  accountId: 'pia',
  authTime: now - 60_000,
  amr: ['email'],
  clients: [],
  expiresAt: now + 3_600_000,
  ...over
})
const family = (payload: Record<string, unknown> = {}): Artifact => ({
  id: 'f1',
  kind: 'family',
  clientId: 'account',
  payload: { sessionId: 's1', createdAt: now - 59_000, ...payload },
  expiresAt: now + 3_600_000
})

describe('provenByEmail', () => {
  test('a sign-in by email moments ago proves it, through the tokens it began', () => {
    expect(provenByEmail(session(), family(), 'pia', now)).toBe(true)
    expect(provenByEmail(session({ authTime: now - EMAIL_PROOF_WINDOW }), family(), 'pia', now)).toBe(true)
  })

  test('an older one does not', () => {
    expect(provenByEmail(session({ authTime: now - EMAIL_PROOF_WINDOW - 1 }), family(), 'pia', now)).toBe(false)
  })

  // FR-I9: a refresh token stolen before the email sign-in stays in its older family, though its session was signed in again.
  test('nor a token from tokens begun before that sign-in, or in another session, or of none', () => {
    expect(provenByEmail(session(), family({ createdAt: now - 61_000 }), 'pia', now)).toBe(false)
    expect(provenByEmail(session(), family({ sessionId: 's2' }), 'pia', now)).toBe(false)
    expect(provenByEmail(session(), family({ createdAt: undefined }), 'pia', now)).toBe(false)
    expect(provenByEmail(session(), undefined, 'pia', now)).toBe(false)
  })

  test('nor a sign-in another way, another account’s, or none', () => {
    expect(provenByEmail(session({ amr: ['pwd'] }), family(), 'pia', now)).toBe(false)
    const { amr: _, ...unstated } = session()
    expect(provenByEmail(unstated, family(), 'pia', now)).toBe(false)
    expect(provenByEmail(session({ accountId: 'mallory' }), family(), 'pia', now)).toBe(false)
    expect(provenByEmail(undefined, family(), 'pia', now)).toBe(false)
  })
})
