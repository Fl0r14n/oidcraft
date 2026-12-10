import { describe, expect, test } from 'bun:test'
import type { Session } from '@oidcraft/adapter'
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

describe('provenByEmail', () => {
  test('a sign-in by email moments ago proves it', () => {
    expect(provenByEmail(session(), 'pia', now)).toBe(true)
    expect(provenByEmail(session({ authTime: now - EMAIL_PROOF_WINDOW }), 'pia', now)).toBe(true)
  })

  test('an older one does not', () => {
    expect(provenByEmail(session({ authTime: now - EMAIL_PROOF_WINDOW - 1 }), 'pia', now)).toBe(false)
  })

  test('nor a sign-in another way, another account’s, or none', () => {
    expect(provenByEmail(session({ amr: ['pwd'] }), 'pia', now)).toBe(false)
    const { amr: _, ...unstated } = session()
    expect(provenByEmail(unstated, 'pia', now)).toBe(false)
    expect(provenByEmail(session({ accountId: 'mallory' }), 'pia', now)).toBe(false)
    expect(provenByEmail(undefined, 'pia', now)).toBe(false)
  })
})
