import { same } from './assert'
import type { Check } from './check'
import { past, session } from './samples'

export const sessionChecks: Check[] = [
  {
    name: 'sessions round-trip and list by account',
    run: async adapter => {
      await adapter.sessions.upsert(session())
      await adapter.sessions.upsert(session({ id: 's2' }))
      await adapter.sessions.upsert(session({ id: 's3', accountId: 'u2' }))
      same((await adapter.sessions.listForAccount('u1')).map(found => found.id).sort(), ['s1', 's2'], "u1's sessions")
    }
  },
  {
    // FR-C11: logout notifies every client on this list, so a sign-in racing another must not drop one.
    name: 'of parallel addClient calls, every client is recorded',
    run: async adapter => {
      await adapter.sessions.upsert(session())
      const added = Array.from({ length: 12 }, (_, index) => `rp-${index}`)
      await Promise.all(added.map(clientId => adapter.sessions.addClient('s1', clientId)))
      same((await adapter.sessions.find('s1'))?.clients.sort(), ['c1', ...added].sort(), "the session's clients")
      same((await adapter.sessions.listForAccount('u1'))[0]?.clients.length, 13, "the listed session's clients")
    }
  },
  {
    name: 'addClient leaves a missing session missing',
    run: async adapter => {
      await adapter.sessions.addClient('nope', 'rp')
      same(await adapter.sessions.find('nope'), undefined, 'a session addClient was called on')
      await adapter.sessions.upsert(session())
      await adapter.sessions.destroy('s1')
      await adapter.sessions.addClient('s1', 'rp-2')
      same(await adapter.sessions.find('s1'), undefined, 'a destroyed session addClient was called on')
    }
  },
  {
    name: 'an expired session is never served',
    run: async adapter => {
      await adapter.sessions.upsert(session({ expiresAt: past() }))
      same(await adapter.sessions.find('s1'), undefined, 'an expired session')
    }
  },
  {
    // A7, FR-I10: an update writes the fields it names into a live session and nothing else, its clients least of all.
    name: 'a session updates in place, keeps its clients, and an update never creates one',
    run: async adapter => {
      await adapter.sessions.upsert(session({ secretHash: 'h1' }))
      same((await adapter.sessions.find('s1'))?.secretHash, 'h1', 'the stored secretHash')
      await adapter.sessions.addClient('s1', 'c2')
      same(await adapter.sessions.update('s1', { acr: 'mfa', authTime: 5_000, secretHash: 'h2' }), true, 'an update of a live session')
      const found = await adapter.sessions.find('s1')
      same(found?.acr, 'mfa', 'the updated acr')
      same(found?.authTime, 5_000, 'the updated authTime')
      same(found?.secretHash, 'h2', 'the replaced secretHash')
      same([...(found?.clients ?? [])].sort(), ['c1', 'c2'], 'the clients addClient added')
      same(await adapter.sessions.update('s1', { lastUsedAt: 6_000 }), true, 'an update of lastUsedAt')
      same((await adapter.sessions.find('s1'))?.lastUsedAt, 6_000, 'the stored lastUsedAt')
      same(await adapter.sessions.update('s1', { acr: undefined }), true, 'an update clearing acr')
      same((await adapter.sessions.find('s1'))?.acr, undefined, 'a field an update cleared')
      same(await adapter.sessions.update('nope', { acr: 'mfa' }), false, 'an update of an unknown session')
      same(await adapter.sessions.find('nope'), undefined, 'a session an update would have made')
      await adapter.sessions.upsert(session({ id: 's2', expiresAt: past() }))
      same(await adapter.sessions.update('s2', { acr: 'mfa' }), false, 'an update of an expired session')
    }
  }
]
