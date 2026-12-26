import { holds, same } from './assert'
import type { Check } from './check'
import { session } from './samples'

export const identityChecks: Check[] = [
  {
    // FR-F8: upstream back-channel logout arrives keyed by the upstream session, not ours.
    name: 'sessions are reachable by their upstream session',
    needs: 'identities',
    run: async adapter => {
      holds(
        typeof adapter.sessions.listByUpstreamSession === 'function',
        'sessions.listByUpstreamSession is missing, which brokering needs'
      )
      await adapter.sessions.upsert(session({ idp: 'entra', upstreamSessionId: 'up-1' }))
      await adapter.sessions.upsert(session({ id: 's2', idp: 'entra', upstreamSessionId: 'up-2' }))
      same(
        (await adapter.sessions.listByUpstreamSession('entra', 'up-1'))?.map(found => found.id),
        ['s1'],
        'sessions of upstream session up-1'
      )
    }
  },
  {
    // FR-F5: linking is by (upstream, subject) and nothing else.
    name: 'a linked identity is kept and removed by upstream and subject',
    needs: 'identities',
    run: async adapter => {
      await adapter.identities.upsert({ accountId: 'u1', upstream: 'google', subject: 'g-1', claims: {}, createdAt: Date.now() })
      same((await adapter.identities.find('google', 'g-1'))?.accountId, 'u1', 'the identity by upstream and subject')
      same(await adapter.identities.find('entra', 'g-1'), undefined, 'the same subject at another upstream')
      await adapter.identities.destroy('google', 'g-1')
      same(await adapter.identities.find('google', 'g-1'), undefined, 'a destroyed identity')
    }
  },
  {
    // FR-F5: a subject is the upstream's to choose, so one holding a separator must not reach another upstream's identity.
    name: 'an upstream and subject that join to the same text are still two identities',
    needs: 'identities',
    run: async adapter => {
      await adapter.identities.upsert({ accountId: 'u1', upstream: 'corp', subject: 'eu/42', claims: {}, createdAt: Date.now() })
      same(await adapter.identities.find('corp/eu', '42'), undefined, 'upstream corp/eu, subject 42')
      await adapter.identities.upsert({ accountId: 'u2', upstream: 'corp/eu', subject: '42', claims: {}, createdAt: Date.now() })
      same((await adapter.identities.find('corp', 'eu/42'))?.accountId, 'u1', 'upstream corp, subject eu/42')
    }
  }
]
