import { toPlainAdapter, toPlainStore } from '@oidcraft/adapter'
import { holds, same } from './assert'
import type { Check } from './check'
import { artifact, client, past, session } from './samples'

export const adapterChecks: Check[] = [
  {
    name: 'a missing record is undefined, never a throw',
    run: async adapter => {
      same(await adapter.clients.find('nope'), undefined, 'clients.find of an unknown id')
      same(await adapter.artifacts.find('authorization_code', 'nope'), undefined, 'artifacts.find of an unknown id')
      same(await adapter.sessions.find('nope'), undefined, 'sessions.find of an unknown id')
      same(await adapter.grants.find('nope'), undefined, 'grants.find of an unknown id')
    }
  },
  {
    // MySQL's PAD SPACE collations matched `c1 ` to `c1`; a key compares exactly, as every other store's does.
    name: 'a key with a trailing space names another record',
    run: async adapter => {
      await adapter.clients.upsert?.(client('c1'))
      await adapter.artifacts.upsert(artifact())
      await adapter.sessions.upsert(session())
      same(await adapter.clients.find('c1 '), undefined, 'clients.find with a trailing space')
      same(await adapter.artifacts.find('authorization_code', 'a1 '), undefined, 'artifacts.find with a trailing space')
      same(await adapter.sessions.find(`${session().id} `), undefined, 'sessions.find with a trailing space')
    }
  },
  {
    // A1: the provider holds every adapter as toPlainAdapter makes it, and wraps its stores by spreading them.
    name: 'made plain and spread, every store keeps its methods and still works',
    run: async adapter => {
      const plain = toPlainAdapter(adapter)
      for (const name of ['clients', 'artifacts', 'sessions', 'grants', 'accounts', 'keys', 'replay'] as const) {
        const methods = (store: object) => Object.keys(store).filter(key => typeof (store as Record<string, unknown>)[key] === 'function')
        for (const method of methods(toPlainStore(adapter[name]))) {
          holds(typeof ({ ...plain[name] } as Record<string, unknown>)[method] === 'function', `${name}.${method} after a spread`)
        }
      }
      const artifacts = { ...plain.artifacts }
      await artifacts.upsert(artifact())
      same(await artifacts.consume('authorization_code', 'a1'), true, 'a consume through the spread store')
      same((await adapter.artifacts.find('authorization_code', 'a1'))?.consumedAt !== undefined, true, 'the consume, seen by the original')
    }
  },
  {
    // NFR-P3: storage with its own expiry needs no prune.
    name: 'prune, where an adapter has one, removes what expired across its stores within the limit, and nothing live',
    run: async adapter => {
      for (const id of ['dead1', 'dead2']) {
        await adapter.artifacts.upsert(artifact({ id, kind: 'access_token', expiresAt: past() }))
        await adapter.sessions.upsert(session({ id, expiresAt: past() }))
      }
      await adapter.artifacts.upsert(artifact({ id: 'live', kind: 'access_token' }))
      await adapter.sessions.upsert(session({ id: 'live' }))
      await adapter.replay.claim('prune', 'spent', 0)
      await adapter.replay.claim('prune', 'held', 60)
      if (adapter.prune) {
        const later = Date.now() + 1000
        same(await adapter.prune(later, 1), 1, 'removed within a limit of one')
        same(await adapter.prune(later, 3), 3, 'removed within a limit of three, past the end of one store')
        same(await adapter.prune(later, 10), 1, 'the last expired record')
        same(await adapter.prune(later, 10), 0, 'nothing left to remove')
      }
      same((await adapter.artifacts.find('access_token', 'live'))?.id, 'live', 'the live artifact')
      same((await adapter.sessions.find('live'))?.id, 'live', 'the live session')
      same(await adapter.replay.claim('prune', 'held', 60), false, 'a live replay entry survived the prune')
    }
  },
  {
    // FR-T5: expiry holds on every lookup, not only by id.
    name: 'an expired record is not served by its other lookups either',
    run: async adapter => {
      await adapter.artifacts.upsert(artifact({ id: 'dx', kind: 'family', grantId: 'gx', expiresAt: past() }))
      same(await adapter.artifacts.listBy('grantId', 'gx', 'family'), [], 'an expired artifact found by its grant')
      if (adapter.sessions.listByUpstreamSession) {
        await adapter.sessions.upsert(session({ id: 'sx', idp: 'entra', upstreamSessionId: 'up-gone', expiresAt: past() }))
        same(await adapter.sessions.listByUpstreamSession('entra', 'up-gone'), [], 'an expired session found by its upstream session')
      }
    }
  }
]
