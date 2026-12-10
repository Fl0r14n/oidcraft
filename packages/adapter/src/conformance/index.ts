import type { Adapter, Artifact, Client, FullAdapter, Grant, Passkey, Realm, Session } from '@oidcraft/adapter'
import { toPlainAdapter, toPlainStore } from '@oidcraft/adapter'

/** The stores beyond the core seven; a check that needs one runs only when the adapter claims it. */
export type OptionalStore = 'identities' | 'credentials' | 'passkeys' | 'realms'

export type ConformanceOptions = {
  /** The optional stores this adapter implements; each is then held to the same checks as the core. */
  implements?: OptionalStore[]
}

/** One guarantee. `run` resolves when the adapter keeps it and throws a `ConformanceError` when it does not. */
export type ConformanceCheck = {
  name: string
  run: () => Promise<void>
}

export class ConformanceError extends Error {
  override name = 'ConformanceError'
}

const comparable = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(comparable)
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([, field]) => field !== undefined)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, field]) => [key, comparable(field)])
    )
  }
  return value
}

const show = (value: unknown) => (value === undefined ? 'undefined' : JSON.stringify(comparable(value)))

const same = (actual: unknown, expected: unknown, what: string) => {
  if (show(actual) !== show(expected)) throw new ConformanceError(`${what}: expected ${show(expected)}, got ${show(actual)}`)
}

const holds = (condition: boolean, what: string) => {
  if (!condition) throw new ConformanceError(what)
}

const isInstant = (value: unknown, what: string) => holds(Number.isSafeInteger(value), `${what} is not epoch milliseconds`)

const soon = (seconds = 60) => Date.now() + seconds * 1000
const past = () => Date.now() - 1000

const client = (clientId: string): Client => ({
  clientId,
  redirectUris: [`https://rp.example.com/${clientId}`],
  grantTypes: ['authorization_code'],
  responseTypes: ['code'],
  scopes: ['openid'],
  tokenEndpointAuthMethod: 'none',
  createdAt: Date.now(),
  updatedAt: Date.now()
})

const artifact = (over: Partial<Artifact> = {}): Artifact => ({
  id: 'a1',
  kind: 'authorization_code',
  clientId: 'c1',
  payload: {},
  expiresAt: soon(),
  ...over
})

const session = (over: Partial<Session> = {}): Session => ({
  id: 's1',
  accountId: 'u1',
  authTime: Date.now(),
  clients: ['c1'],
  expiresAt: soon(),
  ...over
})

const grant = (over: Partial<Grant> = {}): Grant => ({
  id: 'g1',
  accountId: 'u1',
  clientId: 'c1',
  scopes: ['openid'],
  claims: [],
  resources: {},
  createdAt: Date.now(),
  ...over
})

const credential = (accountId: string, username: string) => ({
  accountId,
  username,
  passwordHash: '$argon2id$stub',
  claims: { name: 'Ada' },
  failedAttempts: 0,
  createdAt: 1_000,
  updatedAt: 2_000
})

const passkey = (credentialId: string, accountId: string): Passkey => ({
  credentialId,
  accountId,
  publicKey: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE',
  algorithm: -7,
  counter: 0,
  transports: ['internal', 'hybrid'],
  name: 'Laptop',
  createdAt: 1_000
})

const realm = (id: string): Realm => ({
  id,
  displayName: 'Acme',
  enabled: true,
  settings: { brand: { accent: '#123456' }, upstreams: ['google'] },
  createdAt: 1_000,
  updatedAt: 2_000
})

const parallel = <T>(count: number, task: (index: number) => Promise<T>) =>
  Promise.all(Array.from({ length: count }, (_, index) => task(index)))

const winners = (results: unknown[]) => results.filter(Boolean).length

/**
 * The storage guarantees the protocol relies on, as checks any test runner can run; passing them makes adapters interchangeable
 * (FR-A4, FR-A6). Each check builds a fresh adapter with `create`, so they may run in any order.
 *
 * ```ts
 * for (const check of adapterConformance(() => myAdapter(), { implements: ['identities'] })) test(check.name, check.run)
 * ```
 */
export const adapterConformance = (create: () => Adapter | Promise<Adapter>, options: ConformanceOptions = {}) => {
  const claimed = new Set(options.implements ?? [])
  const full = async () => (await create()) as FullAdapter
  const checks: (ConformanceCheck & { needs?: OptionalStore })[] = [
    {
      name: 'a missing record is undefined, never a throw',
      run: async () => {
        const adapter = await full()
        same(await adapter.clients.find('nope'), undefined, 'clients.find of an unknown id')
        same(await adapter.artifacts.find('authorization_code', 'nope'), undefined, 'artifacts.find of an unknown id')
        same(await adapter.sessions.find('nope'), undefined, 'sessions.find of an unknown id')
        same(await adapter.grants.find('nope'), undefined, 'grants.find of an unknown id')
      }
    },
    {
      // MySQL's PAD SPACE collations matched `c1 ` to `c1`; a key compares exactly, as every other store's does.
      name: 'a key with a trailing space names another record',
      run: async () => {
        const adapter = await full()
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
      run: async () => {
        const adapter = await full()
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
        same(
          (await adapter.artifacts.find('authorization_code', 'a1'))?.consumedAt !== undefined,
          true,
          'the consume, seen by the original'
        )
      }
    },
    {
      name: 'a client round-trips',
      run: async () => {
        const adapter = await full()
        await adapter.clients.upsert?.(client('c1'))
        const found = await adapter.clients.find('c1')
        same(found?.clientId, 'c1', 'clientId')
        same(found?.redirectUris, ['https://rp.example.com/c1'], 'redirectUris')
        isInstant(found?.createdAt, 'createdAt')
      }
    },
    {
      name: 'destroying a client removes it',
      run: async () => {
        const adapter = await full()
        await adapter.clients.upsert?.(client('c1'))
        await adapter.clients.destroy?.('c1')
        same(await adapter.clients.find('c1'), undefined, 'a destroyed client')
      }
    },
    {
      name: 'an artifact round-trips with its dates intact',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact())
        const found = await adapter.artifacts.find('authorization_code', 'a1')
        same(found?.id, 'a1', 'id')
        isInstant(found?.expiresAt, 'expiresAt')
      }
    },
    {
      name: 'kind is part of the identity, so two kinds may share an id',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact({ id: 'same', kind: 'authorization_code' }))
        await adapter.artifacts.upsert(artifact({ id: 'same', kind: 'refresh_token' }))
        same((await adapter.artifacts.find('authorization_code', 'same'))?.kind, 'authorization_code', 'the code')
        same((await adapter.artifacts.find('refresh_token', 'same'))?.kind, 'refresh_token', 'the refresh token')
      }
    },
    {
      // FR-T5: storage enforces expiry, so a missed prune still cannot serve a dead token.
      name: 'an expired artifact is never served',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact({ expiresAt: past() }))
        same(await adapter.artifacts.find('authorization_code', 'a1'), undefined, 'an expired artifact')
      }
    },
    {
      // FR-T4: consuming marks it; replaying a consumed code is what revokes the family.
      name: 'consume marks the artifact without destroying it',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact())
        await adapter.artifacts.consume('authorization_code', 'a1')
        isInstant((await adapter.artifacts.find('authorization_code', 'a1'))?.consumedAt, 'consumedAt')
      }
    },
    {
      // NFR-S4: the race a check-then-write loses — two redemptions in flight at once.
      name: 'of parallel consumes, exactly one wins',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact())
        same(winners(await parallel(8, () => adapter.artifacts.consume('authorization_code', 'a1'))), 1, 'consumes that won')
      }
    },
    {
      name: 'consume refuses what is unknown or expired',
      run: async () => {
        const adapter = await full()
        same(await adapter.artifacts.consume('authorization_code', 'missing'), false, 'consume of an unknown artifact')
        await adapter.artifacts.upsert(artifact({ expiresAt: past() }))
        same(await adapter.artifacts.consume('authorization_code', 'a1'), false, 'consume of an expired artifact')
      }
    },
    {
      name: 'an upsert never revives a consumed artifact',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact())
        const stale = await adapter.artifacts.find('authorization_code', 'a1')
        same(await adapter.artifacts.consume('authorization_code', 'a1'), true, 'the first consume')
        await adapter.artifacts.upsert({ ...(stale as Artifact), payload: { polled: true } })
        isInstant((await adapter.artifacts.find('authorization_code', 'a1'))?.consumedAt, 'consumedAt after a stale upsert')
        same(await adapter.artifacts.consume('authorization_code', 'a1'), false, 'a second consume after a stale upsert')
      }
    },
    {
      name: 'destroy removes the artifact',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact())
        await adapter.artifacts.destroy('authorization_code', 'a1')
        same(await adapter.artifacts.find('authorization_code', 'a1'), undefined, 'a destroyed artifact')
      }
    },
    {
      // FR-A5: the query the protocol needs most.
      name: 'destroyByGrantId removes every artifact of that grant and nothing else',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact({ id: 'a1', kind: 'authorization_code', grantId: 'g1' }))
        await adapter.artifacts.upsert(artifact({ id: 'a2', kind: 'refresh_token', grantId: 'g1' }))
        await adapter.artifacts.upsert(artifact({ id: 'a3', kind: 'refresh_token', grantId: 'g2' }))
        await adapter.artifacts.destroyByGrantId('g1')
        same(await adapter.artifacts.find('authorization_code', 'a1'), undefined, "the revoked grant's code")
        same(await adapter.artifacts.find('refresh_token', 'a2'), undefined, "the revoked grant's refresh token")
        same((await adapter.artifacts.find('refresh_token', 'a3'))?.id, 'a3', "another grant's refresh token")
      }
    },
    {
      // FR-T3: a replay on one device ends that device's tokens, not the grant's on another.
      name: 'destroyByFamilyId removes every artifact of that family and nothing else',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact({ id: 'f1', kind: 'access_token', grantId: 'g1', familyId: 'phone' }))
        await adapter.artifacts.upsert(artifact({ id: 'f2', kind: 'refresh_token', grantId: 'g1', familyId: 'phone' }))
        await adapter.artifacts.upsert(artifact({ id: 'f3', kind: 'refresh_token', grantId: 'g1', familyId: 'laptop' }))
        await adapter.artifacts.destroyByFamilyId('phone')
        same(await adapter.artifacts.find('access_token', 'f1'), undefined, "the revoked family's access token")
        same(await adapter.artifacts.find('refresh_token', 'f2'), undefined, "the revoked family's refresh token")
        same((await adapter.artifacts.find('refresh_token', 'f3'))?.id, 'f3', "the same grant's other family")
        same((await adapter.artifacts.find('refresh_token', 'f3'))?.familyId, 'laptop', 'the family id, read back')
      }
    },
    {
      // FR-I10: a client's sign-ins for one account are found by its grant, never by reading every artifact.
      name: 'listByGrantId, where a store has one, lists the live artifacts of one kind under that grant and nothing else',
      run: async () => {
        const adapter = await full()
        if (!adapter.artifacts.listByGrantId) return
        await adapter.artifacts.upsert(
          artifact({ id: 'phone', kind: 'family', grantId: 'g1', familyId: 'phone', payload: { sessionId: 's1' } })
        )
        await adapter.artifacts.upsert(artifact({ id: 'laptop', kind: 'family', grantId: 'g1', familyId: 'laptop' }))
        await adapter.artifacts.upsert(artifact({ id: 'gone', kind: 'family', grantId: 'g1', familyId: 'gone', expiresAt: past() }))
        await adapter.artifacts.upsert(artifact({ id: 'tablet', kind: 'family', grantId: 'g2', familyId: 'tablet' }))
        await adapter.artifacts.upsert(artifact({ id: 'r1', kind: 'refresh_token', grantId: 'g1', familyId: 'phone' }))
        const listed = (await adapter.artifacts.listByGrantId?.('g1', 'family')) ?? []
        same(listed.map(found => found.id).sort(), ['laptop', 'phone'], "the grant's live families")
        same(listed.find(found => found.id === 'phone')?.payload, { sessionId: 's1' }, 'a listed payload, read back')
        same(await adapter.artifacts.listByGrantId?.('g3', 'family'), [], 'the families of a grant that has none')
        await adapter.artifacts.destroyByFamilyId('laptop')
        same(
          ((await adapter.artifacts.listByGrantId?.('g1', 'family')) ?? []).map(found => found.id),
          ['phone'],
          'the families left after one was ended'
        )
      }
    },
    {
      // FR-T7: deleting a client takes what it holds, client_credentials tokens included, which no grant reaches.
      name: 'destroyByClientId removes every artifact of that client and nothing else',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact({ id: 'c1', kind: 'access_token', clientId: 'gone' }))
        await adapter.artifacts.upsert(artifact({ id: 'c2', kind: 'refresh_token', clientId: 'gone', grantId: 'g1' }))
        await adapter.artifacts.upsert(artifact({ id: 'c3', kind: 'access_token', clientId: 'kept' }))
        await adapter.artifacts.destroyByClientId('gone')
        same(await adapter.artifacts.find('access_token', 'c1'), undefined, "the deleted client's access token")
        same(await adapter.artifacts.find('refresh_token', 'c2'), undefined, "the deleted client's refresh token")
        same((await adapter.artifacts.find('access_token', 'c3'))?.id, 'c3', "another client's access token")
      }
    },
    {
      name: 'destroyByClientId removes every grant of that client and nothing else',
      run: async () => {
        const adapter = await full()
        await adapter.grants.upsert(grant({ id: 'gc1', clientId: 'gone' }))
        await adapter.grants.upsert(grant({ id: 'gc2', clientId: 'gone', accountId: 'u2' }))
        await adapter.grants.upsert(grant({ id: 'gc3', clientId: 'kept' }))
        await adapter.grants.destroyByClientId('gone')
        same(await adapter.grants.find('gc1'), undefined, "the deleted client's grant")
        same(await adapter.grants.find('gc2'), undefined, "the deleted client's other grant")
        same((await adapter.grants.find('gc3'))?.id, 'gc3', "another client's grant")
      }
    },
    {
      // NFR-P3: storage with its own expiry needs no prune.
      name: 'prune, where a store has one, removes what expired and nothing live',
      run: async () => {
        const adapter = await full()
        await adapter.sessions.upsert(session({ id: 'dead1', expiresAt: past() }))
        await adapter.sessions.upsert(session({ id: 'dead2', expiresAt: past() }))
        await adapter.sessions.upsert(session({ id: 'live' }))
        if (adapter.sessions.prune) {
          same(await adapter.sessions.prune(Date.now(), 1), 1, 'expired sessions removed within the limit')
          same(await adapter.sessions.prune(Date.now(), 10), 1, 'the expired session the limit left')
          same(await adapter.sessions.prune(Date.now(), 10), 0, 'nothing left to remove')
        }
        same((await adapter.sessions.find('live'))?.id, 'live', 'the live session')

        await adapter.replay.claim('prune', 'spent', 0)
        await adapter.replay.claim('prune', 'held', 60)
        if (adapter.replay.prune) {
          holds((await adapter.replay.prune(Date.now() + 1000, 10)) >= 1, 'the lapsed replay entry was not removed')
          same(await adapter.replay.prune(Date.now() + 1000, 10), 0, 'nothing left to remove')
        }
        same(await adapter.replay.claim('prune', 'held', 60), false, 'a live replay entry survived the prune')
      }
    },
    {
      // NFR-P3: what a sweep removes is what was expired when it deleted, not when it looked.
      name: 'artifact prune removes what expired and nothing live',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact({ id: 'dead1', expiresAt: past() }))
        await adapter.artifacts.upsert(artifact({ id: 'dead2', expiresAt: past() }))
        await adapter.artifacts.upsert(artifact({ id: 'live' }))
        if (adapter.artifacts.prune) {
          same(await adapter.artifacts.prune(Date.now(), 1), 1, 'expired artifacts removed within the limit')
          same(await adapter.artifacts.prune(Date.now(), 10), 1, 'the expired artifact the limit left')
          same(await adapter.artifacts.prune(Date.now(), 10), 0, 'nothing left to remove')
        }
        same((await adapter.artifacts.find('authorization_code', 'live'))?.id, 'live', 'the live artifact')
      }
    },
    {
      name: 'a device code is reachable by its user code',
      run: async () => {
        const adapter = await full()
        holds(typeof adapter.artifacts.findByUserCode === 'function', 'artifacts.findByUserCode is missing, so the device grant cannot run')
        await adapter.artifacts.upsert(artifact({ id: 'd1', kind: 'device_code', payload: { userCode: 'WDJB-MJHT' } }))
        same((await adapter.artifacts.findByUserCode?.('WDJB-MJHT'))?.id, 'd1', 'the device code found by its user code')
      }
    },
    {
      // FR-T5: expiry holds on every lookup, not only by id.
      name: 'an expired record is not served by its other lookups either',
      run: async () => {
        const adapter = await full()
        await adapter.artifacts.upsert(artifact({ id: 'dx', kind: 'device_code', payload: { userCode: 'GONE-CODE' }, expiresAt: past() }))
        same(await adapter.artifacts.findByUserCode?.('GONE-CODE'), undefined, 'an expired device code found by its user code')
        if (adapter.sessions.listByUpstreamSession) {
          await adapter.sessions.upsert(session({ id: 'sx', idp: 'entra', upstreamSessionId: 'up-gone', expiresAt: past() }))
          same(await adapter.sessions.listByUpstreamSession('entra', 'up-gone'), [], 'an expired session found by its upstream session')
        }
      }
    },
    {
      name: 'clients list in pages, when the store lists at all',
      run: async () => {
        const adapter = await full()
        if (!adapter.clients.list || !adapter.clients.upsert) return
        for (const id of ['page-b', 'page-a', 'page-c']) await adapter.clients.upsert(client(id))
        const mine = (clients: Client[]) => clients.map(found => found.clientId).filter(id => id.startsWith('page-'))
        same(mine((await adapter.clients.list()).clients).sort(), ['page-a', 'page-b', 'page-c'], 'every client without a limit')

        const seen: string[] = []
        let cursor: string | undefined
        for (let page = 0; page < 10; page++) {
          const listed = await adapter.clients.list(cursor, 2)
          holds(listed.clients.length <= 2, 'a page held more clients than its limit')
          seen.push(...listed.clients.map(found => found.clientId))
          cursor = listed.cursor
          if (cursor === undefined) break
        }
        same(cursor, undefined, 'the last page carries no cursor')
        same(
          seen.filter(id => id.startsWith('page-')),
          ['page-a', 'page-b', 'page-c'],
          'each client once, in client id order'
        )
        same(new Set(seen).size, seen.length, 'no client listed twice')
      }
    },
    {
      name: 'sessions round-trip and list by account',
      run: async () => {
        const adapter = await full()
        await adapter.sessions.upsert(session())
        await adapter.sessions.upsert(session({ id: 's2' }))
        await adapter.sessions.upsert(session({ id: 's3', accountId: 'u2' }))
        same((await adapter.sessions.listForAccount('u1')).map(found => found.id).sort(), ['s1', 's2'], "u1's sessions")
      }
    },
    {
      // FR-C11: logout notifies every client on this list, so a sign-in racing another must not drop one.
      name: 'of parallel addClient calls, every client is recorded',
      run: async () => {
        const adapter = await full()
        await adapter.sessions.upsert(session())
        const added = Array.from({ length: 12 }, (_, index) => `rp-${index}`)
        await Promise.all(added.map(clientId => adapter.sessions.addClient('s1', clientId)))
        same((await adapter.sessions.find('s1'))?.clients.sort(), ['c1', ...added].sort(), "the session's clients")
        same((await adapter.sessions.listForAccount('u1'))[0]?.clients.length, 13, "the listed session's clients")
      }
    },
    {
      name: 'addClient leaves a missing session missing',
      run: async () => {
        const adapter = await full()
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
      run: async () => {
        const adapter = await full()
        await adapter.sessions.upsert(session({ expiresAt: past() }))
        same(await adapter.sessions.find('s1'), undefined, 'an expired session')
      }
    },
    {
      // FR-I4: one grant per account and client, so a second id for the pair writes into the first, replacing what it held;
      // adding to it is `merge`'s (R-8).
      name: 'a grant for a pair another id holds is written into that grant',
      run: async () => {
        const adapter = await full()
        const createdAt = 1_000
        await adapter.grants.upsert(grant({ createdAt, scopes: ['openid', 'email'], resources: { a: ['x'] } }))
        await adapter.grants.upsert(grant({ id: 'g2', scopes: ['openid', 'profile'] }))
        const found = await adapter.grants.findByAccountAndClient('u1', 'c1')
        same(found?.id, 'g1', 'the first id')
        same(found?.scopes, ['openid', 'profile'], 'the second write')
        same(found?.resources, {}, "the second write's resources")
        same(found?.createdAt, 1_000, 'the first createdAt')
        same(await adapter.grants.find('g2'), undefined, 'a second grant')
        same((await adapter.grants.listForAccount('u1')).length, 1, "u1's grants")
      }
    },
    {
      // FR-I4: a consent narrowed and written again stays narrowed; a store that merged would widen it back.
      name: 'a grant written again under its own id replaces what it held',
      run: async () => {
        const adapter = await full()
        await adapter.grants.upsert(grant({ scopes: ['openid', 'profile'], resources: { a: ['x'] } }))
        await adapter.grants.upsert(grant({ scopes: ['openid'], resources: {} }))
        const found = await adapter.grants.find('g1')
        same(found?.scopes, ['openid'], 'the narrowed scopes')
        same(found?.resources, {}, 'the narrowed resources')
      }
    },
    {
      // FR-T5: a grant may expire, and storage enforces it as it does an artifact's expiry.
      name: 'an expired grant is not served',
      run: async () => {
        const adapter = await full()
        await adapter.grants.upsert(grant({ expiresAt: past() }))
        same(await adapter.grants.find('g1'), undefined, 'an expired grant by id')
        same(await adapter.grants.findByAccountAndClient('u1', 'c1'), undefined, 'an expired grant by its pair')
        same(await adapter.grants.listForAccount('u1'), [], "u1's grants")
        await adapter.grants.upsert(grant({ id: 'g2', scopes: ['openid', 'email'], expiresAt: soon() }))
        same(
          (await adapter.grants.findByAccountAndClient('u1', 'c1'))?.scopes,
          ['openid', 'email'],
          'a live grant written over the expired one'
        )
      }
    },
    {
      name: 'two first grants for one pair at once leave one grant',
      run: async () => {
        const adapter = await full()
        await Promise.all(['g1', 'g2', 'g3', 'g4'].map(id => adapter.grants.upsert(grant({ id }))))
        const grants = await adapter.grants.listForAccount('u1')
        same(grants.length, 1, "u1's grants")
        same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.id, grants[0]?.id, 'the grant by its pair')
      }
    },
    {
      // FR-I4: every consent to one pair lands, however many arrive at once; a replacing write would lose all but one.
      name: 'consents merged into one grant at once all land',
      run: async () => {
        const adapter = await full()
        await adapter.grants.merge(grant({ createdAt: 1_000 }))
        const scopes = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']
        await Promise.all(
          scopes.map((scope, i) => adapter.grants.merge(grant({ id: `m${i}`, scopes: [scope], claims: [`claim-${scope}`] })))
        )
        const found = await adapter.grants.findByAccountAndClient('u1', 'c1')
        same(found?.id, 'g1', 'the first grant, kept')
        same(found?.createdAt, 1_000, 'its createdAt')
        same(found?.scopes.toSorted(), ['openid', ...scopes].toSorted(), 'every scope consented to')
        same(found?.claims.toSorted(), scopes.map(scope => `claim-${scope}`).toSorted(), 'every claim consented to')
        same((await adapter.grants.listForAccount('u1')).length, 1, "u1's grants")
      }
    },
    {
      // FR-I4: a store that counts only changed rows reports none for a consent adding nothing, which is not a lost race.
      name: 'a consent that adds nothing returns the grant as it is',
      run: async () => {
        const adapter = await full()
        await adapter.grants.merge(grant({ createdAt: 1_000 }))
        const again = await adapter.grants.merge(grant({ id: 'g2', createdAt: 2_000 }))
        same(again.id, 'g1', 'the grant returned')
        same(again.scopes, ['openid'], 'its scopes')
        same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.id, 'g1', 'the grant stored')
      }
    },
    {
      // FR-T5: tokens name their grant by id, so a consent after expiry must not bring the old id, and its tokens, back.
      name: 'a consent after a grant expired starts a new grant',
      run: async () => {
        const adapter = await full()
        await adapter.grants.upsert(grant({ expiresAt: past() }))
        const merged = await adapter.grants.merge(grant({ id: 'g2', scopes: ['openid', 'email'] }))
        same(merged.id, 'g2', 'the merge result')
        same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.id, 'g2', 'the grant by its pair')
        same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.scopes, ['openid', 'email'], 'only the new consent')
        same(await adapter.grants.find('g1'), undefined, 'the expired grant')
      }
    },
    {
      name: 'a grant is reachable by account and client',
      run: async () => {
        const adapter = await full()
        await adapter.grants.upsert(grant())
        same((await adapter.grants.findByAccountAndClient('u1', 'c1'))?.id, 'g1', 'the grant by account and client')
        same(await adapter.grants.findByAccountAndClient('u1', 'other'), undefined, 'a grant for another client')
        same(
          (await adapter.grants.listForAccount('u1')).map(found => found.id),
          ['g1'],
          "u1's grants"
        )
      }
    },
    {
      // NFR-S5: the guard is what makes a jti or a DPoP proof one-shot.
      name: 'the replay guard admits a value once',
      run: async () => {
        const adapter = await full()
        same(await adapter.replay.claim('jti', 'abc', 60), true, 'the first claim')
        same(await adapter.replay.claim('jti', 'abc', 60), false, 'a second claim of the same value')
        same(await adapter.replay.claim('dpop', 'abc', 60), true, 'the same value in another namespace')
      }
    },
    {
      name: 'of parallel claims, exactly one wins',
      run: async () => {
        const adapter = await full()
        same(winners(await parallel(8, () => adapter.replay.claim('jti', 'race', 60))), 1, 'claims that won')
      }
    },
    {
      name: 'a lapsed claim can be made again',
      run: async () => {
        const adapter = await full()
        same(await adapter.replay.claim('jti', 'short', 0), true, 'a claim that lapses at once')
        same(await adapter.replay.claim('jti', 'short', 60), true, 'the same claim after it lapsed')
      }
    },
    {
      name: 'keys are available and carry an algorithm',
      run: async () => {
        const adapter = await full()
        const keys = await adapter.keys.list()
        holds(keys.length > 0, 'keys.list() returned no keys')
        holds(Boolean(keys[0]?.alg), 'the active key has no alg')
        holds(Boolean(keys[0]?.kid), 'the active key has no kid')
      }
    },
    {
      // FR-F8: upstream back-channel logout arrives keyed by the upstream session, not ours.
      name: 'sessions are reachable by their upstream session',
      needs: 'identities',
      run: async () => {
        const adapter = await full()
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
      run: async () => {
        const adapter = await full()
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
      run: async () => {
        const adapter = await full()
        await adapter.identities.upsert({ accountId: 'u1', upstream: 'corp', subject: 'eu/42', claims: {}, createdAt: Date.now() })
        same(await adapter.identities.find('corp/eu', '42'), undefined, 'upstream corp/eu, subject 42')
        await adapter.identities.upsert({ accountId: 'u2', upstream: 'corp/eu', subject: '42', claims: {}, createdAt: Date.now() })
        same((await adapter.identities.find('corp', 'eu/42'))?.accountId, 'u1', 'upstream corp, subject eu/42')
      }
    },
    {
      // A7, FR-I10: an update writes the fields it names into a live session and nothing else, its clients least of all.
      name: 'a session updates in place, keeps its clients, and an update never creates one',
      run: async () => {
        const adapter = await full()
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
    },
    {
      // A7: two writers changing different fields of one credential both land, as two upserts of what each read would not.
      name: 'credential updates write only their fields, concurrently, and never create one',
      needs: 'credentials',
      run: async () => {
        const adapter = await full()
        await adapter.credentials.create(credential('a1', 'ada'))
        const lock = { expiresAt: 9_000_000_000_000 }
        const answers = await Promise.all([
          adapter.credentials.update('a1', { lock }),
          adapter.credentials.update('a1', { claims: { name: 'Ada Lovelace' } }),
          adapter.credentials.update('a1', { recoveryCodes: ['h1'] })
        ])
        same(answers, [true, true, true], 'the updates')
        const found = await adapter.credentials.find('a1')
        same(found?.lock, lock, 'lock')
        same(found?.claims, { name: 'Ada Lovelace' }, 'claims')
        same(found?.recoveryCodes, ['h1'], 'recoveryCodes')
        same(found?.passwordHash, '$argon2id$stub', 'the password hash no update named')
        same(found?.username, 'ada', 'the username')
        same(await adapter.credentials.update('a2', { failedAttempts: 1 }), false, 'an update of an unknown account')
        same(await adapter.credentials.find('a2'), undefined, 'a credential an update would have made')
      }
    },
    {
      name: 'a passkey updates in place and stays its account’s',
      needs: 'passkeys',
      run: async () => {
        const adapter = await full()
        await adapter.passkeys.create(passkey('k1', 'a1'))
        const lastUsedAt = 7_000
        same(await adapter.passkeys.update('k1', { counter: 5, lastUsedAt }), true, 'an update of a passkey')
        const found = await adapter.passkeys.find('k1')
        same(found?.counter, 5, 'counter')
        same(found?.lastUsedAt, 7_000, 'lastUsedAt')
        same(found?.name, 'Laptop', 'the name no update named')
        same((await adapter.passkeys.listForAccount('a1')).length, 1, "a1's passkeys")
        same(await adapter.passkeys.update('k2', { counter: 1 }), false, 'an update of an unknown passkey')
        same(await adapter.passkeys.find('k2'), undefined, 'a passkey an update would have made')
      }
    },
    {
      // FR-I7: a username belongs to one account, even when two sign-ups race for it.
      name: 'a credential is created once per account and per username, atomically',
      needs: 'credentials',
      run: async () => {
        const adapter = await full()
        same(winners(await parallel(8, index => adapter.credentials.create(credential(`a${index}`, 'ada')))), 1, 'creates that won')
        const winner = (await adapter.credentials.findByUsername('ada'))?.accountId as string
        same(await adapter.credentials.create(credential(winner, 'grace')), false, 'a second credential for the same account')
        same(await adapter.credentials.findByUsername('grace'), undefined, 'the refused username')
      }
    },
    {
      // FR-I7: an upsert that would take a username another account holds must fail, never write into that account.
      name: 'an upsert to a username another account holds leaves that account alone',
      needs: 'credentials',
      run: async () => {
        const adapter = await full()
        await adapter.credentials.create(credential('a1', 'ada'))
        await adapter.credentials.create(credential('a2', 'grace'))
        const refused = await adapter.credentials
          .upsert({ ...credential('a2', 'ada'), passwordHash: '$argon2id$taken' })
          .then(() => false)
          .catch(() => true)
        same(refused, true, 'the upsert refused')
        same(await adapter.credentials.findByUsername('ada'), credential('a1', 'ada'), 'ada, untouched')
        same((await adapter.credentials.find('a2'))?.username, 'grace', 'a2, still grace')
      }
    },
    {
      name: 'a credential round-trips, by account and by username',
      needs: 'credentials',
      run: async () => {
        const adapter = await full()
        same(await adapter.credentials.create(credential('a1', 'ada')), true, 'the first create')
        const totp = { secret: 'v1.iv.ct', confirmedAt: 3_000 }
        const stored = { ...credential('a1', 'ada'), totp, recoveryCodes: ['h1', 'h2'], failedAttempts: 2, lock: { expiresAt: 4_000 } }
        await adapter.credentials.upsert(stored)
        same(await adapter.credentials.findByUsername('ada'), stored, 'the credential by username')
        same((await adapter.credentials.find('a1'))?.username, 'ada', 'the credential by account')
        await adapter.credentials.destroy('a1')
        same(await adapter.credentials.find('a1'), undefined, 'a destroyed credential by account')
        same(await adapter.credentials.findByUsername('ada'), undefined, 'a destroyed credential by username')
        same(await adapter.credentials.create(credential('a2', 'ada')), true, 'reusing a freed username')
      }
    },
    {
      // FR-I8: an account that signs in with passkeys alone has no password, and must not come back with one.
      name: 'a credential without a password round-trips, and gains one',
      needs: 'credentials',
      run: async () => {
        const adapter = await full()
        const { passwordHash: _, ...passwordless } = { ...credential('a1', 'ada'), recoveryCodes: ['h1'] }
        same(await adapter.credentials.create(passwordless), true, 'the create')
        same(await adapter.credentials.findByUsername('ada'), passwordless, 'read back without a password')
        await adapter.credentials.upsert({ ...passwordless, passwordHash: '$argon2id$set' })
        same((await adapter.credentials.find('a1'))?.passwordHash, '$argon2id$set', 'the password set later')
      }
    },
    {
      // FR-I8: the authenticator picks the credential id, so a second registration of one must never take it from its account.
      name: 'a passkey is created once per credential id, atomically',
      needs: 'passkeys',
      run: async () => {
        const adapter = await full()
        same(winners(await parallel(8, index => adapter.passkeys.create(passkey('cred-1', `a${index}`)))), 1, 'creates that won')
        const owner = (await adapter.passkeys.find('cred-1'))?.accountId as string
        same(await adapter.passkeys.create(passkey('cred-1', 'someone-else')), false, 'a second create of the same credential id')
        same((await adapter.passkeys.find('cred-1'))?.accountId, owner, 'the owner after a refused create')
        same(await adapter.passkeys.listForAccount('someone-else'), [], 'the refused account’s passkeys')
      }
    },
    {
      name: 'a passkey round-trips, lists by account and is removed',
      needs: 'passkeys',
      run: async () => {
        const adapter = await full()
        same(await adapter.passkeys.find('nope'), undefined, 'an unknown credential id')
        await adapter.passkeys.create(passkey('cred-1', 'a1'))
        await adapter.passkeys.create(passkey('cred/2+x', 'a1'))
        await adapter.passkeys.create(passkey('cred-3', 'a2'))
        same(await adapter.passkeys.find('cred-1'), passkey('cred-1', 'a1'), 'the passkey, without a last use')
        same((await adapter.passkeys.listForAccount('a1')).map(found => found.credentialId).sort(), ['cred-1', 'cred/2+x'], 'a1’s passkeys')
        const used = { ...passkey('cred-1', 'a1'), counter: 4_294_967_295, name: 'Work laptop', lastUsedAt: 5_000 }
        await adapter.passkeys.upsert(used)
        same(await adapter.passkeys.find('cred-1'), used, 'the passkey after an upsert')
        await adapter.passkeys.destroy('cred/2+x')
        same(await adapter.passkeys.find('cred/2+x'), undefined, 'a destroyed passkey')
        same(
          (await adapter.passkeys.listForAccount('a1')).map(found => found.credentialId),
          ['cred-1'],
          'a1’s passkeys left'
        )
        same(
          (await adapter.passkeys.listForAccount('a2')).map(found => found.credentialId),
          ['cred-3'],
          'a2’s passkeys'
        )
      }
    },
    {
      // FR-M4: two operators creating one realm must not both provision it.
      name: 'a realm is created once, atomically',
      needs: 'realms',
      run: async () => {
        const adapter = await full()
        same(winners(await parallel(8, () => adapter.realms.create(realm('acme')))), 1, 'creates that won')
        same(await adapter.realms.create(realm('acme')), false, 'a second create')
      }
    },
    {
      name: 'a realm round-trips, lists and is removed',
      needs: 'realms',
      run: async () => {
        const adapter = await full()
        await adapter.realms.create(realm('acme'))
        const { displayName: _, ...globex } = { ...realm('globex'), enabled: false }
        await adapter.realms.create(globex)
        same(await adapter.realms.find('acme'), realm('acme'), 'acme')
        same(await adapter.realms.find('globex'), globex, 'globex, which has no displayName')
        same((await adapter.realms.list()).map(found => found.id).sort(), ['acme', 'globex'], 'the realms listed')
        await adapter.realms.upsert({ ...realm('acme'), enabled: false, updatedAt: 3_000 })
        same(await adapter.realms.find('acme'), { ...realm('acme'), enabled: false, updatedAt: 3_000 }, 'acme after an upsert')
        await adapter.realms.destroy('acme')
        same(await adapter.realms.find('acme'), undefined, 'a destroyed realm')
        same(
          (await adapter.realms.list()).map(found => found.id),
          ['globex'],
          'the realms left'
        )
      }
    }
  ]
  return checks.filter(({ needs }) => !needs || claimed.has(needs)).map(({ name, run }) => ({ name, run }))
}
