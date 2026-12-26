import { describe, expect, setSystemTime, test } from 'bun:test'
import { adapterConformance } from '../conformance'
import { generatedKeyStore } from '../keys'
import { fromKv } from '../kv'
import { memoryAdapter, memoryKv } from './index'

describe('memory adapter', () => {
  for (const check of adapterConformance(() => memoryAdapter(), { implements: ['identities', 'credentials', 'passkeys', 'realms'] }))
    test(check.name, check.run)

  test('an entry expires by its ttl without a sweep', async () => {
    const kv = memoryKv()
    await kv.upsert({ key: 'k', value: 'v', ttl: 1 })
    expect((await kv.find('k'))?.value).toBe('v')
    await kv.upsert({ key: 'k', value: 'v', ttl: -1 })
    expect(await kv.find('k')).toBeUndefined()
  })

  test('scan yields only the prefix it was asked for', async () => {
    const kv = memoryKv()
    await kv.upsert({ key: 'a/1', value: '1' })
    await kv.upsert({ key: 'a/2', value: '2' })
    await kv.upsert({ key: 'b/1', value: '3' })
    const seen: string[] = []
    for await (const { key } of kv.scan('a/')) seen.push(key)
    expect(seen.sort()).toEqual(['a/1', 'a/2'])
  })

  // NFR-P1: read one by one, an account's sign-ins of three months are thousands of round trips at a logout.
  test('an index is listed and swept many entries at a time, and never all at once', async () => {
    const kv = memoryKv()
    let now = 0
    let most = 0
    const busy = async <T>(run: Promise<T>) => {
      most = Math.max(most, ++now)
      await Bun.sleep(0)
      return run.finally(() => now--)
    }
    const adapter = fromKv(
      { ...kv, find: key => busy(kv.find(key)), destroy: key => busy(kv.destroy(key)) },
      { keys: await generatedKeyStore() }
    )
    const ids = Array.from({ length: 250 }, (_, i) => `f${i}`)
    const family = { kind: 'family' as const, accountId: 'u1', payload: {}, expiresAt: Date.now() + 60_000 }
    for (const id of ids) await adapter.artifacts.upsert({ ...family, id })
    expect((await adapter.artifacts.listBy('accountId', 'u1', 'family')).map(({ id }) => id).sort()).toEqual([...ids].sort())
    await adapter.artifacts.destroyBy('accountId', 'u1')
    expect(await adapter.artifacts.listBy('accountId', 'u1', 'family')).toEqual([])
    expect(most).toBeGreaterThan(50)
    expect(most).toBeLessThanOrEqual(200)
  })

  // NFR-D6: a store 0.3 wrote holds ISO-string instants and `lockedUntil`; a deploy keeps a suspension and a live session.
  test('records 0.3 wrote read as milliseconds, a suspension kept as the lock', async () => {
    const kv = memoryKv()
    const adapter = fromKv(kv, { keys: await generatedKeyStore() })
    const later = new Date(Date.now() + 3_600_000).toISOString()
    const before = new Date(1_000).toISOString()
    await kv.upsert({
      key: 'credential/a1',
      value: JSON.stringify({
        accountId: 'a1',
        username: 'ada',
        claims: {},
        failedAttempts: 0,
        createdAt: before,
        updatedAt: before,
        lockedUntil: later
      })
    })
    const session = { id: 's1', accountId: 'a1', authTime: before, clients: [], expiresAt: later }
    await kv.upsert({ key: 'session/s1', value: JSON.stringify(session) })
    await kv.upsert({
      key: 'artifact/authorization_code/c1',
      value: JSON.stringify({ id: 'c1', kind: 'authorization_code', clientId: 'rp', payload: {}, expiresAt: later })
    })
    await kv.upsert({ key: 'consumed/authorization_code/c1', value: before })

    expect(await adapter.credentials.find('a1')).toMatchObject({ createdAt: 1_000, lock: { expiresAt: Date.parse(later) } })
    expect(await adapter.sessions.find('s1')).toMatchObject({ authTime: 1_000, expiresAt: Date.parse(later) })
    expect((await adapter.artifacts.find('authorization_code', 'c1'))?.consumedAt).toBe(1_000)
  })

  // NFR-P1: every sign-up lists an account's identities, so the listing reads that account's index, not every identity.
  test('an account’s identities are listed by its index, those written before it indexed once', async () => {
    const kv = memoryKv()
    const scanned: string[] = []
    const adapter = fromKv(
      {
        ...kv,
        scan(prefix) {
          scanned.push(prefix)
          return kv.scan(prefix)
        }
      },
      { keys: await generatedKeyStore() }
    )
    const identity = (accountId: string, subject: string) => ({ accountId, upstream: 'google', subject, claims: {}, createdAt: 1_000 })
    // As 0.4.0 wrote them: the record alone.
    await kv.upsert({ key: 'identity/google/g-1', value: JSON.stringify(identity('ada', 'g-1')) })
    await kv.upsert({ key: 'identity/google/g-2', value: JSON.stringify(identity('bob', 'g-2')) })

    expect((await adapter.identities.listForAccount('ada')).map(found => found.subject)).toEqual(['g-1'])
    scanned.length = 0
    expect((await adapter.identities.listForAccount('bob')).map(found => found.subject)).toEqual(['g-2'])
    expect(scanned).toEqual(['account-identity/bob/'])

    await adapter.identities.upsert(identity('bob', 'g-1'))
    expect(await adapter.identities.listForAccount('ada')).toEqual([])
    expect((await adapter.identities.listForAccount('bob')).map(found => found.subject).sort()).toEqual(['g-1', 'g-2'])
    await adapter.identities.destroy('google', 'g-2')
    expect((await adapter.identities.listForAccount('bob')).map(found => found.subject)).toEqual(['g-1'])
    expect([...(await Array.fromAsync(kv.scan('account-identity/')))].map(entry => entry.key)).toEqual(['account-identity/bob/google/g-1'])
  })

  // FR-C11: a sign-in that extends a session keeps the clients it holds for as long as it lives.
  test('extending a session extends the clients it lists', async () => {
    const kv = memoryKv()
    const adapter = fromKv(kv, { keys: await generatedKeyStore() })
    const start = Date.now()
    await adapter.sessions.upsert({ id: 's1', accountId: 'a1', authTime: start, clients: [], expiresAt: start + 60_000 })
    await adapter.sessions.addClient('s1', 'rp')
    await adapter.sessions.update('s1', { expiresAt: start + 3_600_000 })
    setSystemTime(start + 120_000)
    try {
      expect((await adapter.sessions.find('s1'))?.clients).toEqual(['rp'])
    } finally {
      setSystemTime()
    }
  })

  // NFR-P1: an ended family's index entry would otherwise be read by every later listing until it expired.
  test('listing a grant removes the index entries of families already ended', async () => {
    const kv = memoryKv()
    const adapter = fromKv(kv, { keys: await generatedKeyStore() })
    const expiresAt = Date.now() + 60_000
    for (const id of ['f1', 'f2'])
      await adapter.artifacts.upsert({ id, kind: 'family', clientId: 'rp', grantId: 'g', familyId: id, payload: {}, expiresAt })
    await adapter.artifacts.destroyBy('familyId', 'f1')
    expect((await adapter.artifacts.listBy('grantId', 'g', 'family')).map(family => family.id)).toEqual(['f2'])
    const indexed: string[] = []
    for await (const { key } of kv.scan('grant-index/g/family/')) indexed.push(key)
    expect(indexed).toEqual(['grant-index/g/family/f2'])
  })

  // NFR-S4: a token revoked between consume's read and its create must not come back as redeemed.
  test('consume refuses an artifact deleted while it was being consumed', async () => {
    const kv = memoryKv()
    const adapter = fromKv(
      {
        ...kv,
        async create(entry) {
          await kv.destroy('artifact/refresh_token/r1')
          return kv.create(entry)
        }
      },
      { keys: await generatedKeyStore() }
    )
    const expiresAt = Date.now() + 60_000
    await adapter.artifacts.upsert({ id: 'r1', kind: 'refresh_token', clientId: 'rp', payload: {}, expiresAt })
    expect(await adapter.artifacts.consume('refresh_token', 'r1')).toBe(false)
  })

  // FR-I4: a merge whose lock lapsed while it worked must not release the next merge's.
  test('a merge releases only the lock it holds', async () => {
    const kv = memoryKv()
    const lock = 'grant-lock/u1/c1'
    const adapter = fromKv(
      {
        ...kv,
        async upsert(entry) {
          if (entry.key.startsWith('grant/')) await kv.upsert({ key: lock, value: 'the next merge', ttl: 5 })
          return kv.upsert(entry)
        }
      },
      { keys: await generatedKeyStore() }
    )
    const grant = { id: 'g1', accountId: 'u1', clientId: 'c1', scopes: ['openid'], claims: [], resources: {}, createdAt: Date.now() }
    await adapter.grants.merge(grant)
    expect((await kv.find(lock))?.value).toBe('the next merge')
  })

  test('destroyIf removes only the value it names, and never a lapsed one', async () => {
    const kv = memoryKv()
    await kv.upsert({ key: 'k', value: 'next' })
    expect(await kv.destroyIf('k', 'lapsed')).toBe(false)
    expect(await kv.destroyIf('k', 'next')).toBe(true)
    expect(await kv.find('k')).toBeUndefined()
    await kv.upsert({ key: 'k', value: 'gone', ttl: -1 })
    expect(await kv.destroyIf('k', 'gone')).toBe(false)
  })

  test('create writes only what is absent or lapsed', async () => {
    const kv = memoryKv()
    expect(await kv.create({ key: 'k', value: '1' })).toBe(true)
    expect(await kv.create({ key: 'k', value: '2' })).toBe(false)
    expect((await kv.find('k'))?.value).toBe('1')
    await kv.upsert({ key: 'k', value: '3', ttl: -1 })
    expect(await kv.create({ key: 'k', value: '4' })).toBe(true)
  })
})
