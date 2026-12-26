/// <reference types="bun" />

import { Database } from 'bun:sqlite'
import { describe, expect, test } from 'bun:test'
import { generatedKeyStore } from '@oidcraft/adapter'
import { adapterConformance } from '@oidcraft/adapter/conformance'
import { SQLITE_MIGRATIONS } from '@oidcraft/sql/sqlite'
import { sql } from 'drizzle-orm'
import { drizzle } from 'drizzle-orm/bun-sqlite'
import { type DrizzleDatabase, drizzleAdapter } from './index'

const accounts = {
  async find(accountId: string) {
    return { accountId, claims: {} }
  },
  async claims() {
    return {}
  }
}

const fresh = async () => {
  const sqlite = new Database(':memory:')
  for (const statement of SQLITE_MIGRATIONS.flatMap(migration => migration.statements)) sqlite.run(statement)
  const db: DrizzleDatabase = drizzle({ client: sqlite })
  return { db, adapter: drizzleAdapter({ db, keys: await generatedKeyStore(), accounts }) }
}

describe('drizzle adapter', () => {
  // The same suite the memory adapter runs: passing both is what "interchangeable" means (FR-A4).
  for (const check of adapterConformance(async () => (await fresh()).adapter, {
    implements: ['identities', 'credentials', 'passkeys', 'realms']
  })) {
    test(`drizzle/sqlite: ${check.name}`, check.run)
  }

  // FR-A5: the criticism of the blob-table shape only holds if this adapter avoids it.
  test('revocation is an indexed delete, not a scan', async () => {
    const { db } = await fresh()
    const plan = await db.all<{ detail: string }>(sql`explain query plan delete from oidc_artifacts where grant_id = 'g1'`)
    expect(plan.map(row => row.detail).join(' ')).toContain('oidc_artifacts_grant_idx')
  })

  // NFR-D6: a link lost in the rename would send its person through sign-up again.
  test('an identity linked before migration 0010 is still found after it', async () => {
    const sqlite = new Database(':memory:')
    const run = (migrations: typeof SQLITE_MIGRATIONS) => {
      for (const statement of migrations.flatMap(migration => migration.statements)) sqlite.run(statement)
    }
    const renamed = SQLITE_MIGRATIONS.findIndex(migration => migration.id === '0010_identity_upstream')
    run(SQLITE_MIGRATIONS.slice(0, renamed))
    sqlite.run("insert into oidc_identities (provider, subject, account_id, claims, linked_at) values ('google', 's1', 'u1', '{}', 5)")
    run(SQLITE_MIGRATIONS.slice(renamed))
    const adapter = drizzleAdapter({ db: drizzle({ client: sqlite }), keys: await generatedKeyStore(), accounts })
    expect(await adapter.identities.find('google', 's1')).toMatchObject({ upstream: 'google', accountId: 'u1', createdAt: 5 })
  })

  test('an artifact is stored in real columns, not one JSON blob', async () => {
    const { db, adapter } = await fresh()
    await adapter.artifacts.upsert({
      id: 'a1',
      kind: 'refresh_token',
      clientId: 'c1',
      accountId: 'u1',
      grantId: 'g1',
      payload: { scopes: ['openid'] },
      expiresAt: Date.now() + 60_000
    })
    const [row] = (db as unknown as { all: (q: unknown) => Record<string, unknown>[] }).all(
      sql`select client_id, account_id, grant_id from oidc_artifacts where id = 'a1'`
    )
    expect(row).toEqual({ client_id: 'c1', account_id: 'u1', grant_id: 'g1' })
  })

  test('prune removes expired rows and reports how many', async () => {
    const { adapter } = await fresh()
    await adapter.artifacts.upsert({ id: 'old', kind: 'access_token', clientId: 'c1', payload: {}, expiresAt: Date.now() - 1000 })
    await adapter.artifacts.upsert({
      id: 'new',
      kind: 'access_token',
      clientId: 'c1',
      payload: {},
      expiresAt: Date.now() + 60_000
    })
    expect(await adapter.prune?.(Date.now(), 100)).toBe(1)
    expect((await adapter.artifacts.find('access_token', 'new'))?.id).toBe('new')
  })

  test('one grant per account and client: a consent under a second id adds to the first', async () => {
    const { adapter } = await fresh()
    const base = { accountId: 'u1', clientId: 'c1', claims: [], resources: {}, createdAt: Date.now() }
    await adapter.grants.merge({ id: 'g1', scopes: ['openid'], ...base })
    await adapter.grants.merge({ id: 'g2', scopes: ['openid', 'profile'], ...base })
    expect((await adapter.grants.listForAccount('u1')).map(grant => [grant.id, grant.scopes])).toEqual([['g1', ['openid', 'profile']]])
  })
})
