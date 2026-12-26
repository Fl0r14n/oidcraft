/// <reference types="bun" />
import { Database } from 'bun:sqlite'
import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { type FullAdapter, fromKv, generatedKeyStore, type KeyStore, type KvStore } from '@oidcraft/adapter'
import { memoryKv } from '@oidcraft/adapter/memory'
import { drizzleAdapter, POSTGRES_MIGRATIONS, postgresTables, SQLITE_MIGRATIONS } from '@oidcraft/drizzle'
import { normalizeUsername } from '@oidcraft/provider/accounts'
import { SQL } from 'bun'
import { drizzle as drizzlePostgres } from 'drizzle-orm/bun-sql'
import { drizzle } from 'drizzle-orm/bun-sqlite'
import { withDefault } from './env'

// Migrating at boot is safe only because this host runs one process; with several, migrate before rollout (FR-A4).
const migrate = (sqlite: Database) => {
  sqlite.run('create table if not exists demo_migrations (id text primary key, applied_at integer not null)')
  const applied = new Set(
    sqlite
      .query<{ id: string }, []>('select id from demo_migrations')
      .all()
      .map(row => row.id)
  )
  for (const migration of SQLITE_MIGRATIONS) {
    if (applied.has(migration.id)) continue
    sqlite.transaction(() => {
      for (const statement of migration.statements) sqlite.run(statement)
      sqlite.run('insert into demo_migrations (id, applied_at) values (?, ?)', [migration.id, Date.now()])
    })()
  }
}

export const isPostgres = (location: string) => /^postgres(ql)?:\/\//.test(location)

// One connection pool per database, shared by the control plane and every realm's schema in it.
const pools = new Map<string, SQL>()
const poolFor = (url: string) => {
  let pool = pools.get(url)
  if (!pool) {
    pool = new SQL(url)
    pools.set(url, pool)
  }
  return pool
}

/** A Postgres schema keeps its own migrations table, and its tables land where the search path says. */
const migratePostgres = async (sql: SQL, schema: string) => {
  await sql.unsafe(`create schema if not exists ${schema}`)
  await sql.unsafe(`create table if not exists ${schema}.demo_migrations (id text primary key, applied_at bigint not null)`)
  const applied = new Set((await sql.unsafe(`select id from ${schema}.demo_migrations`)).map((row: { id: string }) => row.id))
  for (const migration of POSTGRES_MIGRATIONS) {
    if (applied.has(migration.id)) continue
    await sql.begin(async tx => {
      await tx.unsafe(`set local search_path to ${schema}`)
      for (const statement of migration.statements) await tx.unsafe(statement)
      await tx.unsafe(`insert into ${schema}.demo_migrations (id, applied_at) values ($1, $2)`, [migration.id, Date.now()])
    })
  }
}

/** A realm's schema has its own tables, in the one database; retiring the realm drops it (G-6). */
export const dropPostgresSchema = (url: string, schema: string) => poolFor(url).unsafe(`drop schema if exists ${schema} cascade`)

type StorageOptions = { keys: KeyStore | undefined; schema?: string }

/**
 * `emailTaken`: whether an account, local or brokered, has the address as a verified `email`. An unverified one does not
 * count, or typing someone's address into the sign-up form would keep them out. The adapter has no lookup by claim, so
 * the host asks its own database; one with many accounts gives the address an indexed column.
 */
export type Storage = { adapter: FullAdapter; emailTaken: (email: string) => Promise<boolean> }

const CLAIMED = ['oidc_credentials', 'oidc_identities']

const emailTakenInKv = async (kv: KvStore, email: string) => {
  for (const prefix of ['credential/', 'identity/']) {
    for await (const { value } of kv.scan(prefix)) {
      const { claims } = JSON.parse(value) as { claims: Record<string, unknown> }
      if (claims.email_verified === true && typeof claims.email === 'string' && normalizeUsername(claims.email) === email) return true
    }
  }
  return false
}

export const openAdapter = async (location: string, { keys, schema }: StorageOptions): Promise<Storage> => {
  if (location === 'memory') {
    const kv = memoryKv()
    return {
      adapter: fromKv(kv, { keys: keys ?? (await generatedKeyStore()) }),
      emailTaken: email => emailTakenInKv(kv, normalizeUsername(email))
    }
  }
  if (isPostgres(location)) {
    const sql = poolFor(location)
    await migratePostgres(sql, schema ?? 'public')
    const taken = CLAIMED.map(
      table =>
        `select 1 from ${schema ?? 'public'}.${table} where claims::jsonb -> 'email_verified' = 'true'::jsonb and lower(claims::jsonb ->> 'email') = $1`
    ).join(' union all ')
    return {
      adapter: drizzleAdapter({
        db: drizzlePostgres({ client: sql }),
        tables: postgresTables(schema),
        keys: keys ?? (await generatedKeyStore())
      }),
      emailTaken: async email => (await sql.unsafe(`${taken} limit 1`, [normalizeUsername(email)])).length > 0
    }
  }
  mkdirSync(dirname(location), { recursive: true })
  const sqlite = new Database(location, { create: true })
  sqlite.run('pragma journal_mode = wal')
  migrate(sqlite)
  const taken = CLAIMED.map(
    table => `select 1 from ${table} where json_extract(claims, '$.email_verified') = 1 and lower(json_extract(claims, '$.email')) = ?1`
  ).join(' union all ')
  return {
    adapter: drizzleAdapter({ db: drizzle({ client: sqlite }), keys: keys ?? (await generatedKeyStore()) }),
    emailTaken: async email => sqlite.query(`${taken} limit 1`).get(normalizeUsername(email)) !== null
  }
}

/** OIDCRAFT_DB names a SQLite file or a postgres:// URL; `memory` keeps nothing, which is what a conformance run wants. */
export const storageLocation = () => withDefault('OIDCRAFT_DB', 'data/oidcraft.sqlite')

export const openStorage = async (options: StorageOptions): Promise<Storage> => {
  const location = storageLocation()
  if (location !== 'memory') console.log(`[oidcraft] storing in ${location.replace(/\/\/[^@/]*@/, '//***@')}`)
  return openAdapter(location, options)
}
