/// <reference types="bun" />

import { type FullAdapter, generatedKeyStore, hashClientSecret } from '@oidcraft/adapter'
import { memoryAdapter } from '@oidcraft/adapter/memory'
import { randomString } from '@oidcraft/core'
import { drizzleAdapter, POSTGRES_MIGRATIONS, postgresTables } from '@oidcraft/drizzle'
import { createProvider, type Provider } from '@oidcraft/provider'
import { redisAdapter } from '@oidcraft/redis'
import { RedisClient } from 'bun'
import { drizzle } from 'drizzle-orm/node-postgres'
import pg from 'pg'

const ISSUER = 'https://op.example.com'
const REDIRECT = 'https://rp.example.com/cb'
const SECRET = 'a-long-enough-benchmark-secret'
const WORKERS = Number(Bun.env.BENCH_WORKERS ?? 32)
const MILLIS = Number(Bun.env.BENCH_MS ?? 2000)
const ROWS = Number(Bun.env.BENCH_ROWS ?? 0)
const ONLY = Bun.env.BENCH_ONLY?.split(',')

const accounts = {
  find: async (accountId: string) => ({ accountId, claims: {} }),
  claims: async () => ({ name: 'Ada' })
}

type Store = { adapter: FullAdapter; trips: () => number; close: () => Promise<void> }

const DAY = 86_400_000

/** Added to every round trip while one run is timed, so its length counts the trips that waited for one another. */
const LAG = 25
let lag = 0
const delayed = async <T>(run: () => Promise<T>) => {
  if (lag) await Bun.sleep(lag)
  return run()
}

const seedPostgres = async (pool: pg.Pool) => {
  const now = Date.now()
  await pool.query(
    `insert into oidc_artifacts (kind, id, client_id, account_id, grant_id, family_id, payload, expires_at)
     select (array['access_token','refresh_token','family'])[1 + i % 3], md5(i::text) || md5((i + 1)::text), 'rp' || i % 20,
       'u' || i % (${ROWS} / 10), 'g' || i % (${ROWS} / 8), 'f' || i / 3, '{"iat":1,"scopes":["openid","profile"],"sessionId":"s"}', ${now} + (i % 30) * ${DAY}::bigint + 3600000
     from generate_series(1, ${ROWS}) i`
  )
  await pool.query(
    `insert into oidc_grants (id, account_id, client_id, scopes, claims, resources, created_at)
     select 'g' || i, 'u' || i, 'rp' || i % 20, '["openid"]', '[]', '{}', ${now} from generate_series(1, ${ROWS} / 8) i`
  )
  await pool.query(
    `insert into oidc_sessions (id, account_id, auth_time, clients, expires_at)
     select 's' || i, 'u' || i, ${now}, '["rp"]', ${now + DAY} from generate_series(1, ${ROWS} / 10) i`
  )
  await pool.query('analyze')
}

const SEED_REDIS = `
for i = tonumber(ARGV[2]), tonumber(ARGV[3]) do
  local kinds = {'access_token', 'refresh_token', 'family'}
  local kind = kinds[1 + i % 3]
  local id = redis.sha1hex(i)
  local entries = {
    ['artifact/' .. kind .. '/' .. id] = '{"id":"' .. id .. '","kind":"' .. kind .. '","clientId":"rp1","payload":{"iat":1,"scopes":["openid"]},"expiresAt":' .. ARGV[4] .. '}',
    ['grant-index/g' .. (i % 125000) .. '/' .. kind .. '/' .. id] = '',
    ['family-index/f' .. math.floor(i / 3) .. '/' .. kind .. '/' .. id] = '',
    ['client-artifact/rp' .. (i % 20) .. '/' .. kind .. '/' .. id] = '',
    ['account-artifact/u' .. (i % 100000) .. '/' .. kind .. '/' .. id] = ''
  }
  for key, value in pairs(entries) do
    redis.call('SET', ARGV[1] .. key, value, 'PX', 86400000)
    redis.call('ZADD', KEYS[1], 0, key)
    redis.call('ZADD', KEYS[2], ARGV[4], key)
  end
end`

const stores: Record<string, () => Promise<Store>> = {
  memory: async () => ({ adapter: await memoryAdapter({ accounts }), trips: () => 0, close: async () => {} }),

  postgres: async () => {
    const schema = `bench_${process.pid}_${Date.now()}`
    const admin = new pg.Client({ connectionString: Bun.env.POSTGRES_URL })
    await admin.connect()
    await admin.query(`create schema ${schema}`)
    const pool = new pg.Pool({ connectionString: Bun.env.POSTGRES_URL, max: 20, options: `-c search_path=${schema}` })
    for (const statement of POSTGRES_MIGRATIONS.flatMap(migration => migration.statements)) await pool.query(statement)
    if (ROWS) await seedPostgres(pool)
    let trips = 0
    const query = pool.query.bind(pool) as (...args: unknown[]) => unknown
    pool.query = ((...args: unknown[]) => {
      trips++
      return delayed(() => query(...args) as Promise<unknown>)
    }) as typeof pool.query
    return {
      adapter: drizzleAdapter({ db: drizzle({ client: pool }), tables: postgresTables(), keys: await generatedKeyStore(), accounts }),
      trips: () => trips,
      async close() {
        await pool.end()
        await admin.query(`drop schema ${schema} cascade`)
        await admin.end()
      }
    }
  },

  redis: async () => {
    const client = new RedisClient(Bun.env.REDIS_URL as string)
    const prefix = `bench:${process.pid}:${Date.now()}:`
    let trips = 0
    if (ROWS) {
      const names = await namesOf(client, prefix)
      for (let from = 1; from <= ROWS; from += 5000)
        await client.send('EVAL', [
          SEED_REDIS,
          '2',
          ...names,
          prefix,
          String(from),
          String(Math.min(ROWS, from + 4999)),
          String(Date.now() + DAY)
        ])
    }
    return {
      adapter: redisAdapter(
        (command, args) => {
          trips++
          return delayed(() => client.send(command, args))
        },
        { prefix, keys: await generatedKeyStore(), accounts }
      ),
      trips: () => trips,
      async close() {
        let cursor = '0'
        do {
          const [next, keys] = (await client.send('SCAN', [cursor, 'MATCH', `${prefix}*`, 'COUNT', '5000'])) as [string, string[]]
          cursor = String(next)
          if (keys.length) await client.send('UNLINK', keys)
        } while (cursor !== '0')
        client.close()
      }
    }
  }
}

/** The adapter's own index keys, read off a store that wrote one entry. */
const namesOf = async (client: RedisClient, prefix: string) => {
  const probe = redisAdapter((command, args) => client.send(command, args), { prefix, keys: await generatedKeyStore(), accounts })
  await probe.replay.claim('probe', 'x', 60)
  const [, keys] = (await client.send('SCAN', ['0', 'MATCH', `${prefix}*`, 'COUNT', '100000'])) as [string, string[]]
  const typed = await Promise.all(keys.map(async key => [key, await client.send('TYPE', [key])] as const))
  const sorted = typed.filter(([, type]) => type === 'zset').map(([key]) => key)
  const scored = await Promise.all(
    sorted.map(async key => [key, Number(((await client.send('ZRANGE', [key, '0', '0', 'WITHSCORES'])) as unknown[]).flat()[1])] as const)
  )
  return scored.sort((a, b) => a[1] - b[1]).map(([key]) => key)
}

const authorization = `Basic ${btoa(`rp:${SECRET}`)}`

const post = (provider: Provider, path: string, body: Record<string, string>) =>
  provider.handle(
    new Request(ISSUER + path, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization },
      body: new URLSearchParams(body)
    })
  )

const json = async (response: Response) => {
  const body = await response.json()
  if (!response.ok) throw new Error(`${response.status} ${JSON.stringify(body)}`)
  return body as Record<string, string>
}

/** One browser: a person signed in, whose consent is recorded, so an authorization returns a code at once. */
const browser = async (provider: Provider, accountId: string) => {
  let cookie = ''
  const verifier = randomString() + randomString()
  const challenge = new Bun.CryptoHasher('sha256').update(verifier).digest('base64url')
  const authorizeUrl = `${ISSUER}/authorize?${new URLSearchParams({
    client_id: 'rp',
    redirect_uri: REDIRECT,
    response_type: 'code',
    scope: 'openid profile',
    code_challenge: challenge,
    code_challenge_method: 'S256'
  })}`
  const go = (url: string) => provider.handle(new Request(url, { headers: cookie ? { cookie } : {} }))
  const follow = async () => {
    let response = await go(authorizeUrl)
    for (let leg = 0; leg < 4; leg++) {
      const location = new URL(response.headers.get('location') as string)
      if (location.origin !== ISSUER) return location.searchParams.get('code') as string
      const id = location.pathname.split('/').pop() as string
      const asked = await provider.interactions.find(id)
      const bound = response.headers.get('set-cookie')?.split(';')[0] ?? null
      const answer = asked.kind === 'login' ? { login: { accountId } } : { consent: { scopes: asked.scopes } }
      const done = await provider.interactions.complete(id, answer, bound)
      if (done.setCookie) cookie = done.setCookie.split(';')[0] as string
      response = await go(done.redirectTo)
    }
    throw new Error('never reached the redirect')
  }
  const redeem = async (code: string) =>
    json(await post(provider, '/token', { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier }))
  return { follow, redeem }
}

type Flow = (provider: Provider, worker: number) => Promise<() => Promise<unknown>>

const flows: Record<string, Flow> = {
  'authorize + code (already signed in)': async (provider, worker) => {
    const tab = await browser(provider, `bench-${worker}`)
    await tab.redeem(await tab.follow())
    return async () => tab.redeem(await tab.follow())
  },
  'refresh token': async (provider, worker) => {
    const tab = await browser(provider, `bench-${worker}`)
    let { refresh_token } = await tab.redeem(await tab.follow())
    return async () => {
      refresh_token = (await json(await post(provider, '/token', { grant_type: 'refresh_token', refresh_token: refresh_token as string })))
        .refresh_token
    }
  },
  'client credentials': async provider => async () =>
    json(await post(provider, '/token', { grant_type: 'client_credentials', scope: 'profile' })),
  userinfo: async (provider, worker) => {
    const tab = await browser(provider, `bench-${worker}`)
    const { access_token } = await tab.redeem(await tab.follow())
    return async () =>
      json(await provider.handle(new Request(`${ISSUER}/userinfo`, { headers: { authorization: `Bearer ${access_token}` } })))
  },
  introspection: async (provider, worker) => {
    const tab = await browser(provider, `bench-${worker}`)
    const { access_token } = await tab.redeem(await tab.follow())
    return async () => json(await post(provider, '/introspect', { token: access_token as string }))
  },
  'sign in, then out': async (provider, worker) => {
    let round = 0
    return async () => {
      const tab = await browser(provider, `out-${worker}-${round++}`)
      const issued = await tab.redeem(await tab.follow())
      const [session] = await provider.management.sessions.listForAccount(`out-${worker}-${round - 1}`)
      if (!issued.access_token || !session) throw new Error('no session')
      await provider.management.sessions.destroy(session.id)
    }
  }
}

const at = (sorted: number[], share: number) => (sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * share))] ?? 0).toFixed(2)

/** Counts the adapter's own calls, by store and method. */
const counted = (adapter: FullAdapter, calls: Map<string, number>) =>
  Object.fromEntries(
    Object.entries(adapter).map(([store, methods]) => [
      store,
      typeof methods === 'function' || store === 'keys'
        ? methods
        : Object.fromEntries(
            Object.entries(methods as Record<string, (...args: unknown[]) => unknown>).map(([method, run]) => [
              method,
              (...args: unknown[]) => {
                const kind = store === 'artifacts' ? `(${typeof args[0] === 'string' ? args[0] : (args[0] as { kind: string }).kind})` : ''
                calls.set(`${store}.${method}${kind}`, (calls.get(`${store}.${method}${kind}`) ?? 0) + 1)
                return run(...args)
              }
            ])
          )
    ])
  ) as unknown as FullAdapter

for (const [name, open] of Object.entries(stores)) {
  if (ONLY && !ONLY.includes(name)) continue
  const opening = performance.now()
  const store = await open()
  const calls = new Map<string, number>()
  await store.adapter.clients.upsert?.({
    clientId: 'rp',
    clientSecretHash: await hashClientSecret(SECRET),
    redirectUris: [REDIRECT],
    grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'],
    responseTypes: ['code'],
    scopes: ['openid', 'profile'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    ...(Bun.env.BENCH_ALG && { idTokenSignedResponseAlg: Bun.env.BENCH_ALG }),
    createdAt: Date.now(),
    updatedAt: Date.now()
  })
  const provider = createProvider({ issuer: ISSUER, adapter: counted(store.adapter, calls), interactionUrl: `${ISSUER}/interaction` })
  console.log(
    `\n${name}${ROWS ? `, ${ROWS.toLocaleString()} artifacts stored` : ''} (ready in ${Math.round(performance.now() - opening)} ms), ${WORKERS} at once`
  )
  const rows: Record<string, unknown>[] = []
  try {
    for (const [flow, prepare] of Object.entries(flows)) {
      const once = await prepare(provider, 999)
      await once()
      calls.clear()
      const before = store.trips()
      await once()
      const trips = store.trips() - before
      const made = new Map(calls)
      lag = LAG
      const lagged = performance.now()
      await once()
      const waits = Math.floor((performance.now() - lagged) / LAG)
      lag = 0
      const runs = await Promise.all(Array.from({ length: WORKERS }, (_, worker) => prepare(provider, worker)))
      const took: number[] = []
      const cpu = process.cpuUsage()
      const start = performance.now()
      await Promise.all(
        runs.map(async run => {
          while (performance.now() - start < MILLIS) {
            const from = performance.now()
            await run()
            took.push(performance.now() - from)
          }
        })
      )
      const elapsed = performance.now() - start
      const { user, system } = process.cpuUsage(cpu)
      took.sort((a, b) => a - b)
      rows.push({
        flow,
        'per second': Math.round((took.length / elapsed) * 1000),
        'p50 ms': at(took, 0.5),
        'p99 ms': at(took, 0.99),
        'cpu ms each': ((user + system) / 1000 / took.length).toFixed(2),
        calls: [...made.values()].reduce((sum, count) => sum + count, 0),
        'round trips': trips,
        'in a row': waits
      })
      if (Bun.env.BENCH_CALLS) console.log(`  ${flow}\n${[...made].map(([call, count]) => `    ${count}  ${call}`).join('\n')}`)
    }
    console.table(rows)
  } finally {
    await store.close()
  }
}
process.exit(0)
