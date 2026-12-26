/// <reference types="bun" />
import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Credential } from '@oidcraft/adapter'
import { dropPostgresSchema, openAdapter, type Storage } from './storage'

const POSTGRES_URL = Bun.env.POSTGRES_URL
const schema = `demo_storage_${crypto.randomUUID().slice(0, 8)}`
const directory = mkdtempSync(join(tmpdir(), 'oidcraft-storage-'))

const credential = (accountId: string, claims: Record<string, unknown>): Credential => ({
  accountId,
  username: accountId,
  claims,
  failedAttempts: 0,
  createdAt: Date.now(),
  updatedAt: Date.now()
})

const backends = [
  { name: 'memory', location: 'memory', run: true },
  { name: 'SQLite', location: join(directory, 'demo.sqlite'), run: true },
  { name: 'Postgres', location: POSTGRES_URL ?? '', run: Boolean(POSTGRES_URL) }
]

afterAll(async () => {
  rmSync(directory, { recursive: true, force: true })
  if (POSTGRES_URL) await dropPostgresSchema(POSTGRES_URL, schema)
})

for (const { name, location, run } of backends) {
  describe.skipIf(!run)(`emailTaken on ${name}`, () => {
    let storage: Storage
    beforeAll(async () => {
      storage = await openAdapter(location, { keys: undefined, ...(name === 'Postgres' && { schema }) })
      const { credentials, identities } = storage.adapter
      await credentials.create(credential('ada', { email: 'Ada@Example.test', email_verified: true }))
      await credentials.create(credential('grace', { email: 'grace@example.test', email_verified: false }))
      await credentials.create(credential('nobody', { name: 'No Address' }))
      await identities.upsert({
        upstream: 'google',
        subject: '1',
        accountId: 'google:1',
        claims: { email: 'joan@example.test', email_verified: true },
        createdAt: Date.now()
      })
    })

    test('an address an account has verified is taken, however it is typed', async () => {
      expect(await storage.emailTaken('ada@example.test')).toBe(true)
      expect(await storage.emailTaken(' ADA@example.TEST ')).toBe(true)
    })

    test("a brokered account's verified address is taken too", async () => {
      expect(await storage.emailTaken('joan@example.test')).toBe(true)
    })

    test('an address only typed in, or held by nobody, is free', async () => {
      expect(await storage.emailTaken('grace@example.test')).toBe(false)
      expect(await storage.emailTaken('new@example.test')).toBe(false)
      expect(await storage.emailTaken('')).toBe(false)
    })
  })
}
