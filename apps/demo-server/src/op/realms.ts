/// <reference types="bun" />
import { chmod, mkdir, writeFile } from 'node:fs/promises'
import { type ActiveKey, generateKey, type Realm, staticKeyStore } from '@oidcraft/adapter'
import { createRealms } from '@oidcraft/provider'
import { screensFor } from '../interaction/screens'
import { accountStore, createDemoAccounts } from './accounts'
import { issuer, optional } from './env'
import { logoutDelivery } from './logout'
import { control, controlAdapter } from './provider'
import { seedDemoClient } from './seed'
import type { Site } from './site'
import { dropPostgresSchema, isPostgres, openAdapter, type Storage, storageLocation } from './storage'

/** Off unless OIDCRAFT_REALMS=on: the demo is one issuer, as most deployments are (FR-M4). */
export const realmsEnabled = optional('OIDCRAFT_REALMS') === 'on'

const controlUrl = new URL(issuer())

/** `acme.localhost:3001` names the realm `acme`; the control host itself names none. */
const realmOf = (request: Request) => {
  const { host } = new URL(request.url)
  const suffix = `.${controlUrl.host}`
  return host.endsWith(suffix) ? host.slice(0, -suffix.length) : undefined
}

export const realmIssuer = (id: string) => `${controlUrl.protocol}//${id}.${controlUrl.host}`

const memory = storageLocation() === 'memory'
const postgres = isPostgres(storageLocation())
// SQLite realms sit beside the control plane's file; on Postgres a realm is a schema, and only its keys are files.
const directory = postgres ? 'data/realms' : `${storageLocation().replace(/[^/]*$/, '')}realms`
// A realm id is a DNS label, so this is injective and needs no quoting: no id holds an underscore.
const schemaOf = (id: string) => `realm_${id.replaceAll('-', '_')}`
const file = (id: string, extension: string) => `${directory}/${id}.${extension}`

// Never generatedKeyStore(): its RSA key is one per process, and createRealms refuses realms sharing a signing key.
const keysInMemory = new Map<string, ActiveKey[]>()
const readKeys = async (id: string): Promise<ActiveKey[]> =>
  memory ? (keysInMemory.get(id) ?? []) : JSON.parse(await Bun.file(file(id, 'jwks.json')).text())
// D-5: private keys, so readable by this user alone; a mode given to writeFile applies only to a file it creates.
const writeKeys = async (id: string, keys: ActiveKey[]) => {
  if (memory) {
    keysInMemory.set(id, keys)
    return
  }
  await mkdir(directory, { recursive: true, mode: 0o700 })
  await writeFile(file(id, 'jwks.json'), JSON.stringify(keys), { mode: 0o600 })
  await chmod(file(id, 'jwks.json'), 0o600)
}

const storages = new Map<string, Storage>()
const storageOf = async (id: string) => {
  let storage = storages.get(id)
  if (!storage) {
    const keys = staticKeyStore(await readKeys(id))
    storage = await openAdapter(memory ? 'memory' : postgres ? storageLocation() : file(id, 'sqlite'), {
      keys,
      ...(postgres && { schema: schemaOf(id) })
    })
    storages.set(id, storage)
  }
  return storage
}

const sites = new Map<string, Omit<Site, 'provider'>>()

export const realms = realmsEnabled
  ? createRealms({
      store: controlAdapter.realms,
      realmOf,
      configure: async (realm: Realm) => {
        const { adapter: storage, emailTaken } = await storageOf(realm.id)
        const name = realm.displayName ?? realm.id
        const accounts = createDemoAccounts(storage, name, realmIssuer(realm.id))
        sites.set(realm.id, { accounts, screens: screensFor(name, realmIssuer(realm.id)), brokering: false, emailTaken })
        return {
          issuer: realmIssuer(realm.id),
          adapter: { ...storage, accounts: accountStore(storage, accounts) },
          interactionUrl: `${realmIssuer(realm.id)}/interaction`,
          features: { deviceFlow: true, pushedAuthorizationRequests: true, dpop: true },
          ...logoutDelivery
        }
      },
      // The host's half of the lifecycle: storage and keys exist before the realm is served.
      provision: async realm => {
        await writeKeys(realm.id, [await generateKey('ES256'), await generateKey('RS256')])
        await seedDemoClient((await storageOf(realm.id)).adapter)
      },
      retire: async realm => {
        storages.delete(realm.id)
        sites.delete(realm.id)
        keysInMemory.delete(realm.id)
        if (memory) return
        if (postgres) await dropPostgresSchema(storageLocation(), schemaOf(realm.id))
        for (const extension of ['sqlite', 'sqlite-wal', 'sqlite-shm', 'jwks.json']) {
          const target = Bun.file(file(realm.id, extension))
          if (await target.exists()) await target.delete()
        }
      },
      onAudit: event => console.log(`[audit] ${event.action} ${event.detail?.realm}`)
    })
  : undefined

/** A realm's local accounts, once `realms.get` has configured it. */
export const realmAccounts = (id: string) => sites.get(id)?.accounts

/** Undefined for a subdomain that names no enabled realm. */
export const siteOf = async (request: Request): Promise<Site | undefined> => {
  if (!realms) return control
  const id = realmOf(request)
  if (id === undefined) return control
  const provider = await realms.get(id)
  const rest = sites.get(id)
  return provider && rest ? { provider, ...rest } : undefined
}
