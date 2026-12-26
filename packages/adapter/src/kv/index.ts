import type { AccountStore, FullAdapter, KeyStore } from '../adapter'
import { createAccess } from './access'
import { createArtifactStore } from './artifacts'
import { createClientStore } from './clients'
import { createCredentialStore } from './credentials'
import { createGrantStore } from './grants'
import { createLinkedIdentityStore } from './identities'
import { createPasskeyStore } from './passkeys'
import { createRealmStore } from './realms'
import { createReplayGuard } from './replay'
import { createSessionStore } from './sessions'
import type { KvStore } from './store'

export type { KvEntry, KvStore } from './store'

export type FromKvOptions = {
  keys: KeyStore
  /** Omitted, every account lookup misses: the host composes one in later, as `@oidcraft/provider/accounts` does. */
  accounts?: AccountStore
}

/** Every account lookup misses, until the host composes its own store in. */
export const noAccounts: AccountStore = {
  find: async () => undefined,
  claims: async () => undefined
}

/** A full `Adapter` over a `KvStore` (FR-A3): each index is a key beside its record, so no request scans a whole family (NFR-P1, FR-A5). */
export const fromKv = (kv: KvStore, { keys, accounts = noAccounts }: FromKvOptions): FullAdapter => {
  const access = createAccess(kv)
  return {
    clients: createClientStore(access),
    artifacts: createArtifactStore(access),
    sessions: createSessionStore(access),
    grants: createGrantStore(access),
    accounts,
    keys,
    replay: createReplayGuard(access),
    identities: createLinkedIdentityStore(access),
    credentials: createCredentialStore(access),
    passkeys: createPasskeyStore(access),
    realms: createRealmStore(access)
  }
}
