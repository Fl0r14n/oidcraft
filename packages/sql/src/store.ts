import { type AccountStore, type FullAdapter, type KeyStore, noAccounts } from '@oidcraft/adapter'
import { createDatabase, type Dialect, type Execute } from './database'
import { createArtifactStore } from './stores/artifacts'
import { createClientStore } from './stores/clients'
import { createCredentialStore } from './stores/credentials'
import { createGrantStore } from './stores/grants'
import { createLinkedIdentityStore } from './stores/identities'
import { createPasskeyStore } from './stores/passkeys'
import { createRealmStore } from './stores/realms'
import { createReplayGuard } from './stores/replay'
import { createSessionStore } from './stores/sessions'

export type { Dialect, Execute, Executed } from './database'
export type { Table, Tables } from './rows'
export type { Slot, Statement } from './statement'

export type SqlAdapterOptions = {
  dialect: Dialect
  execute: Execute
  keys: KeyStore
  /** Omitted, every account lookup misses: the host composes one in later, as `@oidcraft/provider/accounts` does. */
  accounts?: AccountStore | undefined
}

/** Every store over the shared schema, written once: an ORM supplies `execute` and nothing of the stores' logic (FR-A4). */
export const sqlAdapter = ({ dialect, execute, keys, accounts = noAccounts }: SqlAdapterOptions): FullAdapter => {
  const db = createDatabase(dialect, execute)
  return {
    clients: createClientStore(db),
    artifacts: createArtifactStore(db),
    sessions: createSessionStore(db),
    grants: createGrantStore(db),
    accounts,
    keys,
    replay: createReplayGuard(db),
    identities: createLinkedIdentityStore(db),
    credentials: createCredentialStore(db),
    passkeys: createPasskeyStore(db),
    realms: createRealmStore(db),

    async prune(before, limit) {
      let removed = await db.prune('oidc_artifacts', ['kind', 'id'], before, limit)
      if (removed < limit) removed += await db.prune('oidc_sessions', ['id'], before, limit - removed)
      if (removed < limit) removed += await db.prune('oidc_replay', ['namespace', 'value'], before, limit - removed)
      return removed
    }
  }
}
