import type {
  Account,
  Artifact,
  ArtifactKind,
  Client,
  Credential,
  EpochMillis,
  Grant,
  LinkedIdentity,
  Passkey,
  Realm,
  Seconds,
  Session
} from './types'

/** The seven stores every provider reads, plus the optional ones its features need; `fromKv` derives them all from one KV store. */
export type Adapter = {
  clients: ClientStore
  artifacts: ArtifactStore
  sessions: SessionStore
  grants: GrantStore
  accounts: AccountStore
  keys: KeyStore
  replay: ReplayGuard

  /** Brokering (FR-F5). */
  identities?: LinkedIdentityStore
  /** Only `@oidcraft/provider/accounts` reads this; a host with its own `AccountStore` never needs it (FR-I7). */
  credentials?: CredentialStore
  /** Only `@oidcraft/provider/accounts` reads this, for passkeys (FR-I8). */
  passkeys?: PasskeyStore
  /** Only `createRealms` reads this, from the control plane's adapter; a single issuer never needs it (FR-M4). */
  realms?: RealmStore

  /**
   * Deletes up to `limit` of what expired before `before`, whichever store holds it, and resolves how many: fewer than `limit`
   * is the last of it. The host schedules it (NFR-P3); storage with its own expiry omits it.
   */
  prune?(before: EpochMillis, limit: number): Promise<number>
}

/** What `@oidcraft/provider/broker` requires: linking and upstream logout need both (FR-F5, FR-F8). */
export type BrokeringAdapter = Adapter & { identities: LinkedIdentityStore; sessions: Required<SessionStore> }

/** What `@oidcraft/provider/accounts` requires (FR-I7, FR-I8). */
export type CredentialsAdapter = Adapter & { credentials: CredentialStore; passkeys: PasskeyStore }

/** What a realm control plane's adapter holds (FR-M4). */
export type RealmsAdapter = Adapter & { realms: RealmStore }

/** What every first-party adapter returns, so it satisfies every entry point. */
export type FullAdapter = BrokeringAdapter & CredentialsAdapter & RealmsAdapter

/**
 * What an `update` takes: any fields but `Fixed`, one given as `undefined` to clear it. It writes only those, to a record that
 * exists, and resolves whether there was one, so two writers changing different fields of one record both land.
 */
export type Changes<T, Fixed extends keyof T> = { [Field in Exclude<keyof T, Fixed>]?: T[Field] | undefined }

/** Only `find` is required, so a deployment can serve a fixed set of clients; registration then refuses (FR-C9). */
export type ClientStore = {
  find(clientId: string): Promise<Client | undefined>
  /** In client id order; `cursor` is the previous page's, and a page without one is the last. No `limit` lists them all. */
  list?(cursor?: string, limit?: number): Promise<{ clients: Client[]; cursor?: string }>
  upsert?(client: Client): Promise<void>
  destroy?(clientId: string): Promise<void>
}

/** What an artifact belongs to, and is found by besides its own id; each is indexed (FR-A5). */
export type ArtifactKey = 'grantId' | 'familyId' | 'clientId' | 'accountId'

/** Codes, tokens and every other short-lived record, each identified by its kind and id together. */
export type ArtifactStore = {
  find(kind: ArtifactKind, id: string): Promise<Artifact | undefined>
  /** The live artifacts of one kind under one key, by its index (FR-I10, FR-T7). */
  listBy(key: ArtifactKey, id: string, kind: ArtifactKind): Promise<Artifact[]>
  /** Never clears a consumption: a poll that read the artifact before it was redeemed would revive it. */
  upsert(artifact: Artifact): Promise<void>
  /** Atomically marks a live artifact used: `true` for one caller only, `false` if consumed, unknown or expired (FR-T3, FR-T4, NFR-S4). */
  consume(kind: ArtifactKind, id: string): Promise<boolean>
  destroy(kind: ArtifactKind, id: string): Promise<void>
  /**
   * Everything under one key, by its index: a consent withdrawn (`grantId`), one sign-in revoked (`familyId`), a client or an
   * account deleted. A token may have no grant, so those two are the only way to all of theirs (FR-T3, FR-T7).
   */
  destroyBy(key: ArtifactKey, id: string): Promise<void>
}

export type SessionStore = {
  find(id: string): Promise<Session | undefined>
  listForAccount(accountId: string): Promise<Session[]>
  /** Upstream back-channel logout arrives keyed by the upstream session, not ours (FR-F8). */
  listByUpstreamSession?(upstream: string, upstreamSessionId: string): Promise<Session[]>
  upsert(session: Session): Promise<void>
  /** A live session only, and never its clients, which `addClient` alone adds to (FR-I10, FR-C11). */
  update(id: string, changes: Changes<Session, 'id' | 'clients'>): Promise<boolean>
  /** Atomically adds a client: concurrent sign-ins must all reach the logout list (FR-C11); a session that is gone stays gone. */
  addClient(id: string, clientId: string): Promise<void>
  destroy(id: string): Promise<void>
}

/** One grant per account and client, written only by `merge`: concurrent first consents never make a second one (FR-I4). */
export type GrantStore = {
  find(id: string): Promise<Grant | undefined>
  findByAccountAndClient(accountId: string, clientId: string): Promise<Grant | undefined>
  listForAccount(accountId: string): Promise<Grant[]>
  /**
   * A consent: adds the grant's scopes, claims and resources to the live grant of its account and client,
   * or stores it when there is none, atomically however many land at once; an expired one is replaced,
   * under the new id. Returns what is stored (FR-I4).
   */
  merge(grant: Grant): Promise<Grant>
  destroy(id: string): Promise<void>
  /** Deleting a client withdraws every consent given to it (FR-T7). */
  destroyByClientId(clientId: string): Promise<void>
}

/** The host's own users, read only. */
export type AccountStore = {
  find(accountId: string): Promise<Account | undefined>
  /**
   * Claims are resolved per request so a userinfo call never serves a stale copy (FR-C5): what `scopes` release, and
   * besides them each claim in `claims`, which the person consented to by name through the `claims` parameter (FR-C22).
   */
  claims(accountId: string, scopes: string[], claims: string[]): Promise<Record<string, unknown> | undefined>
}

/** A key the provider holds and signs with itself. */
export type LocalKey = { kid: string; alg: string; publicJwk: unknown; privateJwk: unknown }

/** A key that signs where it is kept, such as in a KMS, and whose private half never leaves it (FR-C10). `externalKey` makes one. */
export type ExternalKey = {
  kid: string
  alg: string
  publicJwk: unknown
  /** The JWS signature over `data`: for ECDSA the fixed-width r ‖ s (RFC 7518 §3.4). */
  sign(data: Uint8Array): Promise<Uint8Array>
}

export type ActiveKey = LocalKey | ExternalKey

export type KeyStore = {
  /** Newest first. The first signing-capable key of an alg signs; the rest only verify (NFR-S7). */
  list(): Promise<ActiveKey[]>
}

/** Replay protection for one-time values: `jti`, DPoP proofs, upstream nonces (NFR-S5). */
export type ReplayGuard = {
  /** True for exactly one caller while the value is live; false means a replay. Atomic (NFR-S5). */
  claim(namespace: string, value: string, ttl: Seconds): Promise<boolean>
}

/** An upstream's account linked to one of ours, by `(upstream, subject)` and nothing else (FR-F5, NFR-S8). */
export type LinkedIdentityStore = {
  find(upstream: string, subject: string): Promise<LinkedIdentity | undefined>
  listForAccount(accountId: string): Promise<LinkedIdentity[]>
  upsert(identity: LinkedIdentity): Promise<void>
  destroy(upstream: string, subject: string): Promise<void>
}

/** Unique by account and by username (FR-I7). */
export type CredentialStore = {
  find(accountId: string): Promise<Credential | undefined>
  findByUsername(username: string): Promise<Credential | undefined>
  /** Writes only when neither the account nor the username exists, atomically: two sign-ups racing for one name must not both win. */
  create(credential: Credential): Promise<boolean>
  /** Throws for a `username` another account holds, and writes nothing. */
  update(accountId: string, changes: Changes<Credential, 'accountId'>): Promise<boolean>
  destroy(accountId: string): Promise<void>
}

/** Keyed by credential id, which the authenticator chooses: an assertion names its credential, not its account. */
export type PasskeyStore = {
  find(credentialId: string): Promise<Passkey | undefined>
  listForAccount(accountId: string): Promise<Passkey[]>
  /** Writes only when the credential id is free, atomically: a credential registered to one account is never moved to another (FR-I8). */
  create(passkey: Passkey): Promise<boolean>
  update(credentialId: string, changes: Changes<Passkey, 'accountId' | 'credentialId'>): Promise<boolean>
  destroy(credentialId: string): Promise<void>
}

export type RealmStore = {
  find(id: string): Promise<Realm | undefined>
  list(): Promise<Realm[]>
  /** Writes only when the id is free, atomically: two operators creating one realm must not both win. */
  create(realm: Realm): Promise<boolean>
  update(id: string, changes: Changes<Realm, 'id'>): Promise<boolean>
  destroy(id: string): Promise<void>
}
