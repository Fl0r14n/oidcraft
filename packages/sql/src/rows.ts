export type ClientRow = { client_id: string; data: string; created_at: number; updated_at: number }

export type ArtifactRow = {
  kind: string
  id: string
  client_id: string
  account_id: string | null
  grant_id: string | null
  family_id: string | null
  payload: string
  consumed_at: number | null
  expires_at: number
}

export type SessionRow = {
  id: string
  account_id: string
  auth_time: number
  acr: string | null
  amr: string | null
  idp: string | null
  upstream_session_id: string | null
  clients: string
  expires_at: number
  last_used_at: number | null
  secret_hash: string | null
}

export type GrantRow = {
  id: string
  account_id: string
  client_id: string
  scopes: string
  claims: string
  resources: string
  created_at: number
  expires_at: number | null
}

export type IdentityRow = {
  upstream: string
  subject: string
  account_id: string
  email: string | null
  claims: string
  linked_at: number
}

export type RealmRow = {
  id: string
  display_name: string | null
  enabled: number
  settings: string
  created_at: number
  updated_at: number
}

export type ReplayRow = { namespace: string; value: string; expires_at: number }

export type CredentialRow = {
  account_id: string
  username: string
  password_hash: string | null
  claims: string
  totp_secret: string | null
  totp_confirmed_at: number | null
  recovery_codes: string | null
  failed_attempts: number
  locked_until: number | null
  created_at: number
  updated_at: number
}

export type PasskeyRow = {
  credential_id: string
  account_id: string
  public_key: string
  algorithm: number
  counter: number
  transports: string
  name: string
  created_at: number
  last_used_at: number | null
}

export type Tables = {
  oidc_clients: ClientRow
  oidc_artifacts: ArtifactRow
  oidc_sessions: SessionRow
  oidc_grants: GrantRow
  oidc_replay: ReplayRow
  oidc_identities: IdentityRow
  oidc_credentials: CredentialRow
  oidc_passkeys: PasskeyRow
  oidc_realms: RealmRow
}

export type Table = keyof Tables

/** A row as read back: Postgres returns a `bigint` as a string. */
export type Read<T> = { [K in keyof T]: T[K] extends number ? number | string : T[K] extends number | null ? number | string | null : T[K] }
