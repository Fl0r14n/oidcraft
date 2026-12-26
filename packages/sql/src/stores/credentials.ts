import type { Credential, CredentialStore } from '@oidcraft/adapter'
import { changedColumns, type ColumnsOf } from '../columns'
import type { Database } from '../database'
import { json, parse } from '../encoding'
import type { CredentialRow, Read } from '../rows'

const toRow = (credential: Credential): CredentialRow => ({
  account_id: credential.accountId,
  username: credential.username,
  password_hash: credential.passwordHash ?? null,
  claims: json(credential.claims),
  totp_secret: credential.totp?.secret ?? null,
  totp_confirmed_at: credential.totp?.confirmedAt ?? null,
  recovery_codes: credential.recoveryCodes ? json(credential.recoveryCodes) : null,
  failed_attempts: credential.failedAttempts,
  locked_until: credential.lock?.expiresAt ?? null,
  created_at: credential.createdAt,
  updated_at: credential.updatedAt
})

const toCredential = (row: Read<CredentialRow>): Credential => ({
  accountId: row.account_id,
  username: row.username,
  ...(row.password_hash && { passwordHash: row.password_hash }),
  claims: parse<Record<string, unknown>>(row.claims),
  ...(row.totp_secret && {
    totp: { secret: row.totp_secret, ...(row.totp_confirmed_at && { confirmedAt: Number(row.totp_confirmed_at) }) }
  }),
  ...(row.recovery_codes ? { recoveryCodes: parse<string[]>(row.recovery_codes) } : {}),
  failedAttempts: Number(row.failed_attempts),
  ...(row.locked_until && { lock: { expiresAt: Number(row.locked_until) } }),
  createdAt: Number(row.created_at),
  updatedAt: Number(row.updated_at)
})

const BLANK: Credential = { accountId: '', username: '', claims: {}, failedAttempts: 0, createdAt: 0, updatedAt: 0 }

const COLUMNS: ColumnsOf<Credential, CredentialRow> = {
  username: ['username'],
  passwordHash: ['password_hash'],
  claims: ['claims'],
  totp: ['totp_secret', 'totp_confirmed_at'],
  recoveryCodes: ['recovery_codes'],
  failedAttempts: ['failed_attempts'],
  lock: ['locked_until'],
  createdAt: ['created_at'],
  updatedAt: ['updated_at']
}

export const createCredentialStore = (db: Database): CredentialStore => ({
  async find(accountId) {
    const row = await db.one('oidc_credentials', { account_id: accountId })
    return row && toCredential(row)
  },

  async findByUsername(username) {
    const row = await db.one('oidc_credentials', { username })
    return row && toCredential(row)
  },

  // Both the account and the username are unique, and a clash on either writes nothing.
  create: credential => db.insertIfAbsent('oidc_credentials', toRow(credential)),

  update: (accountId, changes) => db.update('oidc_credentials', { account_id: accountId }, changedColumns(toRow, BLANK, COLUMNS, changes)),

  destroy: accountId => db.destroy('oidc_credentials', { account_id: accountId })
})
