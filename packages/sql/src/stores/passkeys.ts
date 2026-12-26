import type { Passkey, PasskeyStore } from '@oidcraft/adapter'
import { type ColumnsOf, changedColumns } from '../columns'
import type { Database } from '../database'
import { json, parse } from '../encoding'
import type { PasskeyRow, Read } from '../rows'

const toRow = (passkey: Passkey): PasskeyRow => ({
  credential_id: passkey.credentialId,
  account_id: passkey.accountId,
  public_key: passkey.publicKey,
  algorithm: passkey.algorithm,
  counter: passkey.counter,
  transports: json(passkey.transports),
  name: passkey.name,
  created_at: passkey.createdAt,
  last_used_at: passkey.lastUsedAt ?? null
})

const toPasskey = (row: Read<PasskeyRow>): Passkey => ({
  credentialId: row.credential_id,
  accountId: row.account_id,
  publicKey: row.public_key,
  algorithm: Number(row.algorithm),
  counter: Number(row.counter),
  transports: parse<string[]>(row.transports),
  name: row.name,
  createdAt: Number(row.created_at),
  ...(row.last_used_at !== null && { lastUsedAt: Number(row.last_used_at) })
})

const BLANK: Passkey = {
  credentialId: '',
  accountId: '',
  publicKey: '',
  algorithm: 0,
  counter: 0,
  transports: [],
  name: '',
  createdAt: 0
}

const COLUMNS: ColumnsOf<Passkey, PasskeyRow> = {
  publicKey: ['public_key'],
  algorithm: ['algorithm'],
  counter: ['counter'],
  transports: ['transports'],
  name: ['name'],
  createdAt: ['created_at'],
  lastUsedAt: ['last_used_at']
}

export const createPasskeyStore = (db: Database): PasskeyStore => ({
  async find(credentialId) {
    const row = await db.one('oidc_passkeys', { credential_id: credentialId })
    return row && toPasskey(row)
  },

  async listForAccount(accountId) {
    const rows = await db.many('oidc_passkeys', { account_id: accountId })
    return rows.map(toPasskey)
  },

  create: passkey => db.insertIfAbsent('oidc_passkeys', toRow(passkey)),

  update: (credentialId, changes) =>
    db.update('oidc_passkeys', { credential_id: credentialId }, changedColumns(toRow, BLANK, COLUMNS, changes)),

  destroy: credentialId => db.destroy('oidc_passkeys', { credential_id: credentialId })
})
