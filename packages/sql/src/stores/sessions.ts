import type { Session, SessionStore } from '@oidcraft/adapter'
import { type ColumnsOf, changedColumns } from '../columns'
import { type Database, live } from '../database'
import { json, parse } from '../encoding'
import type { Read, SessionRow } from '../rows'

const toRow = (session: Session): SessionRow => ({
  id: session.id,
  account_id: session.accountId,
  auth_time: session.authTime,
  acr: session.acr ?? null,
  amr: session.amr ? json(session.amr) : null,
  idp: session.idp ?? null,
  upstream_session_id: session.upstreamSessionId ?? null,
  clients: json(session.clients),
  expires_at: session.expiresAt,
  last_used_at: session.lastUsedAt ?? null,
  secret_hash: session.secretHash ?? null
})

const toSession = (row: Read<SessionRow>): Session => ({
  id: row.id,
  accountId: row.account_id,
  authTime: Number(row.auth_time),
  ...(row.acr && { acr: row.acr }),
  ...(row.amr ? { amr: parse<string[]>(row.amr) } : {}),
  ...(row.idp && { idp: row.idp }),
  ...(row.upstream_session_id && { upstreamSessionId: row.upstream_session_id }),
  clients: parse<string[]>(row.clients),
  expiresAt: Number(row.expires_at),
  ...(row.last_used_at !== null && row.last_used_at !== undefined && { lastUsedAt: Number(row.last_used_at) }),
  ...(row.secret_hash && { secretHash: row.secret_hash })
})

const BLANK: Session = { id: '', accountId: '', authTime: 0, clients: [], expiresAt: 0 }

const COLUMNS: ColumnsOf<Session, SessionRow> = {
  accountId: ['account_id'],
  authTime: ['auth_time'],
  acr: ['acr'],
  amr: ['amr'],
  idp: ['idp'],
  upstreamSessionId: ['upstream_session_id'],
  expiresAt: ['expires_at'],
  lastUsedAt: ['last_used_at'],
  secretHash: ['secret_hash']
}

const SWAP_ROUNDS = 64

export const createSessionStore = (db: Database): Required<SessionStore> => ({
  async find(id) {
    const row = await db.one('oidc_sessions', { id, expires_at: live() })
    return row && toSession(row)
  },

  async listForAccount(accountId) {
    const rows = await db.many('oidc_sessions', { account_id: accountId, expires_at: live() })
    return rows.map(toSession)
  },

  async listByUpstreamSession(upstream, upstreamSessionId) {
    const rows = await db.many('oidc_sessions', { idp: upstream, upstream_session_id: upstreamSessionId, expires_at: live() })
    return rows.map(toSession)
  },

  async upsert(session) {
    const row = toRow(session)
    const { id: _, ...set } = row
    await db.upsert('oidc_sessions', row, ['id'], set)
  },

  // FR-I10: a live session's columns, never its clients, which addClient alone writes (FR-C11).
  update: (id, changes) => db.update('oidc_sessions', { id, expires_at: live() }, changedColumns(toRow, BLANK, COLUMNS, changes)),

  // Compare-and-swap, retried while another writer wins, so concurrent sign-ins are all recorded (FR-C11).
  async addClient(id, clientId) {
    for (let round = 0; round < SWAP_ROUNDS; round++) {
      const row = await db.one('oidc_sessions', { id })
      if (!row) return
      const clients = parse<string[]>(row.clients)
      if (clients.includes(clientId)) return
      if (await db.swap('oidc_sessions', { id, clients: row.clients }, { clients: json([...clients, clientId]) })) return
    }
    throw new Error(`session ${id} kept changing; its client list could not be updated`)
  },

  destroy: id => db.destroy('oidc_sessions', { id })
})
