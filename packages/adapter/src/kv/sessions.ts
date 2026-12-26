import type { SessionStore } from '../adapter'
import type { Session } from '../types'
import type { Access } from './access'
import { part, present, secondsUntil } from './encoding'

const sessionKey = (id: string) => `session/${id}`
const sessionLock = (id: string) => `session-lock/${part(id)}`

// Each added client is its own key, so concurrent sign-ins cannot lose a race rewriting one list (FR-C11).
const addedClients = (id: string) => `session-client/${id}/`

// Index keys beside the session, so a lookup by account or upstream session never reads every session (NFR-P1).
const accountSessions = (accountId: string) => `account-session/${part(accountId)}/`
const upstreamSessions = (upstream: string, upstreamSessionId: string) => `upstream-session/${part(upstream)}/${part(upstreamSessionId)}/`

const indexesOf = ({ id, accountId, idp, upstreamSessionId }: Session) => [
  `${accountSessions(accountId)}${part(id)}`,
  ...(idp && upstreamSessionId ? [`${upstreamSessions(idp, upstreamSessionId)}${part(id)}`] : [])
]

export const createSessionStore = ({ records, pointers, locked }: Access): Required<SessionStore> => {
  const findLive = async (id: string) => {
    const session = await records.find<Session>(sessionKey(id))
    return session && session.expiresAt > Date.now() ? session : undefined
  }

  const find = async (id: string) => {
    const [session, added] = await Promise.all([findLive(id), Array.fromAsync(pointers.scan(addedClients(id)), ({ rest }) => rest)])
    if (!session) return undefined
    return { ...session, clients: [...new Set([...session.clients, ...added])] }
  }

  const listUnder = async (index: string) => present(await Promise.all((await pointers.ids(index)).map(find)))

  // A sign-in moves the session's expiry (FR-I10), so every key beside it is written again with the record's.
  const write = async (session: Session) => {
    const ttl = secondsUntil(session.expiresAt)
    await records.upsert(sessionKey(session.id), session, ttl)
    for (const key of indexesOf(session)) await pointers.upsert(key, '', ttl)
    for await (const { key } of pointers.scan(addedClients(session.id))) await pointers.upsert(key, '', ttl)
  }

  return {
    find,

    listForAccount: accountId => listUnder(accountSessions(accountId)),

    listByUpstreamSession: (upstream, upstreamSessionId) => listUnder(upstreamSessions(upstream, upstreamSessionId)),

    upsert: session => locked(sessionLock(session.id), () => write(session)),

    update: (id, changes) =>
      locked(sessionLock(id), async () => {
        const session = await findLive(id)
        if (!session) return false
        const next = { ...session, ...changes, id, clients: session.clients } as Session
        const kept = indexesOf(next)
        for (const key of indexesOf(session)) if (!kept.includes(key)) await pointers.destroy(key)
        await write(next)
        return true
      }),

    async addClient(id, clientId) {
      const session = await records.find<Session>(sessionKey(id))
      if (session) await pointers.upsert(`${addedClients(id)}${clientId}`, '', secondsUntil(session.expiresAt))
    },

    // Under the record's lock, so an update racing it cannot write an ended session back.
    destroy: id =>
      locked(sessionLock(id), async () => {
        const session = await records.find<Session>(sessionKey(id))
        await records.destroy(sessionKey(id))
        for (const key of session ? indexesOf(session) : []) await pointers.destroy(key)
        for await (const { key } of pointers.scan(addedClients(id))) await pointers.destroy(key)
      })
  }
}
