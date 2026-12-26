import type { CredentialStore } from '../adapter'
import type { Credential, EpochMillis } from '../types'
import type { Access } from './access'
import { part } from './encoding'

const credentialKey = (accountId: string) => `credential/${accountId}`
const credentialLock = (accountId: string) => `credential-lock/${part(accountId)}`

// Claimed with `create`, so a username's uniqueness rests on the same atomic write as single use.
const usernameKey = (username: string) => `username/${username}`

export const createCredentialStore = ({ records, pointers, locked }: Access): CredentialStore => {
  const find = async (accountId: string) => {
    const stored = await records.find<Credential & { lockedUntil?: EpochMillis }>(credentialKey(accountId))
    if (!stored) return undefined
    // NFR-D6: the host's suspension, written as `lockedUntil` before `lock`, is still one; a deploy must not lift it.
    const { lockedUntil, ...credential } = stored
    return lockedUntil && !credential.lock ? { ...credential, lock: { expiresAt: lockedUntil } } : credential
  }

  return {
    find,

    async findByUsername(username) {
      const accountId = await pointers.find(usernameKey(username))
      return accountId ? find(accountId) : undefined
    },

    async create(credential) {
      const { accountId, username } = credential
      if (!(await pointers.create(usernameKey(username), accountId))) return false
      if (await records.create(credentialKey(accountId), credential)) return true
      await pointers.destroy(usernameKey(username))
      return false
    },

    update: (accountId, changes) =>
      locked(credentialLock(accountId), async () => {
        const existing = await find(accountId)
        if (!existing) return false
        const username = changes.username ?? existing.username
        const renamed = username !== existing.username
        if (renamed && !(await pointers.create(usernameKey(username), accountId))) throw new Error(`the username ${username} is taken`)
        await records.upsert(credentialKey(accountId), { ...existing, ...changes, accountId, username })
        if (renamed) await pointers.destroy(usernameKey(existing.username))
        return true
      }),

    destroy: accountId =>
      locked(credentialLock(accountId), async () => {
        const existing = await find(accountId)
        if (existing) await pointers.destroy(usernameKey(existing.username))
        await records.destroy(credentialKey(accountId))
      })
  }
}
