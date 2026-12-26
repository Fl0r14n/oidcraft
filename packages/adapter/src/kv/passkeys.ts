import type { PasskeyStore } from '../adapter'
import type { Passkey } from '../types'
import type { Access } from './access'
import { part, present } from './encoding'

// The credential id is the authenticator's choice, so it is escaped like any other id that is not ours.
const passkeyKey = (credentialId: string) => `passkey/${part(credentialId)}`
const passkeyLock = (credentialId: string) => `passkey-lock/${part(credentialId)}`

const accountPasskeys = (accountId: string) => `account-passkey/${part(accountId)}/`
const indexOf = ({ accountId, credentialId }: Passkey) => `${accountPasskeys(accountId)}${part(credentialId)}`

export const createPasskeyStore = ({ records, pointers, locked }: Access): PasskeyStore => {
  const find = (credentialId: string) => records.find<Passkey>(passkeyKey(credentialId))

  return {
    find,

    async listForAccount(accountId) {
      const found = present(await Promise.all((await pointers.ids(accountPasskeys(accountId))).map(find)))
      return found.filter(passkey => passkey.accountId === accountId)
    },

    async create(passkey) {
      if (!(await records.create(passkeyKey(passkey.credentialId), passkey))) return false
      await pointers.upsert(indexOf(passkey))
      return true
    },

    update: (credentialId, changes) =>
      locked(passkeyLock(credentialId), async () => {
        const passkey = await find(credentialId)
        if (!passkey) return false
        await records.upsert(passkeyKey(credentialId), { ...passkey, ...changes, credentialId, accountId: passkey.accountId })
        return true
      }),

    destroy: credentialId =>
      locked(passkeyLock(credentialId), async () => {
        const passkey = await find(credentialId)
        await records.destroy(passkeyKey(credentialId))
        if (passkey) await pointers.destroy(indexOf(passkey))
      })
  }
}
