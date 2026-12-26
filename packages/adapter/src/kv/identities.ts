import type { LinkedIdentityStore } from '../adapter'
import type { LinkedIdentity } from '../types'
import type { Access } from './access'
import { decode, part, present } from './encoding'

const pairOf = (upstream: string, subject: string) => `${part(upstream)}/${part(subject)}`
const identityKey = (upstream: string, subject: string) => `identity/${pairOf(upstream, subject)}`
const identityLock = (upstream: string, subject: string) => `identity-lock/${pairOf(upstream, subject)}`

// An index key per account beside each identity, so listing an account's, which every sign-up does, reads its own (NFR-P1).
const accountIdentities = (accountId: string) => `account-identity/${part(accountId)}/`
const indexOf = ({ accountId, upstream, subject }: LinkedIdentity) => `${accountIdentities(accountId)}${pairOf(upstream, subject)}`

const INDEXED = 'identity-index'

export const createLinkedIdentityStore = ({ records, pointers, locked }: Access): LinkedIdentityStore => {
  const find = (upstream: string, subject: string) => records.find<LinkedIdentity>(identityKey(upstream, subject))

  const write = async (identity: LinkedIdentity) => {
    const key = identityKey(identity.upstream, identity.subject)
    await records.upsert(key, identity)
    await pointers.upsert(indexOf(identity), key)
  }

  const indexEvery = async () => {
    if (await pointers.find(INDEXED)) return
    await locked(`${INDEXED}-lock`, async () => {
      if (await pointers.find(INDEXED)) return
      for await (const { key, value } of pointers.scan('identity/')) await pointers.upsert(indexOf(decode<LinkedIdentity>(value)), key)
      await pointers.upsert(INDEXED, '1')
    })
  }

  // NFR-D6: identities written before the index have no entry in it, so the first listing indexes them all, once per store.
  let indexing: Promise<void> | undefined
  const indexed = () => {
    indexing ??= indexEvery().catch(error => {
      indexing = undefined
      throw error
    })
    return indexing
  }

  return {
    find,

    async listForAccount(accountId) {
      await indexed()
      const keys = await pointers.values(accountIdentities(accountId))
      const found = present(await Promise.all(keys.map(key => records.find<LinkedIdentity>(key))))
      return found.filter(identity => identity.accountId === accountId)
    },

    // Under the pair's lock, so a relink to another account moves its index entry rather than leaving one behind.
    upsert: identity =>
      locked(identityLock(identity.upstream, identity.subject), async () => {
        const existing = await find(identity.upstream, identity.subject)
        if (existing && existing.accountId !== identity.accountId) await pointers.destroy(indexOf(existing))
        await write(identity)
      }),

    destroy: (upstream, subject) =>
      locked(identityLock(upstream, subject), async () => {
        const existing = await find(upstream, subject)
        await records.destroy(identityKey(upstream, subject))
        if (existing) await pointers.destroy(indexOf(existing))
      })
  }
}
